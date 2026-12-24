//! `roundtrip --mutate` — adversarial differential testing driver (Wireshark
//! upstream plan Phase 4): deterministic mutation corpus over every protocol
//! template, two oracles —
//!
//! - **P2 parser robustness** (Rust): every mutant is parsed AND
//!   preserve-serialized under `catch_unwind`; a panic is a finding. The
//!   byte-exact/FieldExact tier of a mutant is irrelevant (mutants are
//!   adversarial by construction) — "survived" just means no panic.
//! - **stock tshark robustness** (`--tshark-scan`, Wireshark QA): one pcap
//!   per protocol holding all mutants, run through the pinned stock tshark
//!   with `-V` and NO Lua. Signal death (SIGSEGV/SIGABRT/...) or a hang are
//!   findings — the crash-repro pcaps Wireshark upstream values; a crash is
//!   bisected down to the exact mutant packet.
//!
//! Findings are the deliverable (plan item 3): every hit must end up either
//! as an upstream issue or a fix in this repo, so the gate runs with zero
//! tolerance by default.

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::mutation::{self, MutationClass};
use crate::packet_parser::P2Context;
use crate::{commands, pcapfile, SourcePaths};

/// Per-class mutant cap (deterministic, keeps the corpus CI-sized:
/// ≤ 8 + 9 + 8 byte mutants + 16 length mutants per packet).
const CAP_PER_CLASS: usize = 8;

/// How long one tshark run over a mutant pcap may take before it counts
/// as a hang finding (dissector infinite-loop class).
const TSHARK_TIMEOUT: Duration = Duration::from_secs(90);

/// tshark per-run deadline when bisecting to the crashing packet.
const BISECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize)]
struct Finding {
    kind: &'static str,
    protocol: String,
    packet: usize,
    class: String,
    detail: String,
    msg: String,
    /// First bytes of the offending mutant (hex, for the report)
    data_hex: String,
    /// Repro pcap written next to the report (basename)
    repro: String,
}

#[derive(Serialize, Default)]
struct TsharkRow {
    status: &'static str, // "ok" | "crash" | "hang" | "error" | "skipped"
    exit: Option<i32>,
    signal: Option<i32>,
    bad_packet: Option<usize>,
    bisect_runs: usize,
}

#[derive(Serialize)]
struct ProtoRow {
    protocol: String,
    pcap: String,
    packets: usize,
    mutants: usize,
    survived: usize,
    per_class: BTreeMap<String, usize>,
    tshark: TsharkRow,
}

#[derive(Serialize)]
struct MutationReport {
    classes: Vec<String>,
    protocols_scanned: usize,
    packets: usize,
    mutants: usize,
    survived: usize,
    tshark_scanned: bool,
    findings: Vec<Finding>,
    rows: Vec<ProtoRow>,
}

/// Entry point from `cmd_roundtrip` (`--mutate`, plan Phase 4 item 1).
#[allow(clippy::too_many_arguments)]
pub(crate) fn mutation_scan_mode(
    proto: Option<&str>,
    classes: &[MutationClass],
    tshark_scan: bool,
    allow_findings: bool,
    findings_dir: &Path,
    report: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    // Protocol+pcap enumeration mirrors `roundtrip --proto all`
    // (serialize_scan_mode): curated tier, hand template > OMI > xtcp2.
    let manifest = commands::build_pcap_manifest(paths);

    let mut work: Vec<(String, PathBuf)> = Vec::new();
    if let Some(one) = proto.filter(|p| *p != "all") {
        let pcap = commands::roundtrip_pcap_for(&manifest, one, paths)
            .with_context(|| format!("no round-trippable pcap found for {}", one))?;
        work.push((one.to_string(), pcap));
    } else {
        let discovery_state = crate::discovery::DiscoveryState::load_from_env();
        let discovered = crate::discovery::all_protocols(&discovery_state);
        let names: Vec<String> = discovered
            .iter()
            .filter(|(_, dp)| crate::discovery::TierFilter::from_str("curated").matches(dp.tier))
            .map(|(name, _)| name.clone())
            .collect();
        let mut no_template = 0usize;
        for name in &names {
            match commands::roundtrip_pcap_for(&manifest, name, paths) {
                Some(p) => work.push((name.clone(), p)),
                None => no_template += 1,
            }
        }
        eprintln!(
            "mutate: {} curated protocols, {} with pcaps, {} without",
            names.len(),
            work.len(),
            no_template
        );
    }

    std::fs::create_dir_all(findings_dir)
        .with_context(|| format!("creating findings dir {}", findings_dir.display()))?;

    // Panics are findings, not stderr noise — the driver records them itself.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    let tshark_bin = paths.tshark_bin.clone();
    let rows: Vec<(ProtoRow, Vec<Finding>)> = work
        .par_iter()
        .map(|(name, pcap)| mutate_protocol(name, pcap, classes, tshark_scan, &tshark_bin, findings_dir, paths))
        .collect();

    std::panic::set_hook(prev_hook);

    let mut findings = Vec::new();
    let mut all_rows = Vec::new();
    for (row, f) in rows {
        findings.extend(f);
        all_rows.push(row);
    }

    let summary = MutationReport {
        classes: classes.iter().map(|c| c.as_str().to_string()).collect(),
        protocols_scanned: all_rows.len(),
        packets: all_rows.iter().map(|r| r.packets).sum(),
        mutants: all_rows.iter().map(|r| r.mutants).sum(),
        survived: all_rows.iter().map(|r| r.survived).sum(),
        tshark_scanned: tshark_scan,
        findings,
        rows: all_rows,
    };

    emit_report(&summary, report, json_output)?;

    let panic_count = summary
        .findings
        .iter()
        .filter(|f| f.kind == "p2-panic")
        .count();
    let crash_count = summary
        .findings
        .iter()
        .filter(|f| f.kind.starts_with("tshark"))
        .count();
    eprintln!(
        "mutate: {} protocols, {} packets, {} mutants, {} survived, {} p2 panics, {} tshark crashes/hangs",
        summary.protocols_scanned,
        summary.packets,
        summary.mutants,
        summary.survived,
        panic_count,
        crash_count
    );

    if !summary.findings.is_empty() && !allow_findings {
        anyhow::bail!(
            "{} mutation finding(s) — every hit must be fixed here or filed upstream (see the report)",
            summary.findings.len()
        );
    }
    Ok(())
}

/// Mutate one protocol's template: P2 catch_unwind over every mutant,
/// then (optionally) the stock-tshark run over the mutant pcap.
fn mutate_protocol(
    name: &str,
    pcap: &Path,
    classes: &[MutationClass],
    tshark_scan: bool,
    tshark_bin: &str,
    findings_dir: &Path,
    paths: &SourcePaths,
) -> (ProtoRow, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut per_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut row = ProtoRow {
        protocol: name.to_string(),
        pcap: pcap.display().to_string(),
        packets: 0,
        mutants: 0,
        survived: 0,
        per_class: per_class.clone(),
        tshark: TsharkRow::default(),
    };
    row.tshark.status = "skipped";

    let bytes = match std::fs::read(pcap) {
        Ok(b) => b,
        Err(e) => {
            findings.push(Finding {
                kind: "driver-error",
                protocol: name.into(),
                packet: 0,
                class: "-".into(),
                detail: format!("read {}", pcap.display()),
                msg: e.to_string(),
                data_hex: String::new(),
                repro: String::new(),
            });
            return (row, findings);
        }
    };
    let parsed = match pcapfile::read_pcap(&bytes) {
        Ok(p) => p,
        Err(e) => {
            findings.push(Finding {
                kind: "driver-error",
                protocol: name.into(),
                packet: 0,
                class: "-".into(),
                detail: "read_pcap".into(),
                msg: e,
                data_hex: String::new(),
                repro: String::new(),
            });
            return (row, findings);
        }
    };
    let link_type = parsed.link_type();
    let ctx = P2Context::new(paths);
    let target = Some(name);
    row.packets = parsed.packets.len();

    // All mutants for this protocol, in (packet, class, variant) order.
    let mut all_mutants: Vec<(usize, mutation::Mutation)> = Vec::new();
    for (i, rec) in parsed.packets.iter().enumerate() {
        let layers = crate::packet_parser::parse_packet_as(&rec.data, link_type, &ctx, target);
        let mut mutants = Vec::new();
        if classes.contains(&MutationClass::Truncate)
            || classes.contains(&MutationClass::Zero)
            || classes.contains(&MutationClass::Bitflip)
        {
            mutants.extend(mutation::byte_mutations(
                &rec.data,
                CAP_PER_CLASS,
            ));
            mutants.retain(|m| classes.contains(&m.class));
        }
        if classes.contains(&MutationClass::Length) {
            mutants.extend(mutation::length_mutations(
                &rec.data,
                &layers,
                CAP_PER_CLASS * 2,
            ));
        }

        for m in mutants {
            let entry = per_class.entry(m.class.as_str().to_string()).or_insert(0);
            *entry += 1;
            row.mutants += 1;
            let (panicked, msg) = run_catch_unwind(&m.data, link_type, &ctx, target);
            if panicked {
                let repro = write_repro(findings_dir, name, i, &m, &parsed);
                findings.push(Finding {
                    kind: "p2-panic",
                    protocol: name.into(),
                    packet: i,
                    class: m.class.as_str().into(),
                    detail: m.detail.clone(),
                    msg,
                    data_hex: hex_prefix(&m.data, 64),
                    repro,
                });
            } else {
                row.survived += 1;
            }
            all_mutants.push((i, m));
        }
    }
    row.per_class = per_class;

    if tshark_scan {
        row.tshark = tshark_scan_protocol(
            name,
            &parsed,
            &all_mutants,
            tshark_bin,
            findings_dir,
            &mut findings,
        );
    }

    (row, findings)
}

/// One P2 parse+serialize round trip under `catch_unwind`. Returns
/// (panicked, message).
fn run_catch_unwind(
    data: &[u8],
    link_type: u32,
    ctx: &P2Context,
    target: Option<&str>,
) -> (bool, String) {
    let data = data.to_vec();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Round-trip verdicts don't matter here (mutants are adversarial);
        // what matters is that parse + preserve-serialize both return.
        let _ = commands::roundtrip_record(&data, link_type, ctx, target);
    }));
    match result {
        Ok(()) => (false, String::new()),
        Err(e) => (
            true,
            e.downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic (no message)".into()),
        ),
    }
}

/// Stock-tshark robustness: all mutants in one pcap, one `tshark -V` run
/// (no Lua — these are stock dissector bugs, the upstream deliverable).
fn tshark_scan_protocol(
    name: &str,
    parsed: &pcapfile::PcapFile,
    all_mutants: &[(usize, mutation::Mutation)],
    tshark_bin: &str,
    findings_dir: &Path,
    findings: &mut Vec<Finding>,
) -> TsharkRow {
    let mut row = TsharkRow::default();
    if all_mutants.is_empty() {
        row.status = "skipped";
        return row;
    }
    // Some DLTs mandate a per-record pseudo-header (Bluetooth H4+PHDR 4
    // bytes, ERF record header 16, USB 28): a truncated mutant shorter
    // than the pseudo-header makes stock tshark reject the FILE (exit
    // 14, "damaged or corrupt") — a file-level error, not a dissectable
    // packet. Retry with a minimum-record-length filter so the oracle
    // still covers the protocol's longer mutants (the P2 oracle already
    // covered every mutant, including the tiny ones).
    for min_len in [1usize, 4, 16, 32] {
        let (row, retry) =
            tshark_attempt(name, parsed, all_mutants, tshark_bin, findings_dir, findings, min_len);
        if !retry {
            return row;
        }
    }
    TsharkRow {
        status: "error",
        ..TsharkRow::default()
    }
}

/// One tshark run over the mutant pcap. Returns (row, retry): retry is
/// true when the file was rejected file-level (Err outcome) and a
/// longer minimum record length might fix it.
#[allow(clippy::too_many_arguments)]
fn tshark_attempt(
    name: &str,
    parsed: &pcapfile::PcapFile,
    all_mutants: &[(usize, mutation::Mutation)],
    tshark_bin: &str,
    findings_dir: &Path,
    findings: &mut Vec<Finding>,
    min_len: usize,
) -> (TsharkRow, bool) {
    let mut row = TsharkRow::default();
    let mutants_pcap = mutants_pcap_path(findings_dir, name);
    let (file, written) = mutants_pcap_file(parsed, all_mutants, min_len);
    if written.is_empty() {
        row.status = "skipped";
        return (row, false);
    }
    let bytes = pcapfile::write_pcap(&file);
    if let Err(e) = std::fs::write(&mutants_pcap, &bytes) {
        row.status = "error";
        row.exit = None;
        findings.push(Finding {
            kind: "driver-error",
            protocol: name.into(),
            packet: 0,
            class: "-".into(),
            detail: format!("write {}", mutants_pcap.display()),
            msg: e.to_string(),
            data_hex: String::new(),
            repro: String::new(),
        });
        return (row, false);
    }

    let status = run_tshark_full(tshark_bin, &mutants_pcap, TSHARK_TIMEOUT);
    row.exit = status.exit;
    row.signal = status.signal;
    match status.outcome {
        TsharkOutcome::Ok => {
            row.status = "ok";
            let _ = std::fs::remove_file(&mutants_pcap);
            (row, false)
        }
        TsharkOutcome::Err => {
            // Non-signal non-zero exit: file-level rejection. Retry with
            // a bigger minimum record length (pseudo-header DLTs).
            (row, true)
        }
        TsharkOutcome::Crash | TsharkOutcome::Hang => {
            row.status = if status.outcome.is(TsharkOutcome::Crash) { "crash" } else { "hang" };
            let (bad, runs) = bisect_bad_packet(
                tshark_bin,
                &mutants_pcap,
                written.len(),
                &mutants_pcap,
            );
            row.bad_packet = bad;
            row.bisect_runs = runs;
            if let Some(idx) = bad {
                let pcap_pos = idx + 1; // 1-based position in the mutants pcap
                let idx = written[idx];
                let (pkt, m) = &all_mutants[idx];
                let repro = write_repro(findings_dir, name, *pkt, m, parsed);
                findings.push(Finding {
                    kind: if status.outcome.is(TsharkOutcome::Crash) {
                        "tshark-crash"
                    } else {
                        "tshark-hang"
                    },
                    protocol: name.into(),
                    packet: *pkt,
                    class: m.class.as_str().into(),
                    detail: m.detail.clone(),
                    msg: format!(
                        "stock tshark {} (signal {:?}, exit {:?}), first bad mutant {} of pcap ({} of {} kept)",
                        if status.outcome.is(TsharkOutcome::Crash) { "died" } else { "timed out" },
                        status.signal,
                        status.exit,
                        pcap_pos,
                        written.len(),
                        all_mutants.len()
                    ),
                    data_hex: hex_prefix(&m.data, 64),
                    repro,
                });
            } else {
                // The full run crashed but every prefix run was clean —
                // keep the whole mutant pcap as the repro.
                findings.push(Finding {
                    kind: if status.outcome.is(TsharkOutcome::Crash) {
                        "tshark-crash"
                    } else {
                        "tshark-hang"
                    },
                    protocol: name.into(),
                    packet: 0,
                    class: "-".into(),
                    detail: "full-file crash not reproducible by prefix".into(),
                    msg: format!("signal {:?}, exit {:?}", status.signal, status.exit),
                    data_hex: String::new(),
                    repro: mutants_pcap
                        .file_name()
                        .map(|f| f.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                });
            }
            (row, false)
        }
    }
}

struct TsharkStatus {
    outcome: TsharkOutcome,
    exit: Option<i32>,
    signal: Option<i32>,
}

enum TsharkOutcome {
    Ok,
    Err,
    Crash,
    Hang,
}

impl TsharkOutcome {
    fn is(&self, other: TsharkOutcome) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(&other)
    }
}

/// `tshark -V -r FILE` with a wall-clock deadline. Kills the child on
/// timeout (hang finding).
fn run_tshark_full(bin: &str, pcap: &Path, timeout: Duration) -> TsharkStatus {
    let mut child = match std::process::Command::new(bin)
        .arg("-V")
        .arg("-r")
        .arg(pcap)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            return TsharkStatus {
                outcome: TsharkOutcome::Err,
                exit: None,
                signal: None,
            }
        }
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return TsharkStatus {
                    outcome: classify_status(&status),
                    exit: status.code(),
                    signal: signal_of(&status),
                };
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return TsharkStatus {
                        outcome: TsharkOutcome::Hang,
                        exit: None,
                        signal: None,
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                return TsharkStatus {
                    outcome: TsharkOutcome::Err,
                    exit: None,
                    signal: None,
                };
            }
        }
    }
}

#[cfg(unix)]
fn signal_of(status: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal()
}

#[cfg(not(unix))]
fn signal_of(_status: &std::process::ExitStatus) -> Option<i32> {
    None
}

fn classify_status(status: &std::process::ExitStatus) -> TsharkOutcome {
    if status.success() {
        TsharkOutcome::Ok
    } else if signal_of(status).is_some() {
        TsharkOutcome::Crash
    } else {
        TsharkOutcome::Err
    }
}

/// `tshark -V -r FILE -c K` for the bisect: does a run of the first K
/// mutants already die (signal death or hang)? Returns None when the
/// probe could not run at all (treated as clean by the bisect caller).
fn tshark_prefix_dies(bin: &str, pcap: &Path, count: usize) -> Option<bool> {
    let mut child = std::process::Command::new(bin)
        .arg("-V")
        .arg("-r")
        .arg(pcap)
        .arg("-c")
        .arg(&count.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Some(!status.success());
            }
            Ok(None) => {
                if start.elapsed() > BISECT_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Some(true); // hang counts as "dies"
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Some(false),
        }
    }
}

/// Binary-search the first mutant packet (1-based count semantics for
/// `-c`) that kills tshark; returns its 0-based index into
/// `all_mutants` and the number of probe runs.
fn bisect_bad_packet(
    bin: &str,
    pcap: &Path,
    total: usize,
    _full: &Path,
) -> (Option<usize>, usize) {
    let mut runs = 0usize;
    // Invariant: `lo` is clean, every count > `hi` dies (probed or the
    // full run). Start: 0 is clean by definition.
    let mut lo = 0usize;
    let mut hi = total;
    while lo < hi {
        let mid = lo + (hi - lo) / 2 + 1; // upper mid: probe [1..=mid]
        runs += 1;
        match tshark_prefix_dies(bin, pcap, mid) {
            // Some(false) = ran clean; None = probe could not run (treat
            // as clean — the full-run crash still stands as a finding)
            None | Some(false) => lo = mid,
            Some(true) => hi = mid - 1,
        }
    }
    // `lo` = largest clean prefix; the crash packet is lo+1 (1-based) →
    // index lo, unless the whole file died only at the very end.
    if lo >= total {
        return (None, runs);
    }
    (Some(lo), runs)
}

/// One-packet repro pcap holding just the offending mutant (plus the
/// original for context), named for the finding.
fn write_repro(
    findings_dir: &Path,
    name: &str,
    packet: usize,
    m: &mutation::Mutation,
    parsed: &pcapfile::PcapFile,
) -> String {
    let base = format!(
        "{}-pkt{}-{}.pcap",
        name,
        packet,
        m.class.as_str()
    );
    let mut path = findings_dir.join(base);
    let mut n = 1usize;
    while path.exists() {
        n += 1;
        path = findings_dir.join(format!("{}-pkt{}-{}-{}.pcap", name, packet, m.class.as_str(), n));
    }
    let mut file = clone_shell(parsed);
    // [original, mutant]: reviewers see the diff at a glance
    file.packets.push(record_of(parsed, packet));
    file.packets.push(mutant_record(parsed, packet, m));
    let bytes = pcapfile::write_pcap(&file);
    if std::fs::write(&path, bytes).is_err() {
        return String::new();
    }
    path.file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn clone_shell(parsed: &pcapfile::PcapFile) -> pcapfile::PcapFile {
    // Always emit a CLASSIC pcap: the tshark oracle reads the link type
    // and packet bytes only, while a pcapng re-emit needs the original
    // raw blocks (IDBs etc.) a mutants/repro file does not carry — an
    // IDB-less pcapng makes stock tshark exit 14 (file format error).
    pcapfile::PcapFile {
        format: pcapfile::FileFormat::Pcap,
        byte_order: parsed.byte_order,
        precision: parsed.precision,
        global_header: parsed.global_header.or(Some(pcapfile::PcapGlobalHeader {
            version_major: 2,
            version_minor: 4,
            thiszone: 0,
            sigfigs: 0,
            snaplen: 262144,
            link_type: parsed.link_type(),
        })),
        link_types: parsed.link_types.clone(),
        tsresol: parsed.tsresol.clone(),
        packets: Vec::new(),
        blocks: Vec::new(),
        trailing: Vec::new(),
    }
}

fn record_of(parsed: &pcapfile::PcapFile, i: usize) -> pcapfile::PacketRecord {
    let r = &parsed.packets[i];
    pcapfile::PacketRecord {
        ts_sec: r.ts_sec,
        ts_frac: r.ts_frac,
        incl_len: r.data.len() as u32,
        orig_len: r.orig_len,
        data: r.data.clone(),
        truncated: false,
        interface: r.interface,
        precision: r.precision,
    }
}

fn mutant_record(
    parsed: &pcapfile::PcapFile,
    i: usize,
    m: &mutation::Mutation,
) -> pcapfile::PacketRecord {
    let r = &parsed.packets[i];
    pcapfile::PacketRecord {
        ts_sec: r.ts_sec,
        ts_frac: r.ts_frac,
        incl_len: m.data.len() as u32,
        orig_len: m.data.len() as u32,
        data: m.data.clone(),
        truncated: false,
        interface: r.interface,
        precision: r.precision,
    }
}

fn mutants_pcap_path(findings_dir: &Path, name: &str) -> PathBuf {
    findings_dir.join(format!("{}-mutants.pcap", name))
}

/// A pcap holding every mutant at least `min_len` bytes long (the
/// pseudo-header filter), used for the tshark run and deleted when
/// clean. Returns the pcap plus `written`: written-record index →
/// index into `all_mutants` (the bisect maps back through it).
fn mutants_pcap_file(
    parsed: &pcapfile::PcapFile,
    all_mutants: &[(usize, mutation::Mutation)],
    min_len: usize,
) -> (pcapfile::PcapFile, Vec<usize>) {
    let mut file = clone_shell(parsed);
    let mut written = Vec::new();
    for (i, (_, m)) in all_mutants.iter().enumerate() {
        if m.data.len() < min_len {
            continue;
        }
        file.packets.push(pcapfile::PacketRecord {
            ts_sec: 0,
            ts_frac: 0,
            incl_len: m.data.len() as u32,
            orig_len: m.data.len() as u32,
            data: m.data.clone(),
            truncated: false,
            interface: 0,
            precision: file.precision,
        });
        written.push(i);
    }
    (file, written)
}

fn hex_prefix(data: &[u8], max: usize) -> String {
    let take = data.len().min(max);
    let mut s = String::with_capacity(take * 3);
    for (i, b) in data[..take].iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02x}", b));
    }
    if data.len() > take {
        s.push_str(" …");
    }
    s
}

fn emit_report(report: &MutationReport, report_path: Option<&Path>, json: bool) -> Result<()> {
    let text = render_text(report);
    if let Some(path) = report_path {
        std::fs::write(path, &text)
            .with_context(|| format!("writing report {}", path.display()))?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        let mut out = std::io::stdout();
        out.write_all(text.as_bytes())?;
    }
    Ok(())
}

fn render_text(report: &MutationReport) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    writeln!(
        s,
        "mutation corpus (classes: {})",
        report.classes.join(", ")
    )
    .unwrap();
    writeln!(
        s,
        "protocols: {}, packets: {}, mutants: {}, survived: {}",
        report.protocols_scanned, report.packets, report.mutants, report.survived
    )
    .unwrap();
    writeln!(s, "findings: {}", report.findings.len()).unwrap();
    if !report.findings.is_empty() {
        writeln!(s).unwrap();
        writeln!(s, "FINDINGS").unwrap();
        for f in &report.findings {
            writeln!(
                s,
                "  [{}] {} packet {} ({}: {}) — {}{}",
                f.kind,
                f.protocol,
                f.packet,
                f.class,
                f.detail,
                f.msg,
                if f.repro.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", f.repro)
                }
            )
            .unwrap();
            if !f.data_hex.is_empty() {
                writeln!(s, "      {}", f.data_hex).unwrap();
            }
        }
    }
    if !report.rows.is_empty() {
        writeln!(s).unwrap();
        writeln!(
            s,
            "{:<28} {:>8} {:>8} {:>8} {:>6}  {}",
            "protocol", "pkts", "mutants", "surv", "panic", "tshark"
        )
        .unwrap();
        for r in &report.rows {
            let panics = report
                .findings
                .iter()
                .filter(|f| f.kind == "p2-panic" && f.protocol == r.protocol)
                .count();
            writeln!(
                s,
                "{:<28} {:>8} {:>8} {:>8} {:>6}  {}{}",
                r.protocol,
                r.packets,
                r.mutants,
                r.survived,
                panics,
                r.tshark.status,
                r.tshark
                    .bad_packet
                    .map(|p| format!("@{}", p))
                    .unwrap_or_default()
            )
            .unwrap();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bisect_finds_first_bad_packet() {
        // Simulated by the invariant math only — no tshark in unit tests.
        // total=7, crash at packet index 3 (1-based count 4):
        // probes: mid=4 dies → hi=3; mid=2 clean → lo=2; mid=3 clean → lo=3 → lo==hi
        // We assert the loop structure via a pure reimplementation:
        fn bisect(total: usize, first_bad: usize) -> (Option<usize>, usize) {
            let dies = |count: usize| count > first_bad; // first_bad is 0-based index; run of 1..=count crashes iff count > first_bad
            let mut runs = 0;
            let mut lo = 0usize;
            let mut hi = total;
            while lo < hi {
                let mid = lo + (hi - lo) / 2 + 1;
                runs += 1;
                if dies(mid) {
                    hi = mid - 1;
                } else {
                    lo = mid;
                }
            }
            if lo >= total {
                return (None, runs);
            }
            (Some(lo), runs)
        }
        assert_eq!(bisect(7, 3), (Some(3), 3));
        assert_eq!(bisect(7, 0), (Some(0), 3));
        assert_eq!(bisect(1, 0), (Some(0), 1));
        // crash only with the full file (index == total-1)
        assert_eq!(bisect(8, 7), (Some(7), 3));
        // never dies: lo climbs to total
        assert_eq!(bisect(4, usize::MAX), (None, 2));
    }
}
