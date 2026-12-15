//! Value-driven round trip: pcap → P2 parse (PacketIR) → serialize → compare
//! (pcap round-trip plan Phase 4).
//!
//! Tiers per (protocol, pcap) — plan §3.5:
//!
//! | Tier         | Meaning                                                      |
//! |--------------|--------------------------------------------------------------|
//! | ByteExact    | packet bytes identical, all records                          |
//! | FieldExact   | bytes differ but all IR field values + payload match         |
//! | Fail         | field values or payload differ                               |
//! | Passthrough  | protocol describes no fields; round trip is a byte copy      |
//!
//! The gate metric counts ByteExact only. A flipped payload byte in an
//! otherwise exact packet must land on `Fail` (gate sanity, tested below).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::packet_ir::LayerInstance;
use crate::packet_parser::{self, P2Context};
use crate::pcapfile;
use crate::SourcePaths;

/// Per-(protocol, pcap) round-trip tier (plan §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundtripTier {
    ByteExact,
    FieldExact,
    Fail,
    Passthrough,
}

impl RoundtripTier {
    /// Worst-of ordering: Fail < FieldExact < ByteExact (Passthrough is
    /// orthogonal — files with no described fields).
    fn worst(self, other: RoundtripTier) -> RoundtripTier {
        use RoundtripTier::*;
        match (self, other) {
            (Fail, _) | (_, Fail) => Fail,
            (FieldExact, _) | (_, FieldExact) => FieldExact,
            _ => ByteExact,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RoundtripTier::ByteExact => "byte_exact",
            RoundtripTier::FieldExact => "field_exact",
            RoundtripTier::Fail => "fail",
            RoundtripTier::Passthrough => "passthrough",
        }
    }
}

/// Where a round trip first diverged.
#[derive(Debug, Clone, Serialize)]
pub struct DiffSite {
    /// First differing byte index within the packet
    pub byte: usize,
    /// Layer containing that byte (or "payload" / "serializer")
    pub layer: String,
    /// Field containing that byte's bit, when one does
    pub field: Option<String>,
    /// Bit within the field (0 = MSB)
    pub bit_in_field: u32,
    /// Side-by-side hex window around the first differing byte
    pub hexdiff: String,
}

/// Verdict for one record.
#[derive(Debug, Clone, Serialize)]
pub struct RecordVerdict {
    pub record: usize,
    pub tier: RoundtripTier,
    pub layers: usize,
    /// Layer protocol names in this record (outermost first)
    pub layer_names: Vec<String>,
    pub field_values: usize,
    pub original_len: usize,
    pub emitted_len: usize,
    pub first_diff: Option<DiffSite>,
    /// Serializer refused the IR (coverage/tiling bug) — counts as Fail
    pub error: Option<String>,
}

/// Verdict for a whole file.
#[derive(Debug, Clone, Serialize)]
pub struct FileVerdict {
    pub path: String,
    pub records: usize,
    pub tier: RoundtripTier,
    pub byte_exact: usize,
    pub field_exact: usize,
    pub failed: usize,
    /// Field values extracted across all records (0 → Passthrough)
    pub field_values: usize,
    /// Whether the protocol's own layer appeared in the parse (set by the
    /// per-protocol scan; a byte-exact file without it is a byte copy that
    /// never exercised the target — NL_Diag_* on a netlink capture)
    #[serde(default = "default_true")]
    pub target_layer: bool,
    pub verdicts: Vec<RecordVerdict>,
}

fn default_true() -> bool {
    true
}

/// Round trip one record: parse (P2) → serialize (preserve) → compare.
pub(crate) fn roundtrip_record(
    data: &[u8],
    link_type: u32,
    ctx: &P2Context,
) -> (RecordVerdict, Vec<u8>) {
    let layers = packet_parser::parse_packet(data, link_type, ctx);
    let field_values: usize = layers.iter().map(|l| l.fields.len()).sum();
    let payload_start = layers
        .last()
        .map(|l| l.offset_bytes + l.raw.0.len())
        .unwrap_or(0);
    let payload = &data[payload_start.min(data.len())..];

    let tier_of = |emitted: &[u8], layers2: &[LayerInstance]| -> RoundtripTier {
        if emitted == data {
            return RoundtripTier::ByteExact;
        }
        // Bytes differ: re-parse the emitted packet. All field values AND
        // the payload surviving means only undescribed header bytes
        // (framing/padding) differ → FieldExact.
        let payload2_start = layers2
            .last()
            .map(|l| l.offset_bytes + l.raw.0.len())
            .unwrap_or(0);
        let payload2 = &emitted[payload2_start.min(emitted.len())..];
        let fields_match = layers.len() == layers2.len()
            && layers
                .iter()
                .zip(layers2.iter())
                .all(|(a, b)| a.protocol == b.protocol && a.fields == b.fields);
        if fields_match && payload == payload2 {
            RoundtripTier::FieldExact
        } else {
            RoundtripTier::Fail
        }
    };

    let (verdict, emitted) =
        match packet_parser::serialize_packet_preserve(&layers, payload, data.len()) {
            Ok(emitted) => {
                let layers2 = packet_parser::parse_packet(&emitted, link_type, ctx);
                let tier = tier_of(&emitted, &layers2);
                let first_diff = if tier == RoundtripTier::ByteExact {
                    None
                } else {
                    diff_site(data, &emitted, &layers)
                };
                (
                    RecordVerdict {
                        record: 0,
                        tier,
                        layers: layers.len(),
                        layer_names: layers.iter().map(|l| l.protocol.clone()).collect(),
                        field_values,
                        original_len: data.len(),
                        emitted_len: emitted.len(),
                        first_diff,
                        error: None,
                    },
                    emitted,
                )
            }
            Err(e) => (
                RecordVerdict {
                    record: 0,
                    tier: RoundtripTier::Fail,
                    layers: layers.len(),
                    layer_names: layers.iter().map(|l| l.protocol.clone()).collect(),
                    field_values,
                    original_len: data.len(),
                    emitted_len: 0,
                    first_diff: None,
                    error: Some(e),
                },
                Vec::new(),
            ),
        };
    (verdict, emitted)
}

/// Locate the first differing byte and describe it: layer, field, bit.
fn diff_site(
    original: &[u8],
    emitted: &[u8],
    layers: &[LayerInstance],
) -> Option<DiffSite> {
    let max_len = original.len().max(emitted.len());
    let byte = (0..max_len).find(|&i| original.get(i) != emitted.get(i))?;
    let layer = layers
        .iter()
        .find(|l| byte >= l.offset_bytes && byte < l.offset_bytes + l.raw.0.len());
    let (layer_name, field, bit_in_field) = match layer {
        Some(l) => {
            let bit_in_layer = ((byte - l.offset_bytes) * 8) as u32;
            let fv = l.fields.iter().find(|f| {
                f.offset_bits <= bit_in_layer && bit_in_layer < f.offset_bits + f.size_bits
            });
            match fv {
                Some(f) => (
                    l.protocol.clone(),
                    Some(f.name.clone()),
                    bit_in_layer - f.offset_bits,
                ),
                None => (l.protocol.clone(), None, bit_in_layer % 8),
            }
        }
        None => ("payload".to_string(), None, ((byte * 8) % 8) as u32),
    };
    Some(DiffSite {
        byte,
        layer: layer_name,
        field,
        bit_in_field,
        hexdiff: hex_window(original, emitted, byte),
    })
}

/// Side-by-side hex window (8 bytes before, 8 after the differing byte).
fn hex_window(a: &[u8], b: &[u8], at: usize) -> String {
    let start = at.saturating_sub(8);
    let end = (at + 9).min(a.len().max(b.len()));
    let fmt = |buf: &[u8]| -> String {
        (start..end)
            .map(|i| match buf.get(i) {
                Some(v) => format!("{:02x}", v),
                None => "--".to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    format!("orig [{}] {:<48}\nemit [{}] {}", start, fmt(a), start, fmt(b))
}

/// Round trip every record of a pcap file; assign the file tier.
pub(crate) fn roundtrip_file(pcap: &Path, paths: &SourcePaths) -> Result<FileVerdict> {
    let bytes = std::fs::read(pcap)
        .with_context(|| format!("reading {}", pcap.display()))?;
    let parsed = pcapfile::read_pcap(&bytes)
        .map_err(|e| anyhow::anyhow!("parsing {}: {}", pcap.display(), e))?;
    let ctx = P2Context::new(paths);
    let link_type = parsed.link_type();

    let mut verdicts = Vec::with_capacity(parsed.packets.len());
    let mut byte_exact = 0usize;
    let mut field_exact = 0usize;
    let mut failed = 0usize;
    let mut field_values = 0usize;
    let mut tier = RoundtripTier::ByteExact;
    let mut any_fields = false;

    for (i, rec) in parsed.packets.iter().enumerate() {
        let (mut v, _) = roundtrip_record(&rec.data, link_type, &ctx);
        v.record = i;
        match v.tier {
            RoundtripTier::ByteExact => byte_exact += 1,
            RoundtripTier::FieldExact => field_exact += 1,
            _ => failed += 1,
        }
        field_values += v.field_values;
        any_fields |= v.field_values > 0;
        tier = tier.worst(v.tier);
        verdicts.push(v);
    }

    if !any_fields {
        // No described fields anywhere: the round trip is a byte copy by
        // construction (plan §3.5 Passthrough)
        tier = if failed == 0 {
            RoundtripTier::Passthrough
        } else {
            RoundtripTier::Fail
        };
    }

    Ok(FileVerdict {
        path: pcap.display().to_string(),
        records: parsed.packets.len(),
        tier,
        byte_exact,
        field_exact,
        failed,
        field_values,
        target_layer: true,
        verdicts,
    })
}

/// Honesty gate: a byte-exact file whose parse never produced the
/// protocol's own layer is a byte copy (payload passthrough), not a round
/// trip of the target. NL_Diag_* resolves to a netlink capture that parses
/// only the Netlink layer; iSCSI stops at TCP; the OMI trading captures
/// ride arbitrary per-capture ports no static route can match. Those
/// protocols must not claim ByteExact.
pub(crate) fn enforce_target_layer(mut fv: FileVerdict, canonical: &str) -> FileVerdict {
    let key = crate::generator::route_key(canonical);
    let found = fv
        .verdicts
        .iter()
        .any(|v| v.layer_names.iter().any(|l| crate::generator::route_key(l) == key));
    if !found && fv.tier == RoundtripTier::ByteExact {
        fv.tier = RoundtripTier::Passthrough;
    }
    fv.target_layer = found;
    fv
}

/// Cache entry (mirrors validation_cache.json's shape).
#[derive(Debug, Clone, Serialize)]
pub struct RoundtripCacheEntry {
    pub tier: String,
    /// Whether the protocol's own layer appeared in the parse (a ByteExact
    /// verdict without this is a byte copy that never exercised the target)
    pub target_layer: bool,
    pub template: String,
    pub records: usize,
    pub byte_exact: usize,
    pub field_exact: usize,
    pub fail: usize,
    pub field_values: usize,
    pub timestamp: String,
}

fn roundtrip_cache_path() -> PathBuf {
    std::env::var("PROTO_AUDIT_ROUNDTRIP_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let mut p = std::env::current_dir().unwrap_or_default();
            p.push("roundtrip_cache.json");
            p
        })
}

/// `--proto all` (or a single name): resolve each protocol's template and
/// round-trip it. Gate: ByteExact share of measured protocols.
pub(crate) fn serialize_scan_mode(
    proto: &str,
    tier_filter: &str,
    gate: f64,
    min_byte_exact: usize,
    update_cache: bool,
    report: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let manifest = crate::commands::build_pcap_manifest(paths);

    if proto != "all" {
        let pcap = crate::commands::roundtrip_pcap_for(&manifest, proto, paths)
            .with_context(|| format!("no round-trippable pcap found for {}", proto))?;
        let fv = roundtrip_file(&pcap, paths)?;
        let text = render_single(proto, &fv);
        emit(&text, &serde_json::to_value(&fv)?, report, json_output)?;
        return Ok(());
    }

    // Enumerate curated protocols that have a template (mirrors validate).
    let tier_filter = crate::discovery::TierFilter::from_str(tier_filter);
    let discovery_state = crate::discovery::DiscoveryState::load_from_env();
    let discovered = crate::discovery::all_protocols(&discovery_state);
    let candidates: Vec<String> = discovered
        .iter()
        .filter(|(_, dp)| tier_filter.matches(dp.tier))
        .map(|(name, _)| name.clone())
        .collect();

    // Resolve pcaps first (plan §3.6 order: hand template > OMI > xtcp2),
    // then round-trip in parallel.
    let mut with_template: Vec<(String, PathBuf)> = Vec::new();
    let mut no_template = 0usize;
    for name in &candidates {
        match crate::commands::roundtrip_pcap_for(&manifest, name, paths) {
            Some(p) => with_template.push((name.clone(), p)),
            None => no_template += 1,
        }
    }

    eprintln!(
        "roundtrip --proto all: {} protocols, {} with pcaps (templates/OMI/xtcp2), {} without",
        candidates.len(),
        with_template.len(),
        no_template
    );

    let results: Vec<(String, FileVerdict)> = {
        use rayon::prelude::*;
        with_template
            .into_par_iter()
            .filter_map(|(name, path)| {
                let fv = roundtrip_file(&path, paths).ok()?;
                let fv = enforce_target_layer(fv, &name);
                Some((name, fv))
            })
            .collect()
    };
    // Keep the candidate order for stable reports
    let order: std::collections::HashMap<&str, usize> = candidates
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let mut results = results;
    results.sort_by_key(|(n, _)| order.get(n.as_str()).copied().unwrap_or(usize::MAX));

    let counts = |t: RoundtripTier| results.iter().filter(|(_, fv)| fv.tier == t).count();
    let byte_exact = counts(RoundtripTier::ByteExact);
    let field_exact = counts(RoundtripTier::FieldExact);
    let passthrough = counts(RoundtripTier::Passthrough);
    let failed = counts(RoundtripTier::Fail);
    let measured = results.len();
    let pct = if measured > 0 {
        byte_exact as f64 / measured as f64 * 100.0
    } else {
        0.0
    };

    let text = render_scan(
        measured,
        no_template,
        byte_exact,
        field_exact,
        passthrough,
        failed,
        pct,
        gate,
        &results,
    );
    let json = serde_json::json!({
        "measured": measured,
        "no_template": no_template,
        "byte_exact": byte_exact,
        "field_exact": field_exact,
        "passthrough": passthrough,
        "fail": failed,
        "byte_exact_pct": pct,
        "gate": gate,
        "gate_pass": pct >= gate,
        "entries_detail": results.iter().map(|(n, fv)| serde_json::json!({
            "protocol": n,
            "tier": fv.tier,
            "target_layer": fv.target_layer,
            "template": fv.path,
            "records": fv.records,
            "byte_exact": fv.byte_exact,
            "field_exact": fv.field_exact,
            "fail": fv.failed,
            "field_values": fv.field_values,
        })).collect::<Vec<_>>(),
    });

    if update_cache {
        let timestamp = crate::commands::chrono_timestamp();
        let cache: BTreeMap<String, RoundtripCacheEntry> = results
            .iter()
            .map(|(name, fv)| {
                (
                    name.clone(),
                    RoundtripCacheEntry {
                        tier: fv.tier.as_str().to_string(),
                        target_layer: fv.target_layer,
                        template: fv
                            .path
                            .rsplit('/')
                            .next()
                            .unwrap_or(&fv.path)
                            .to_string(),
                        records: fv.records,
                        byte_exact: fv.byte_exact,
                        field_exact: fv.field_exact,
                        fail: fv.failed,
                        field_values: fv.field_values,
                        timestamp: timestamp.clone(),
                    },
                )
            })
            .collect();
        let path = roundtrip_cache_path();
        std::fs::write(&path, serde_json::to_string_pretty(&cache)?)
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!("  roundtrip cache written to {}", path.display());
    }

    emit(&text, &json, report, json_output)?;

    // Ratchet: at least `min_byte_exact` protocols ByteExact (the checked-in
    // roundtrip_baseline; the 80% gate stays the Phase 5 target)
    if byte_exact < min_byte_exact {
        anyhow::bail!(
            "ROUNDTRIP RATCHET FAILED: {} byte-exact < baseline {}",
            byte_exact,
            min_byte_exact
        );
    }
    if pct < gate {
        anyhow::bail!(
            "ROUNDTRIP GATE FAILED: {:.1}% byte-exact < {:.1}% ({} target-missing of {} passthrough, {} fail, {} field_exact)",
            pct,
            gate,
            results.iter().filter(|(_, fv)| !fv.target_layer).count(),
            passthrough,
            failed,
            field_exact
        );
    }
    Ok(())
}

fn emit(text: &str, json: &serde_json::Value, report: Option<&Path>, json_output: bool) -> Result<()> {
    if let Some(path) = report {
        std::fs::write(path, text)?;
        let mut jp = path.as_os_str().to_os_string();
        jp.push(".json");
        std::fs::write(PathBuf::from(jp), serde_json::to_string_pretty(json)?)?;
        eprintln!("  report written to {}", path.display());
    }
    if json_output {
        println!("{}", serde_json::to_string_pretty(json)?);
    } else {
        println!("{}", text);
    }
    Ok(())
}

/// Single-file renderer for the `--stage serialize` path: the protocol is
/// the template's own name.
pub(crate) fn render_single_for_stage(fv: &FileVerdict) -> String {
    let name = fv
        .path
        .rsplit('/')
        .next()
        .unwrap_or(&fv.path)
        .trim_end_matches(".pcap")
        .to_string();
    render_single(&name, fv)
}

fn render_single(proto: &str, fv: &FileVerdict) -> String {
    let mut s = format!(
        "{} — round trip (serialize stage): {}\n",
        fv.path, proto
    );
    s.push_str(&format!(
        "  tier: {}  records: {} (byte-exact {}, field-exact {}, fail {})\n",
        fv.tier.as_str(),
        fv.records,
        fv.byte_exact,
        fv.field_exact,
        fv.failed
    ));
    for v in &fv.verdicts {
        s.push_str(&format!(
            "  record {}: {} layers, {} field values, {:?} ({} -> {} bytes)\n",
            v.record,
            v.layers,
            v.field_values,
            v.tier.as_str(),
            v.original_len,
            v.emitted_len
        ));
        if let Some(ref e) = v.error {
            s.push_str(&format!("    serializer error: {}\n", e));
        }
        if let Some(ref d) = v.first_diff {
            s.push_str(&format!(
                "    first diff: byte {} in {}{}@bit {} — {}\n",
                d.byte,
                d.layer,
                d.field
                    .as_ref()
                    .map(|f| format!(".{}", f))
                    .unwrap_or_default(),
                d.bit_in_field,
                d.hexdiff
            ));
        }
    }
    s
}

fn render_scan(
    measured: usize,
    no_template: usize,
    byte_exact: usize,
    field_exact: usize,
    passthrough: usize,
    failed: usize,
    pct: f64,
    gate: f64,
    results: &[(String, FileVerdict)],
) -> String {
    let mut s = String::from(
        "proto-audit roundtrip --proto all — pcap → PacketIR → pcap, byte-exact comparison\n",
    );
    s.push_str(&format!(
        "measured: {} protocols with templates ({} without)\n",
        measured, no_template
    ));
    s.push_str(&format!(
        "byte_exact: {} ({:.1}%)  field_exact: {}  passthrough: {}  fail: {}\n",
        byte_exact, pct, field_exact, passthrough, failed
    ));
    s.push_str(&format!(
        "  passthrough split: target-missing {} / 0-field-with-target {}\n",
        results.iter().filter(|(_, fv)| fv.tier == RoundtripTier::Passthrough && !fv.target_layer).count(),
        results.iter().filter(|(_, fv)| fv.tier == RoundtripTier::Passthrough && fv.target_layer).count(),
    ));
    s.push_str(&format!(
        "gate: {:.1}% byte-exact — {}\n\n",
        gate,
        if pct >= gate { "PASS" } else { "FAIL" }
    ));
    s.push_str(&format!(
        "{:<24} {:<28} {:<12} {:>7} {:>4} {:>4} {:>4} {:>6}\n",
        "protocol", "template", "tier", "recs", "be", "fe", "bad", "flds"
    ));
    for (name, fv) in results {
        let template = fv.path.rsplit('/').next().unwrap_or(&fv.path);
        s.push_str(&format!(
            "{:<24} {:<28} {:<12} {:>7} {:>4} {:>4} {:>4} {:>6}\n",
            truncate(name, 24),
            truncate(template, 28),
            fv.tier.as_str(),
            fv.records,
            fv.byte_exact,
            fv.field_exact,
            fv.failed,
            fv.field_values
        ));
    }
    s
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max.saturating_sub(1)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths() -> crate::SourcePaths {
        // Default paths: no external sources → the embedded defs drive
        // Ethernet/IPv4/UDP and the payload passes through verbatim
        crate::SourcePaths::default()
    }

    fn template(name: &str) -> Option<PathBuf> {
        let local = PathBuf::from("pcap_templates").join(name);
        if local.exists() {
            return Some(local);
        }
        let from_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("pcap_templates").join(name);
        from_manifest.exists().then_some(from_manifest)
    }

    /// dns.pcap round trips byte-exact through the value-driven serializer.
    #[test]
    fn dns_template_round_trips_byte_exact() {
        let pcap = template("dns.pcap").expect("dns.pcap template");
        let fv = roundtrip_file(&pcap, &test_paths()).expect("round trip dns.pcap");
        assert!(fv.field_values > 0, "DNS fields should be extracted");
        assert_eq!(fv.tier, RoundtripTier::ByteExact, "dns.pcap: {:?}", fv.verdicts);
    }

    /// Gate sanity (plan §3.5): flipping one payload byte of an otherwise
    /// exact round trip must flip the result to FAIL.
    #[test]
    fn flipped_payload_byte_fails() {
        let pcap = template("dns.pcap").expect("dns.pcap template");
        let bytes = std::fs::read(&pcap).unwrap();
        let parsed = pcapfile::read_pcap(&bytes).unwrap();
        let paths = test_paths();
        let ctx = P2Context::new(&paths);
        let rec = &parsed.packets[0];
        let link_type = parsed.link_type();

        // Baseline: byte-exact
        let (v, emitted) = roundtrip_record(&rec.data, link_type, &ctx);
        assert_eq!(v.tier, RoundtripTier::ByteExact);

        // Flip a payload byte of the ORIGINAL and re-run: the round trip is
        // a function, so this stays ByteExact — the real gate sanity is the
        // flipped EMITTED side (a serializer bug must be caught).
        let layers = packet_parser::parse_packet(&rec.data, link_type, &ctx);
        let payload_start = layers
            .last()
            .map(|l| l.offset_bytes + l.raw.0.len())
            .unwrap_or(0);
        assert!(payload_start < rec.data.len(), "dns.pcap needs a payload region");
        let mut mutated = rec.data.clone();
        let flip_at = rec.data.len() - 1;
        mutated[flip_at] ^= 0x01;

        let layers_m = packet_parser::parse_packet(&mutated, link_type, &ctx);
        let payload_m = &mutated[payload_start..];
        let emitted_m =
            packet_parser::serialize_packet_preserve(&layers_m, payload_m, mutated.len())
                .expect("serialize mutated");
        assert_ne!(emitted_m, rec.data, "mutation must change the output");

        // The mutated emission stands in for a buggy serializer's output.
        // Classify it against the ORIGINAL record: headers describe the same
        // field values, but a payload byte differs → must be FAIL, never
        // FieldExact (framing/padding only) — gate sanity, plan §3.5.
        let layers_orig = packet_parser::parse_packet(&rec.data, link_type, &ctx);
        let payload_orig_start = layers_orig
            .last()
            .map(|l| l.offset_bytes + l.raw.0.len())
            .unwrap_or(0);
        let payload_orig = &rec.data[payload_orig_start..];
        let layers2 = packet_parser::parse_packet(&emitted_m, link_type, &ctx);
        let payload2_start = layers2
            .last()
            .map(|l| l.offset_bytes + l.raw.0.len())
            .unwrap_or(0);
        let payload2 = &emitted_m[payload2_start..];
        let fields_match = layers_orig.len() == layers2.len()
            && layers_orig
                .iter()
                .zip(layers2.iter())
                .all(|(a, b)| a.protocol == b.protocol && a.fields == b.fields);
        let is_field_exact = fields_match && payload_orig == payload2;
        assert!(
            !is_field_exact,
            "a flipped payload byte must classify as Fail, not FieldExact"
        );

        // And the diff site names the payload
        let site = diff_site(&rec.data, &emitted_m, &layers_orig).expect("diff site");
        assert_eq!(site.layer, "payload");
        assert!(site.hexdiff.contains("orig"));
    }

    /// The honesty gate: byte-exact without the protocol's own layer is
    /// Passthrough, not ByteExact.
    #[test]
    fn target_layer_demotes_byte_exact() {
        let mk = |names: Vec<&str>, tier: RoundtripTier| FileVerdict {
            path: "t.pcap".into(),
            records: 1,
            tier,
            byte_exact: 1,
            field_exact: 0,
            failed: 0,
            field_values: 3,
            target_layer: true,
            verdicts: vec![RecordVerdict {
                record: 0,
                tier,
                layers: names.len(),
                layer_names: names.iter().map(|s| s.to_string()).collect(),
                field_values: 3,
                original_len: 10,
                emitted_len: 10,
                first_diff: None,
                error: None,
            }],
        };
        // Target present: tier survives
        let fv = enforce_target_layer(
            mk(vec!["Ethernet", "IPv4", "UDP", "DNS"], RoundtripTier::ByteExact),
            "DNS",
        );
        assert_eq!(fv.tier, RoundtripTier::ByteExact);
        assert!(fv.target_layer);
        // Target absent: demoted to Passthrough
        let fv = enforce_target_layer(
            mk(vec!["Ethernet", "IPv4", "UDP"], RoundtripTier::ByteExact),
            "DNS",
        );
        assert_eq!(fv.tier, RoundtripTier::Passthrough);
        assert!(!fv.target_layer);
        // Fail stays Fail (a real failure is never softened)
        let fv = enforce_target_layer(mk(vec!["Ethernet"], RoundtripTier::Fail), "DNS");
        assert_eq!(fv.tier, RoundtripTier::Fail);
    }

    /// Worst-of tier ordering.
    #[test]
    fn tier_worst_of() {
        use RoundtripTier::*;
        assert_eq!(ByteExact.worst(FieldExact), FieldExact);
        assert_eq!(FieldExact.worst(ByteExact), FieldExact);
        assert_eq!(ByteExact.worst(Fail), Fail);
        assert_eq!(Fail.worst(ByteExact), Fail);
        assert_eq!(ByteExact.worst(ByteExact), ByteExact);
    }

    /// Serializer refuses IR that does not tile the packet.
    #[test]
    fn serializer_rejects_holes() {
        use crate::packet_ir::HexBytes;
        let layer = LayerInstance {
            protocol: "Eth".into(),
            dissector: None,
            offset_bytes: 2, // hole: expected 0
            len_bytes: 2,
            fields: vec![],
            raw: HexBytes(vec![0, 0]),
        };
        let err = packet_parser::serialize_packet_preserve(&[layer], &[], 4)
            .expect_err("hole must be rejected");
        assert!(err.contains("coverage hole"), "{}", err);
    }
}
