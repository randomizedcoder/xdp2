use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::{
    comparator,
    discovery::{self, DiscoveryState, TierFilter},
    extractors, generator, ir, name_mapping, type_mapping, SourcePaths,
};

use super::helpers::*;

pub(crate) fn cmd_corpus_parse(
    pcap_path: &std::path::Path,
    proto_filter: Option<&str>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    // Step 1: Run tshark on the PCAP
    let xml = extractors::tshark::run_tshark(pcap_path, &paths.tshark_bin, 100)
        .context("running tshark on PCAP")?;
    let packets = extractors::tshark::parse_pdml(&xml)
        .context("parsing tshark PDML")?;
    eprintln!("  [1/3] tshark parsed {} packet(s)", packets.len());

    // Step 2: Run Scapy on the PCAP
    let helper = paths
        .scapy_helper
        .clone()
        .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
    let scapy_output = std::process::Command::new(&paths.python)
        .arg(&helper)
        .arg("--dissect-pcap")
        .arg(pcap_path)
        .output()
        .context("running scapy dissect-pcap")?;

    if !scapy_output.status.success() {
        let stderr = String::from_utf8_lossy(&scapy_output.stderr);
        anyhow::bail!("scapy dissect-pcap failed: {}", stderr.trim());
    }

    let scapy_json: Vec<serde_json::Value> =
        serde_json::from_slice(&scapy_output.stdout)
            .context("parsing scapy dissect-pcap JSON")?;
    eprintln!("  [2/3] Scapy parsed {} packet(s)", scapy_json.len());

    // Step 3: Compare field values per layer
    let mut all_comparisons: Vec<serde_json::Value> = Vec::new();
    let num_packets = packets.len().min(scapy_json.len());

    for pkt_idx in 0..num_packets {
        // Build tshark layer map: protocol_name → field_values
        let tshark_layers = &packets[pkt_idx];
        let scapy_pkt = &scapy_json[pkt_idx];
        let scapy_layers = scapy_pkt["layers"].as_array();

        if scapy_layers.is_none() {
            continue;
        }
        let scapy_layers = scapy_layers.unwrap();

        // For each Scapy layer, try to find matching tshark layer and compare
        for scapy_layer in scapy_layers {
            let layer_name = scapy_layer["layer"].as_str().unwrap_or("");
            let scapy_fields = scapy_layer["fields"].as_object();
            if scapy_fields.is_none() {
                continue;
            }

            // Map Scapy class name to canonical name
            let canonical = name_mapping::find_by_scapy_name(layer_name)
                .map(|n| n.canonical.to_string())
                .unwrap_or_else(|| layer_name.to_string());

            // Apply filter if specified
            if let Some(filter) = proto_filter {
                if canonical.to_lowercase() != filter.to_lowercase() {
                    continue;
                }
            }

            // Find matching tshark dissector
            let tshark_dissector = name_mapping::find_by_canonical(&canonical)
                .and_then(|n| n.tshark.map(|s| s.to_string()));

            let tshark_fields_map: std::collections::BTreeMap<String, String> =
                if let Some(ref dissector) = tshark_dissector {
                    // Find matching tshark protocol layer in this packet
                    let tshark_layer = tshark_layers.iter().find(|p| p.name == *dissector);
                    if let Some(layer) = tshark_layer {
                        layer.fields
                            .iter()
                            .map(|f| (f.name.clone(), f.show.clone()))
                            .collect()
                    } else {
                        std::collections::BTreeMap::new()
                    }
                } else {
                    std::collections::BTreeMap::new()
                };

            let scapy_fields_map: std::collections::BTreeMap<String, String> =
                scapy_fields
                    .unwrap()
                    .iter()
                    .map(|(k, v)| {
                        let val = match v {
                            serde_json::Value::String(s) => s.clone(),
                            serde_json::Value::Number(n) => n.to_string(),
                            serde_json::Value::Bool(b) => b.to_string(),
                            _ => v.to_string(),
                        };
                        (k.clone(), val)
                    })
                    .collect();

            if tshark_fields_map.is_empty() && scapy_fields_map.is_empty() {
                continue;
            }

            let comparisons = comparator::compare_field_values(
                &tshark_fields_map,
                &scapy_fields_map,
            );

            let agree_count = comparisons.iter().filter(|c| c.agree).count();
            let total = comparisons.len();

            all_comparisons.push(serde_json::json!({
                "packet": pkt_idx,
                "protocol": canonical,
                "tshark_fields": tshark_fields_map.len(),
                "scapy_fields": scapy_fields_map.len(),
                "agree": agree_count,
                "disagree": total - agree_count,
                "comparisons": comparisons,
            }));
        }
    }

    eprintln!("  [3/3] Compared {} protocol layers", all_comparisons.len());

    if json_output {
        println!("{}", serde_json::to_string_pretty(&all_comparisons)?);
    } else {
        println!("Corpus cross-source value comparison: {}", pcap_path.display());
        println!("{:-<60}", "");
        for comp in &all_comparisons {
            let proto = comp["protocol"].as_str().unwrap_or("?");
            let agree = comp["agree"].as_u64().unwrap_or(0);
            let disagree = comp["disagree"].as_u64().unwrap_or(0);
            let total = agree + disagree;
            let pct = if total > 0 { agree * 100 / total } else { 0 };
            println!(
                "  Pkt {} {:20} agree: {}/{} ({}%)",
                comp["packet"],
                proto,
                agree,
                total,
                pct,
            );
            if disagree > 0 {
                if let Some(comps) = comp["comparisons"].as_array() {
                    for c in comps {
                        if !c["agree"].as_bool().unwrap_or(true) {
                            println!(
                                "    {} tshark={:?} scapy={:?}",
                                c["field_name"].as_str().unwrap_or("?"),
                                c["source_a_value"],
                                c["source_b_value"],
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// A single cross-generator round-trip result for one target.
#[derive(Debug, serde::Serialize)]
struct CrossGenResult {
    target: String,
    passed: bool,
    original_fields: usize,
    roundtrip_fields: usize,
    fields_agree: u32,
    fields_mismatch: u32,
    error: Option<String>,
    /// Split mismatches that are "covered" (both defs tile the same bit
    /// range with different internal boundaries) — validate-style
    /// split-tolerance evidence (scapy-generation-plan.md §2 class D).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    splits_covered: u32,
    /// Per-field mismatch detail (name / offset / size / issue,
    /// original vs round-trip) for failing protocols — the cross-gen
    /// JSON used to report only `error: "mismatch"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    field_diffs: Vec<CrossGenFieldDiff>,
    /// Scapy-target failure bucket (A/B/D/G/other) —
    /// scapy-generation-plan.md §2; set by crossgen_one's scapy arm
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_class: Option<String>,
    /// Scapy-target output-quality flags (subbyte_le / empty_enum_dicts /
    /// name_dedup — plan §2 classes C/E/F) on both passing and failing
    /// protocols: they do not fail the class-level round trip but mark
    /// generator-side weaknesses Phase 1 fixes
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    quality_flags: Vec<String>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// One per-field mismatch detail row for a failing cross-gen round trip.
#[derive(Debug, serde::Serialize)]
struct CrossGenFieldDiff {
    /// IR field name at the mismatching slot
    name: String,
    offset_bits: u32,
    size_bits: u32,
    /// "split" | "field_type" | "endian" | "presence"
    issue: String,
    expected: String,
    actual: String,
}

/// Derive per-field mismatch detail rows from an audit result.
///
/// The cross-gen JSON used to collapse these into `error: "mismatch"`;
/// the scapy generation plan Phase 0.1 requires name/offset/size/type
/// detail so failures are legible without re-running the generator by hand.
fn crossgen_field_diffs(audit: &ir::AuditResult) -> Vec<CrossGenFieldDiff> {
    let mut diffs = Vec::new();
    for fc in &audit.field_comparisons {
        for m in &fc.mismatches {
            diffs.push(CrossGenFieldDiff {
                name: fc.name.clone(),
                offset_bits: fc.offset_bits,
                size_bits: fc.size_bits,
                issue: m.field.clone(),
                expected: m.expected.clone(),
                actual: m.actual.clone(),
            });
        }
    }
    diffs
}

/// Run cross-generator round-trip for a single protocol and target.
/// Returns None if the target is not applicable.
fn crossgen_one(
    proto: &str,
    target: &str,
    paths: &SourcePaths,
    ir_source: Option<&str>,
) -> Option<CrossGenResult> {
    // With an explicit source the IR is that source's definition alone,
    // so a comparison does not depend on which definition is richest.
    let ir = match ir_source.map(|source| {
        try_extract(source, proto, paths).ok_or_else(|| {
            anyhow::anyhow!("source '{}' has no definition for {}", source, proto)
        })
    }) {
        Some(Ok(ir)) => Ok(ir),
        Some(Err(e)) => Err(e),
        None => build_rich_ir(proto, paths),
    };
    let ir = match ir {
        Ok(ir) => ir,
        Err(e) => {
            return Some(CrossGenResult {
                target: target.to_string(),
                passed: false,
                original_fields: 0,
                roundtrip_fields: 0,
                fields_agree: 0,
                fields_mismatch: 0,
                error: Some(format!("cannot build IR: {}", e)),
                splits_covered: 0,
                field_diffs: Vec::new(),
                failure_class: None,
                quality_flags: Vec::new(),});
        }
    };

    crossgen_one_with_ir(proto, ir, target, paths)
}

/// Cross-gen with a pre-built IR (batch mode builds discovered-tier IRs
/// through the BatchCache; curated IRs come from `crossgen_one`).
fn crossgen_one_with_ir(
    proto: &str,
    ir: ir::ProtocolDef,
    target: &str,
    paths: &SourcePaths,
) -> Option<CrossGenResult> {
    if ir.fields.is_empty() {
        return Some(CrossGenResult {
            target: target.to_string(),
            passed: false,
            original_fields: 0,
            roundtrip_fields: 0,
            fields_agree: 0,
            fields_mismatch: 0,
            error: Some("IR has no fields".to_string()),
            splits_covered: 0,
            field_diffs: Vec::new(),
            failure_class: None,
            quality_flags: Vec::new(),});
    }

    match target {
        "etherparse" => {
            let generated = generator::generate_etherparse(&ir);
            let mappings = type_mapping::load_etherparse_mappings(None).ok()?;
            let parsed = extractors::etherparse::parse_etherparse_struct(&generated, &ir.name);
            match parsed {
                Ok(Some(es)) => {
                    let roundtrip_fields =
                        extractors::etherparse::to_field_defs_with(&es, &mappings);
                    let mut roundtrip_def =
                        ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                            .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(
                        &ir.name,
                        &[("original", &ir), ("roundtrip", &roundtrip_def)],
                    );
                    Some(CrossGenResult {
                        target: "etherparse".to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),})
                }
                Ok(None) => Some(CrossGenResult {
                    target: "etherparse".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
                Err(e) => Some(CrossGenResult {
                    target: "etherparse".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some(format!("re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
            }
        }
        "dpdk" => {
            // Generate a DPDK lib/net header and read it back with the DPDK
            // extractor, so byte-exactness is proven through DPDK's own
            // definition form. A layout one packed struct cannot carry is
            // refused, never approximated.
            let opts = generator::DpdkOptions::default();
            // A hand-finished header (an upstream kit) is compared in place
            // of the scaffold; the IR must still be a layout the generator
            // accepts, so the scaffold is generated and then set aside.
            let header_override = paths
                .dpdk_header
                .as_ref()
                .map(|p| std::fs::read_to_string(p).map_err(|e| format!("{}: {}", p.display(), e)));
            let generated = match generator::generate_dpdk_header_with(&ir, &opts) {
                Ok(g) => match header_override {
                    Some(Ok(h)) => h,
                    Some(Err(e)) => {
                        return Some(CrossGenResult {
                            target: target.to_string(),
                            passed: false,
                            original_fields: ir.fields.len(),
                            roundtrip_fields: 0,
                            fields_agree: 0,
                            fields_mismatch: 0,
                            error: Some(e),
                            splits_covered: 0,
                            field_diffs: Vec::new(),
                            failure_class: Some("unsupported-layout".to_string()),
                            quality_flags: Vec::new(),
                        });
                    }
                    None => g,
                },
                Err(e) => {
                    return Some(CrossGenResult {
                        target: target.to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some(e.to_string()),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: Some("unsupported-layout".to_string()),
                        quality_flags: Vec::new(),
                    });
                }
            };
            let stem = generator::dpdk_header_stem(&ir, &opts);
            let struct_name = generator::dpdk_struct_name(&ir, &opts);
            let roundtrip = extractors::dpdk::extract_protocol(
                &generated,
                &struct_name,
                &format!("{}.h", stem),
            );
            let roundtrip_def = match roundtrip {
                Ok(Some(d)) => d,
                Ok(None) => {
                    return Some(CrossGenResult {
                        target: target.to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some("re-extraction found no struct".to_string()),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: Some("roundtrip-mismatch".to_string()),
                        quality_flags: Vec::new(),
                    });
                }
                Err(e) => {
                    return Some(CrossGenResult {
                        target: target.to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some(format!("re-extraction failed: {}", e)),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: Some("roundtrip-mismatch".to_string()),
                        quality_flags: Vec::new(),
                    });
                }
            };
            // Members the generator added (reserved fillers) are fine; every
            // IR field must come back at its offset and size, either as one
            // member or as the parts a field that crosses byte boundaries is
            // split into (`x_msb`, `x_mid`, `x_lsb`) tiling it exactly.
            let mut field_diffs = Vec::new();
            let mut splits_covered = 0usize;
            for f in &ir.fields {
                let key = generator::dpdk_snake(&f.name);
                let expected = format!("offset {} size {}", f.offset_bits, f.size_bits);
                let actual = roundtrip_def
                    .fields
                    .iter()
                    .find(|r| generator::dpdk_snake(&r.name) == key);
                let exact = |r: &ir::FieldDef| r.offset_bits == f.offset_bits && r.size_bits == f.size_bits;
                if actual.is_some_and(|r| exact(r)) {
                    continue;
                }
                // Parts of a split field, in wire order.
                let mut parts: Vec<&ir::FieldDef> = roundtrip_def
                    .fields
                    .iter()
                    .filter(|r| {
                        let n = generator::dpdk_snake(&r.name);
                        ["_msb", "_mid", "_lsb"]
                            .iter()
                            .any(|s| n == format!("{}{}", key, s))
                    })
                    .collect();
                parts.sort_by_key(|r| r.offset_bits);
                let end = f.offset_bits + f.size_bits;
                let mut at = f.offset_bits;
                let tiled = parts.len() >= 2
                    && parts.iter().all(|p| {
                        let ok = p.offset_bits == at;
                        at += p.size_bits;
                        ok
                    })
                    && at == end;
                if tiled {
                    splits_covered += 1;
                    continue;
                }
                let (issue, actual_text) = match (actual, parts.first()) {
                    (Some(r), _) => (
                        "layout",
                        format!("offset {} size {}", r.offset_bits, r.size_bits),
                    ),
                    (None, Some(_)) => (
                        "layout",
                        format!(
                            "split into {} parts covering bits {}-{}",
                            parts.len(),
                            parts[0].offset_bits,
                            parts.iter().map(|p| p.offset_bits + p.size_bits).max().unwrap_or(0)
                        ),
                    ),
                    (None, None) => ("presence", "absent".to_string()),
                };
                field_diffs.push(CrossGenFieldDiff {
                    name: f.name.clone(),
                    offset_bits: f.offset_bits,
                    size_bits: f.size_bits,
                    issue: issue.to_string(),
                    expected,
                    actual: actual_text,
                });
            }
            let passed = field_diffs.is_empty();
            Some(CrossGenResult {
                target: target.to_string(),
                passed,
                original_fields: ir.fields.len(),
                roundtrip_fields: roundtrip_def.fields.len(),
                fields_agree: (ir.fields.len() - field_diffs.len()) as u32,
                fields_mismatch: field_diffs.len() as u32,
                error: if field_diffs.is_empty() {
                    None
                } else {
                    Some("re-extracted layout differs from the IR".to_string())
                },
                splits_covered: splits_covered as u32,
                field_diffs,
                failure_class: (!passed).then(|| "roundtrip-mismatch".to_string()),
                quality_flags: Vec::new(),
            })
        }
        "c" => {
            // Use synthetic generator which embeds a parseable struct definition
            let generated = generator::generate_proto_def_synthetic(&ir);
            let snake = ir.name.to_lowercase().replace('.', "_").replace('-', "_").replace(' ', "_");
            let struct_name = format!("proto_audit_{}_hdr", snake);
            let mappings = type_mapping::load_kernel_mappings(None).ok()?;
            let parsed = extractors::kernel::parse_kernel_struct(&generated, &struct_name);
            match parsed {
                Ok(Some(ks)) => {
                    let roundtrip_fields = extractors::kernel::to_field_defs_with(&ks, &mappings);
                    let mut roundtrip_def =
                        ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                            .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(
                        &ir.name,
                        &[("original", &ir), ("roundtrip", &roundtrip_def)],
                    );
                    Some(CrossGenResult {
                        target: "c".to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),})
                }
                Ok(None) => Some(CrossGenResult {
                    target: "c".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
                Err(e) => Some(CrossGenResult {
                    target: "c".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some(format!("re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
            }
        }
        "scapy" => {
            // Scapy round-trip requires Python runtime with scapy_dump.py introspection.
            // Failures are bucketed into the scapy-generation-plan.md §2 classes
            // (Phase 0.3) — evidence lives here where the IR is in hand.
            let scapy_mappings = type_mapping::load_scapy_gen_mappings(None).ok()?;
            let decorate = |mut r: CrossGenResult, ir: &ir::ProtocolDef| {
                r.quality_flags = super::scapy_triage::quality_flags(ir, &scapy_mappings)
                    .into_iter()
                    .map(|s| s.to_string())
                    .collect();
                r.failure_class = super::scapy_triage::classify_failure(
                    ir,
                    r.passed,
                    r.error.as_deref(),
                    r.fields_mismatch,
                    r.splits_covered,
                    &scapy_mappings,
                )
                .map(|s| s.to_string());
                r
            };
            let generated = generator::generate_scapy(&ir);
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            if !helper.exists() {
                return Some(CrossGenResult {
                    target: "scapy".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("scapy helper not available".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),});
            }
            // Write generated class to temp, then use scapy_dump.py --extra to introspect it
            let tmp_dir = std::env::temp_dir();
            let tmp_file = tmp_dir.join(format!("crossgen_{}.py", ir.name.to_lowercase()));
            if std::fs::write(&tmp_file, &generated).is_err() {
                return Some(CrossGenResult {
                    target: "scapy".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("cannot write temp file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),});
            }
            let result = std::process::Command::new(&paths.python)
                .arg(&helper)
                .arg("--extra")
                .arg(&tmp_file)
                .arg(&ir.name)
                .output();
            let _ = std::fs::remove_file(&tmp_file);
            match result {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    match extractors::scapy::parse_scapy_json(&stdout) {
                        Ok(sp) => {
                            let roundtrip_def = extractors::scapy::to_protocol_def(&sp);
                            let audit = comparator::audit_protocol(
                                &ir.name,
                                &[("original", &ir), ("roundtrip", &roundtrip_def)],
                            );
                            let splits_covered = comparator::count_covered_splits(
                                &audit, &ir, &roundtrip_def,
                            );
                            let field_diffs = crossgen_field_diffs(&audit);
                            // Phase 2.4 (scapy-generation-plan.md):
                            // split-tolerant pass — every split covered
                            // (both defs tile the same bit range, different
                            // internal boundaries) passes, matching the
                            // validate comparator's Gold-tier semantics so
                            // IR def conflicts (SAS_Identify) stop
                            // double-penalizing the generator. Uncovered
                            // splits are real layout disagreements.
                            let passed = audit.fields_mismatch == 0
                                || splits_covered == audit.fields_mismatch;
                            let decorate_pass = decorate(
                                CrossGenResult {
                                    target: "scapy".to_string(),
                                    passed,
                                    original_fields: ir.fields.len(),
                                    roundtrip_fields: roundtrip_def.fields.len(),
                                    fields_agree: audit.fields_agree,
                                    fields_mismatch: audit.fields_mismatch,
                                    error: None,
                                    splits_covered,
                                    field_diffs,
                                    failure_class: None,
                                    quality_flags: Vec::new(),
                                },
                                &ir,
                            );
                            Some(decorate_pass)
                        }
                        Err(e) => Some(decorate(CrossGenResult {
                            target: "scapy".to_string(),
                            passed: false,
                            original_fields: ir.fields.len(),
                            roundtrip_fields: 0,
                            fields_agree: 0,
                            fields_mismatch: 0,
                            error: Some(format!("scapy JSON parse failed: {}", e)),
                            splits_covered: 0,
                            field_diffs: Vec::new(),
                            failure_class: None,
                            quality_flags: Vec::new(),}, &ir)),
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    Some(decorate(CrossGenResult {
                        target: "scapy".to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some(format!("scapy helper failed: {}", stderr.trim())),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, &ir))
                }
                Err(e) => Some(decorate(CrossGenResult {
                    target: "scapy".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some(format!("scapy round-trip failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, &ir)),
            }
        }
        "scapy-stack" => {
            // Phase 2 acceptance driver (scapy-generation-plan.md): build a
            // synthesized stack — scapy-native parents from the pcap stack
            // routes + the generated leaf — then dissect the bytes back and
            // check the chain lands on the generated class (its bind_layers
            // payload_guess entry fired). Outcomes: chained (pass),
            // native_shadowed (a scapy native claimed the dispatch value
            // first — §3.1 namespace policy, not a generator failure), raw
            // (broken chaining), error. Protocols without a native-parent
            // route (UpperPDU fallbacks, `_always` overlay views, gap-set
            // parents) are measured as failures and named in the report.
            let legs = match generator::stack_route_chain(&ir.name) {
                Some(l) => l,
                None => {
                    return Some(CrossGenResult {
                        target: "scapy-stack".to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some("stack: no native-parent route".to_string()),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),
                    });
                }
            };
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            if !helper.exists() {
                return Some(CrossGenResult {
                    target: "scapy-stack".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("scapy helper not available".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                });
            }
            let generated = generator::generate_scapy(&ir);
            let tmp_file = std::env::temp_dir().join(format!("stack_{}.py", ir.name.to_lowercase()));
            let legs_json = serde_json::to_string(
                &legs
                    .iter()
                    .map(|(class, field, value)| {
                        serde_json::json!({"class": class, "field": field, "value": value})
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_default();
            if std::fs::write(&tmp_file, &generated).is_err() {
                return Some(CrossGenResult {
                    target: "scapy-stack".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("cannot write temp file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                });
            }
            let result = std::process::Command::new(&paths.python)
                .arg(&helper)
                .arg("--stack-test")
                .arg(&tmp_file)
                .arg(&ir.name)
                .arg("--legs")
                .arg(&legs_json)
                .output();
            let _ = std::fs::remove_file(&tmp_file);
            let make = |passed: bool,
                       roundtrip_fields: usize,
                       fields_agree: u32,
                       error: Option<String>| {
                Some(CrossGenResult {
                    target: "scapy-stack".to_string(),
                    passed,
                    original_fields: ir.fields.len(),
                    roundtrip_fields,
                    fields_agree,
                    fields_mismatch: (roundtrip_fields as u32).saturating_sub(fields_agree),
                    error,
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                })
            };
            match result {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
                        Ok(v) => {
                            let chained = v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
                            let outcome = v
                                .get("outcome")
                                .and_then(|s| s.as_str())
                                .unwrap_or("?")
                                .to_string();
                            let agree = v.get("fields_agree").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                            let total = v.get("fields_total").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                            let error = if chained {
                                None
                            } else if outcome == "empty_leaf" {
                                Some(
                                    "stack: empty_leaf (variable-length-only IR, 0-byte build)"
                                        .to_string(),
                                )
                            } else {
                                Some(format!(
                                    "stack: {}{}",
                                    outcome,
                                    v.get("shadowed_by")
                                        .and_then(|s| s.as_str())
                                        .map(|s| format!(" by {}", s))
                                        .unwrap_or_default()
                                ))
                            };
                            make(chained, total as usize, agree, error)
                        }
                        Err(e) => make(
                            false,
                            0,
                            0,
                            Some(format!("stack JSON parse failed: {}", e)),
                        ),
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    make(
                        false,
                        0,
                        0,
                        Some(format!("stack helper failed: {}", stderr.trim())),
                    )
                }
                Err(e) => make(false, 0, 0, Some(format!("stack test failed: {}", e))),
            }
        }
        "scapy-build" => {
            // Phase 3 build direction (scapy-generation-plan.md): the
            // generated class builds from its defaults — bytes(leaf_cls())
            // — and the pcap serializer packs the same IR defaults
            // (serialize_header + the shared header-length rule). Byte-exact
            // means the two independent packers agree on every bit of the
            // IR. Outcomes: pass (byte-exact), fail (first-diff site named),
            // error (helper/module/build crash).
            let helper = paths
                .scapy_helper
                .clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            if !helper.exists() {
                return Some(CrossGenResult {
                    target: "scapy-build".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("scapy helper not available".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                });
            }
            let generated = generator::generate_scapy(&ir);
            let tmp_file =
                std::env::temp_dir().join(format!("scapybuild_{}.py", ir.name.to_lowercase()));
            if std::fs::write(&tmp_file, &generated).is_err() {
                return Some(CrossGenResult {
                    target: "scapy-build".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("cannot write temp file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                });
            }
            let result = std::process::Command::new(&paths.python)
                .arg(&helper)
                .arg("--build-test")
                .arg(&tmp_file)
                .arg(&ir.name)
                .output();
            let _ = std::fs::remove_file(&tmp_file);
            // The pcap-serializer reference: same IR, same defaults, the
            // shared header-length rule both sides apply
            let (reference, len_field) =
                generator::pcap::serialize_header_build_reference(&ir);
            let make = |passed: bool,
                        agree: u32,
                        error: Option<String>| {
                Some(CrossGenResult {
                    target: "scapy-build".to_string(),
                    passed,
                    original_fields: ir.fields.len(),
                    // byte-level accounting: total = reference length,
                    // agree = matching prefix (the report's agree/total)
                    roundtrip_fields: reference.len(),
                    fields_agree: agree,
                    fields_mismatch: (reference.len() as u32).saturating_sub(agree),
                    error,
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),
                })
            };
            if reference.is_empty() {
                return make(
                    false,
                    0,
                    Some("build: empty reference (no fixed IR fields)".to_string()),
                );
            }
            match result {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
                        Ok(v) => {
                            if !v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
                                let err = v
                                    .get("error")
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("unknown")
                                    .to_string();
                                return make(false, 0, Some(format!("build: {}", err)));
                            }
                            let hex = v
                                .get("hex")
                                .and_then(|s| s.as_str())
                                .unwrap_or("")
                                .to_string();
                            let built = hex_to_bytes(&hex).unwrap_or_default();
                            if built.len() != reference.len() {
                                return make(
                                    false,
                                    built
                                        .iter()
                                        .zip(reference.iter())
                                        .take_while(|(a, b)| a == b)
                                        .count() as u32,
                                    Some(format!(
                                        "build: length mismatch (scapy {} bytes, serializer {})",
                                        built.len(),
                                        reference.len()
                                    )),
                                );
                            }
                            let diff = built.iter().zip(reference.iter()).position(|(a, b)| a != b);
                            match diff {
                                None => make(true, reference.len() as u32, None),
                                Some(i) => {
                                    // Name the IR field covering the diff byte
                                    let bit = (i * 8) as u32;
                                    let field = ir
                                        .fields
                                        .iter()
                                        .find(|f| {
                                            f.offset_bits <= bit
                                                && bit < f.offset_bits + f.size_bits.max(1)
                                        })
                                        .map(|f| f.name.clone())
                                        .unwrap_or_else(|| "-".to_string());
                                    let patched = len_field
                                        .map(|(n, _)| format!(" (length field {} patched)", n))
                                        .unwrap_or_default();
                                    make(
                                        false,
                                        i as u32,
                                        Some(format!(
                                            "build: byte {} differs (field {}) — scapy {:02x?} vs serializer {:02x?}{}",
                                            i,
                                            field,
                                            built.get(i).copied().unwrap_or(0),
                                            reference[i],
                                            patched
                                        )),
                                    )
                                }
                            }
                        }
                        Err(e) => make(
                            false,
                            0,
                            Some(format!("build: JSON parse failed: {}", e)),
                        ),
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    make(
                        false,
                        0,
                        Some(format!("build: helper failed: {}", stderr.trim())),
                    )
                }
                Err(e) => make(false, 0, Some(format!("build test failed: {}", e))),
            }
        }
        "pcap" => {
            // Delegate to existing validate logic — just report pass/fail
            let discovery_state = DiscoveryState::load_from_env();
            let proto_map = build_proto_map(proto, paths, &discovery_state);
            let pcap_output = match generator::generate_pcap_with_discovery(&ir, &proto_map, &discovery_state) {
                Ok(p) => p,
                Err(e) => {
                    return Some(CrossGenResult {
                        target: "pcap".to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some(format!("PCAP generation failed: {}", e)),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),});
                }
            };
            let tmp = std::env::temp_dir().join(format!(
                "crossgen-{}.pcap",
                ir.name.to_lowercase()
            ));
            if std::fs::write(&tmp, &pcap_output.pcap_bytes).is_err() {
                return Some(CrossGenResult {
                    target: "pcap".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("cannot write temp PCAP".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),});
            }
            let xml = extractors::tshark::run_tshark(&tmp, &paths.tshark_bin, 1).ok();
            let _ = std::fs::remove_file(&tmp);
            let xml = match xml {
                Some(x) => x,
                None => {
                    return Some(CrossGenResult {
                        target: "pcap".to_string(),
                        passed: false,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: 0,
                        fields_agree: 0,
                        fields_mismatch: 0,
                        error: Some("tshark failed".to_string()),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),});
                }
            };
            let packets = extractors::tshark::parse_pdml(&xml).ok()?;
            let dissector = name_mapping::find_by_canonical(proto)
                .and_then(|n| n.tshark.map(|s| s.to_string()));
            let tshark_proto = dissector
                .as_deref()
                .and_then(|d| extractors::tshark::extract_protocol_from_pdml(&packets, d));
            match tshark_proto {
                Some(pdml) => {
                    let roundtrip_def = extractors::tshark::to_protocol_def(&pdml);
                    let audit = comparator::audit_protocol(
                        &ir.name,
                        &[("original", &ir), ("roundtrip", &roundtrip_def)],
                    );
                    Some(CrossGenResult {
                        target: "pcap".to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),})
                }
                None => Some(CrossGenResult {
                    target: "pcap".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("tshark did not dissect target protocol".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
            }
        }
        "kaitai" => {
            // Kaitai round-trip: generate .ksy → write to temp → parse back → compare
            let generated = generator::generate_kaitai_ksy(&ir);
            let tmp = std::env::temp_dir().join(format!(
                "crossgen_{}.ksy",
                ir.name.to_lowercase()
            ));
            if std::fs::write(&tmp, &generated).is_err() {
                return Some(CrossGenResult {
                    target: "kaitai".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("cannot write temp .ksy file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),});
            }
            let result = extractors::kaitai::extract_from_ksy(&tmp);
            let _ = std::fs::remove_file(&tmp);
            match result {
                Ok(Some(roundtrip_def)) => {
                    let audit = comparator::audit_protocol(
                        &ir.name,
                        &[("original", &ir), ("roundtrip", &roundtrip_def)],
                    );
                    Some(CrossGenResult {
                        target: "kaitai".to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),})
                }
                Ok(None) => Some(CrossGenResult {
                    target: "kaitai".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some("kaitai re-extraction found no fields".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
                Err(e) => Some(CrossGenResult {
                    target: "kaitai".to_string(),
                    passed: false,
                    original_fields: ir.fields.len(),
                    roundtrip_fields: 0,
                    fields_agree: 0,
                    fields_mismatch: 0,
                    error: Some(format!("kaitai re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}),
            }
        }
        _ => None,
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Pipeline: full PCAP → IR → code → IR → PCAP → compare round-trip
// ═══════════════════════════════════════════════════════════════════════════

/// Result of the full pipeline for one (protocol, target) pair.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct PipelineResult {
    pub protocol: String,
    pub target: String,
    pub pcap_pass: bool,
    pub pcap_fields_total: usize,
    pub pcap_fields_match: usize,
    pub crossgen_pass: bool,
    pub crossgen_fields_agree: u32,
    pub crossgen_fields_mismatch: u32,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pcap_diffs: Vec<comparator::PcapFieldDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_stage1: Option<ir::AuditResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_stage2: Option<ir::AuditResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_stage3: Option<ir::AuditResult>,
}

/// Run crossgen on a provided IR (instead of building it internally).
/// Returns (CrossGenResult, roundtrip_ir) so the pipeline can chain.
fn crossgen_with_ir(
    ir: &ir::ProtocolDef,
    proto: &str,
    target: &str,
    paths: &SourcePaths,
) -> (CrossGenResult, Option<ir::ProtocolDef>) {
    if ir.fields.is_empty() {
        return (CrossGenResult {
            target: target.to_string(),
            passed: false,
            original_fields: 0,
            roundtrip_fields: 0,
            fields_agree: 0,
            fields_mismatch: 0,
            error: Some("IR has no fields".to_string()),
            splits_covered: 0,
            field_diffs: Vec::new(),
            failure_class: None,
            quality_flags: Vec::new(),}, None);
    }

    match target {
        "etherparse" => {
            let generated = generator::generate_etherparse(ir);
            let pascal = ir.name.replace('.', "").replace('-', "").replace(' ', "");
            let struct_name = format!("{}Header", pascal);
            let mappings = match type_mapping::load_etherparse_mappings(None) {
                Ok(m) => m,
                Err(e) => return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("mappings: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            };
            match extractors::etherparse::parse_etherparse_struct(&generated, &struct_name) {
                Ok(Some(es)) => {
                    let roundtrip_fields = extractors::etherparse::to_field_defs_with(&es, &mappings);
                    let mut roundtrip_def = ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                        .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(None) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "c" => {
            // Use synthetic generator which embeds a parseable struct definition.
            // generate_proto_def() only references kernel structs by name without defining them.
            let generated = generator::generate_proto_def_synthetic(ir);
            let snake = ir.name.to_lowercase().replace('.', "_").replace('-', "_").replace(' ', "_");
            let struct_name = format!("proto_audit_{}_hdr", snake);
            let mappings = match type_mapping::load_kernel_mappings(None) {
                Ok(m) => m,
                Err(e) => return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("mappings: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            };
            match extractors::kernel::parse_kernel_struct(&generated, &struct_name) {
                Ok(Some(ks)) => {
                    let roundtrip_fields = extractors::kernel::to_field_defs_with(&ks, &mappings);
                    let mut roundtrip_def = ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                        .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(None) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "scapy" => {
            let generated = generator::generate_scapy(ir);
            let helper = paths.scapy_helper.clone()
                .unwrap_or_else(|| PathBuf::from("helpers/scapy_dump.py"));
            if !helper.exists() {
                return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("scapy helper not available".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None);
            }
            let tmp_dir = std::env::temp_dir();
            let tmp_file = tmp_dir.join(format!("pipeline_{}.py", ir.name.to_lowercase()));
            if std::fs::write(&tmp_file, &generated).is_err() {
                return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("cannot write temp file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None);
            }
            let result = std::process::Command::new(&paths.python)
                .arg(&helper)
                .arg("--extra")
                .arg(&tmp_file)
                .arg(&ir.name)
                .output();
            let _ = std::fs::remove_file(&tmp_file);
            match result {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    match extractors::scapy::parse_scapy_json(&stdout) {
                        Ok(sp) => {
                            let roundtrip_def = extractors::scapy::to_protocol_def(&sp);
                            let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                            (CrossGenResult {
                                target: target.to_string(),
                                passed: audit.fields_mismatch == 0,
                                original_fields: ir.fields.len(),
                                roundtrip_fields: roundtrip_def.fields.len(),
                                fields_agree: audit.fields_agree,
                                fields_mismatch: audit.fields_mismatch,
                                error: None,
                                splits_covered: 0,
                                field_diffs: Vec::new(),
                                failure_class: None,
                                quality_flags: Vec::new(),}, Some(roundtrip_def))
                        }
                        Err(e) => (CrossGenResult {
                            target: target.to_string(), passed: false,
                            original_fields: ir.fields.len(), roundtrip_fields: 0,
                            fields_agree: 0, fields_mismatch: 0,
                            error: Some(format!("scapy JSON parse failed: {}", e)),
                            splits_covered: 0,
                            field_diffs: Vec::new(),
                            failure_class: None,
                            quality_flags: Vec::new(),}, None),
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    (CrossGenResult {
                        target: target.to_string(), passed: false,
                        original_fields: ir.fields.len(), roundtrip_fields: 0,
                        fields_agree: 0, fields_mismatch: 0,
                        error: Some(format!("scapy helper failed: {}", stderr.trim())),
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, None)
                }
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("scapy round-trip failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "kaitai" => {
            let generated = generator::generate_kaitai_ksy(ir);
            let tmp = std::env::temp_dir().join(format!("pipeline_{}.ksy", ir.name.to_lowercase()));
            if std::fs::write(&tmp, &generated).is_err() {
                return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("cannot write temp .ksy file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None);
            }
            let result = extractors::kaitai::extract_from_ksy(&tmp);
            let _ = std::fs::remove_file(&tmp);
            match result {
                Ok(Some(roundtrip_def)) => {
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(None) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("kaitai re-extraction found no fields".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("kaitai re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "omi" => {
            let generated = generator::generate_omi_struct(ir);
            let struct_name = format!("{}T", ir.name.replace(' ', "").replace('-', ""));
            let mappings = match type_mapping::load_omi_mappings(None) {
                Ok(m) => m,
                Err(e) => return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("omi mappings: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            };
            match extractors::omi::parse_omi_struct(&generated, &struct_name) {
                Ok(Some(os)) => {
                    let struct_sizes = std::collections::HashMap::new();
                    let big_count = ir.fields.iter().filter(|f| f.endian == ir::Endian::Big).count();
                    let little_count = ir.fields.iter().filter(|f| f.endian == ir::Endian::Little).count();
                    let proto_endian = if little_count > big_count { ir::Endian::Little } else { ir::Endian::Big };
                    let roundtrip_fields = extractors::omi::struct_to_field_defs(&os, &mappings, &struct_sizes, proto_endian);
                    let mut roundtrip_def = ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                        .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(None) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("omi re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("omi re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "suricata" => {
            let generated = generator::generate_suricata_struct(ir);
            let tmp = std::env::temp_dir().join(format!("pipeline_{}.rs", ir.name.to_lowercase()));
            if std::fs::write(&tmp, &generated).is_err() {
                return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("cannot write temp .rs file".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None);
            }
            let result = extractors::suricata::extract_from_file(&tmp, &ir.name.to_lowercase());
            let _ = std::fs::remove_file(&tmp);
            match result {
                Ok(defs) if !defs.is_empty() => {
                    let (_, roundtrip_def) = defs.into_iter().next().unwrap();
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(_) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("suricata re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("suricata re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "libpcap" => {
            let patch = match generator::generate_libpcap_patch(ir) {
                Some(p) => p,
                None => return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("libpcap patch generation produced nothing".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            };
            // Extract the C header body from the patch (strip patch metadata lines)
            let header: String = patch.lines()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .map(|l| &l[1..])
                .collect::<Vec<_>>()
                .join("\n");
            let snake = generator::canonical_to_snake(&ir.name);
            let struct_name = format!("{}_header", snake);
            let mappings = match type_mapping::load_kernel_mappings(None) {
                Ok(m) => m,
                Err(e) => return (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("mappings: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            };
            match extractors::kernel::parse_kernel_struct(&header, &struct_name) {
                Ok(Some(ks)) => {
                    let roundtrip_fields = extractors::kernel::to_field_defs_with(&ks, &mappings);
                    let mut roundtrip_def = ir::ProtocolDef::new(&ir.name, ir.min_header_bits)
                        .with_fields(roundtrip_fields);
                    roundtrip_def.name = ir.name.clone();
                    let audit = comparator::audit_protocol(&ir.name, &[("original", ir), ("roundtrip", &roundtrip_def)]);
                    (CrossGenResult {
                        target: target.to_string(),
                        passed: audit.fields_mismatch == 0,
                        original_fields: ir.fields.len(),
                        roundtrip_fields: roundtrip_def.fields.len(),
                        fields_agree: audit.fields_agree,
                        fields_mismatch: audit.fields_mismatch,
                        error: None,
                        splits_covered: 0,
                        field_diffs: Vec::new(),
                        failure_class: None,
                        quality_flags: Vec::new(),}, Some(roundtrip_def))
                }
                Ok(None) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some("re-extraction found no struct".to_string()),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
                Err(e) => (CrossGenResult {
                    target: target.to_string(), passed: false,
                    original_fields: ir.fields.len(), roundtrip_fields: 0,
                    fields_agree: 0, fields_mismatch: 0,
                    error: Some(format!("re-extraction failed: {}", e)),
                    splits_covered: 0,
                    field_diffs: Vec::new(),
                    failure_class: None,
                    quality_flags: Vec::new(),}, None),
            }
        }
        "pcap" => {
            // For pcap target, the crossgen IS the pipeline — generate PCAP directly.
            // Return the original IR as the "roundtrip" IR since PCAP gen doesn't
            // produce an intermediate code form.
            (CrossGenResult {
                target: target.to_string(),
                passed: true,
                original_fields: ir.fields.len(),
                roundtrip_fields: ir.fields.len(),
                fields_agree: ir.fields.len() as u32,
                fields_mismatch: 0,
                error: None,
                splits_covered: 0,
                field_diffs: Vec::new(),
                failure_class: None,
                quality_flags: Vec::new(),}, Some(ir.clone()))
        }
        _ => (CrossGenResult {
            target: target.to_string(), passed: false,
            original_fields: ir.fields.len(), roundtrip_fields: 0,
            fields_agree: 0, fields_mismatch: 0,
            error: Some(format!("unknown target: {}", target)),
            splits_covered: 0,
            field_diffs: Vec::new(),
            failure_class: None,
            quality_flags: Vec::new(),}, None),
    }
}

/// Generate PCAP bytes from an IR definition.
/// Returns (pcap_bytes, tshark_pdml_of_input) for comparison.
pub(crate) fn pcap_from_ir(
    ir: &ir::ProtocolDef,
    proto: &str,
    paths: &SourcePaths,
) -> Result<Vec<u8>> {
    let discovery_state = DiscoveryState::load_from_env();
    let proto_map = build_proto_map(proto, paths, &discovery_state);
    let pcap_output = generator::generate_pcap_with_discovery(ir, &proto_map, &discovery_state)
        .map_err(|e| anyhow::anyhow!("PCAP generation: {}", e))?;
    Ok(pcap_output.pcap_bytes)
}

/// Run tshark on PCAP bytes and extract the PDML protocol layer.
pub(crate) fn tshark_from_pcap_bytes(
    pcap_bytes: &[u8],
    proto: &str,
    paths: &SourcePaths,
) -> Result<extractors::tshark::PdmlProtocol> {
    let pcap_path = std::env::temp_dir().join(format!(
        "pipeline_{}_{}_{}.pcap",
        proto.to_lowercase(),
        std::process::id(),
        format!("{:?}", std::thread::current().id()).replace(['(', ')'], ""),
    ));
    std::fs::write(&pcap_path, pcap_bytes)?;

    let hints = extractors::tshark::decode_as_hints(proto);
    let hint_refs: Vec<&str> = hints.iter().map(|s| *s).collect();
    let xml = extractors::tshark::run_tshark_with_hints(&pcap_path, &paths.tshark_bin, 1, &hint_refs)?;
    let _ = std::fs::remove_file(&pcap_path);

    let packets = extractors::tshark::parse_pdml(&xml)?;
    let dissector = name_mapping::find_by_canonical(proto)
        .and_then(|n| n.tshark.map(|s| s.to_string()));

    // Try primary dissector name first
    let result = dissector
        .as_deref()
        .and_then(|d| extractors::tshark::extract_protocol_from_pdml(&packets, d));
    if result.is_some() {
        return result.context("unreachable");
    }

    // Fallback: try dissector names from decode-as hints (e.g., CARP→vrrp, NVGRE→gre)
    for hint in &hints {
        if let Some(dname) = hint.rsplit(',').next() {
            if let Some(found) = extractors::tshark::extract_protocol_from_pdml(&packets, dname) {
                return Ok(found);
            }
        }
    }

    // Fallback: try PDML name alias (for protocols where tshark layer name differs)
    if let Some(alias) = extractors::tshark::pdml_name_alias(proto) {
        if let Some(found) = extractors::tshark::extract_protocol_from_pdml(&packets, alias) {
            return Ok(found);
        }
    }

    anyhow::bail!("tshark did not dissect protocol '{}'", proto)
}

/// Find a PCAP file for a given protocol from templates or corpus.
pub(crate) fn find_pcap_for_protocol(proto: &str) -> Option<PathBuf> {
    // Candidate file names: systematic variants from the shared alias table
    // (same resolution as load_pcap_template — pcap round-trip plan Phase 0.3)
    let filenames: Vec<String> = generator::template_filename_candidates(proto)
        .into_iter()
        .map(|base| format!("{}.pcap", base))
        .collect();

    // Candidate directories, in priority order.
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("PROTO_AUDIT_PCAP_TEMPLATES") { dirs.push(PathBuf::from(d)); }
    if let Ok(d) = std::env::var("PROTO_AUDIT_PCAP_CORPUS")    { dirs.push(PathBuf::from(d)); }
    // Fallback locations (when running outside the nix wrapper).
    dirs.push(PathBuf::from("pcap_templates"));
    dirs.push(PathBuf::from("samples/proto_audit/pcap_templates"));
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        dirs.push(PathBuf::from(&manifest).join("pcap_templates"));
    }

    for dir in &dirs {
        for fname in &filenames {
            let path = dir.join(fname);
            if path.exists() {
                return Some(path);
            }
        }
    }
    None
}

/// Run the full pipeline for one (protocol, target) pair.
///
/// PCAP_in → tshark → IR → generator → re-extractor → IR → PCAP_out → compare PCAPs
fn pipeline_one(
    proto: &str,
    target: &str,
    input_pcap_path: Option<&Path>,
    paths: &SourcePaths,
) -> PipelineResult {
    let fail = |error: String| -> PipelineResult {
        PipelineResult {
            protocol: proto.to_string(),
            target: target.to_string(),
            pcap_pass: false,
            pcap_fields_total: 0,
            pcap_fields_match: 0,
            crossgen_pass: false,
            crossgen_fields_agree: 0,
            crossgen_fields_mismatch: 0,
            error: Some(error),
            pcap_diffs: vec![],
            ir_stage1: None, ir_stage2: None, ir_stage3: None,
        }
    };

    // Step 1: Get input PCAP. Either from --pcap, templates, or generate from IR.
    let input_pcap_bytes = if let Some(pcap_path) = input_pcap_path {
        match std::fs::read(pcap_path) {
            Ok(b) => b,
            Err(e) => return fail(format!("cannot read input PCAP: {}", e)),
        }
    } else {
        // Try templates/corpus
        if let Some(path) = find_pcap_for_protocol(proto) {
            match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => return fail(format!("cannot read template PCAP: {}", e)),
            }
        } else {
            // Generate from IR as fallback
            let ir_baseline = match build_rich_ir(proto, paths) {
                Ok(ir) => ir,
                Err(e) => return fail(format!("cannot build IR: {}", e)),
            };
            match pcap_from_ir(&ir_baseline, proto, paths) {
                Ok(b) => b,
                Err(e) => return fail(format!("cannot generate input PCAP: {}", e)),
            }
        }
    };

    // Step 2: Parse input PCAP with tshark → get PDML + IR baseline
    let input_pdml_raw = match tshark_from_pcap_bytes(&input_pcap_bytes, proto, paths) {
        Ok(p) => p,
        Err(e) => return fail(format!("tshark input parse: {}", e)),
    };
    let mut ir_baseline = extractors::tshark::to_protocol_def(&input_pdml_raw);
    // Canonicalize the IR name: tshark uses dissector names (e.g. "ip") but
    // generators and PCAP routes expect canonical names (e.g. "IPv4").
    ir_baseline.name = proto.to_string();
    if ir_baseline.fields.is_empty() {
        return fail("IR baseline has no fields from input PCAP".to_string());
    }

    // Step 2b: Normalize the input PCAP by regenerating from the tshark-parsed
    // IR. This ensures the comparison baseline and output both go through the
    // same IR→PCAP path (byte-aligned fields, same pcap generator), so
    // sub-byte precision loss is symmetric and doesn't cause false negatives.
    let (input_pcap_bytes, input_pdml) = match pcap_from_ir(&ir_baseline, proto, paths) {
        Ok(bytes) => match tshark_from_pcap_bytes(&bytes, proto, paths) {
            Ok(pdml) => (bytes, pdml),
            // If re-parse fails, fall back to the raw input.
            Err(_) => (input_pcap_bytes, input_pdml_raw),
        },
        Err(_) => (input_pcap_bytes, input_pdml_raw),
    };
    let _ = input_pcap_bytes; // keep for future use / silence unused warning

    // Step 3+4: Crossgen — generate code, re-extract to IR
    let (crossgen_result, ir_roundtrip) = crossgen_with_ir(&ir_baseline, proto, target, paths);

    let ir_roundtrip = match ir_roundtrip {
        Some(rt) => rt,
        None => return PipelineResult {
            protocol: proto.to_string(),
            target: target.to_string(),
            pcap_pass: false,
            pcap_fields_total: 0,
            pcap_fields_match: 0,
            crossgen_pass: crossgen_result.passed,
            crossgen_fields_agree: crossgen_result.fields_agree,
            crossgen_fields_mismatch: crossgen_result.fields_mismatch,
            error: crossgen_result.error,
            pcap_diffs: vec![],
            ir_stage1: None, ir_stage2: None, ir_stage3: None,
        },
    };

    // Step 5: Generate output PCAP from roundtrip IR
    let output_pcap_bytes = match pcap_from_ir(&ir_roundtrip, proto, paths) {
        Ok(b) => b,
        Err(e) => return PipelineResult {
            protocol: proto.to_string(),
            target: target.to_string(),
            pcap_pass: false,
            pcap_fields_total: 0,
            pcap_fields_match: 0,
            crossgen_pass: crossgen_result.passed,
            crossgen_fields_agree: crossgen_result.fields_agree,
            crossgen_fields_mismatch: crossgen_result.fields_mismatch,
            error: Some(format!("output PCAP generation: {}", e)),
            pcap_diffs: vec![],
            ir_stage1: None, ir_stage2: None, ir_stage3: None,
        },
    };

    // Step 6: Parse output PCAP with tshark
    let output_pdml = match tshark_from_pcap_bytes(&output_pcap_bytes, proto, paths) {
        Ok(p) => p,
        Err(e) => return PipelineResult {
            protocol: proto.to_string(),
            target: target.to_string(),
            pcap_pass: false,
            pcap_fields_total: 0,
            pcap_fields_match: 0,
            crossgen_pass: crossgen_result.passed,
            crossgen_fields_agree: crossgen_result.fields_agree,
            crossgen_fields_mismatch: crossgen_result.fields_mismatch,
            error: Some(format!("tshark output parse: {}", e)),
            pcap_diffs: vec![],
            ir_stage1: None, ir_stage2: None, ir_stage3: None,
        },
    };

    // Step 7: Compare PCAPs — the acid test
    let pcap_result = comparator::compare_pdml_protocols(&input_pdml, &output_pdml, proto);

    // Step 8: If PCAP comparison fails, compute IR diagnostics
    let ir_from_output = extractors::tshark::to_protocol_def(&output_pdml);
    let diagnostics = comparator::pipeline_diagnostics(
        pcap_result,
        &ir_baseline,
        Some(&ir_roundtrip),
        Some(&ir_from_output),
    );

    PipelineResult {
        protocol: proto.to_string(),
        target: target.to_string(),
        pcap_pass: diagnostics.pcap_result.pass,
        pcap_fields_total: diagnostics.pcap_result.fields_total,
        pcap_fields_match: diagnostics.pcap_result.fields_match,
        crossgen_pass: crossgen_result.passed,
        crossgen_fields_agree: crossgen_result.fields_agree,
        crossgen_fields_mismatch: crossgen_result.fields_mismatch,
        error: None,
        pcap_diffs: diagnostics.pcap_result.fields_differ,
        ir_stage1: diagnostics.ir_stage1,
        ir_stage2: diagnostics.ir_stage2,
        ir_stage3: diagnostics.ir_stage3,
    }
}

/// Pipeline command: full PCAP → IR → code → IR → PCAP → compare round-trip.
pub(crate) fn cmd_pipeline(
    proto: &str,
    target: &str,
    input_pcap: Option<&Path>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    let targets: Vec<&str> = if target == "all" {
        vec!["etherparse", "c", "scapy", "kaitai", "pcap", "libpcap", "omi", "suricata"]
    } else {
        vec![target]
    };

    let mut results = Vec::new();
    for t in &targets {
        let result = pipeline_one(proto, t, input_pcap, paths);
        results.push(result);
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        println!("Pipeline: {} → IR → code → IR → PCAP → compare", proto);
        println!("{}", "=".repeat(72));
        for r in &results {
            let pcap_icon = if r.pcap_pass { "PASS" } else { "FAIL" };
            let cg_icon = if r.crossgen_pass { "pass" } else { "fail" };
            print!(
                "  {:<12} PCAP: {} ({}/{} fields)  crossgen: {} ({}/{})",
                r.target, pcap_icon, r.pcap_fields_match, r.pcap_fields_total,
                cg_icon, r.crossgen_fields_agree, r.crossgen_fields_agree + r.crossgen_fields_mismatch,
            );
            if let Some(ref e) = r.error {
                print!("  [{}]", e);
            }
            println!();

            // Show PCAP diffs if failed
            if !r.pcap_pass && !r.pcap_diffs.is_empty() {
                for diff in &r.pcap_diffs {
                    println!(
                        "    {} @ byte {}: input={} output={}",
                        diff.field_name, diff.pos, diff.input_hex,
                        if diff.output_hex.is_empty() { "(missing)" } else { &diff.output_hex }
                    );
                }
            }

            // Show IR stage diagnostics if PCAP failed
            if !r.pcap_pass {
                if let Some(ref s1) = r.ir_stage1 {
                    if s1.fields_mismatch > 0 {
                        println!("    IR stage 1 (generator): {}/{} fields agree",
                            s1.fields_agree, s1.total_fields);
                    }
                }
                if let Some(ref s2) = r.ir_stage2 {
                    if s2.fields_mismatch > 0 {
                        println!("    IR stage 2 (serialization): {}/{} fields agree",
                            s2.fields_agree, s2.total_fields);
                    }
                }
                if let Some(ref s3) = r.ir_stage3 {
                    if s3.fields_mismatch > 0 {
                        println!("    IR stage 3 (end-to-end): {}/{} fields agree",
                            s3.fields_agree, s3.total_fields);
                    }
                }
            }
        }

        let total_pass = results.iter().filter(|r| r.pcap_pass).count();
        println!("\n{}/{} targets pass PCAP round-trip", total_pass, results.len());
    }

    Ok(())
}

/// Pipeline matrix: run pipeline across all curated protocols × all targets.
pub(crate) fn cmd_pipeline_matrix(
    protos_filter: Option<&str>,
    targets_filter: Option<&str>,
    json_output: bool,
    workers: usize,
    paths: &SourcePaths,
) -> Result<()> {
    use rayon::prelude::*;

    let all_targets = vec!["etherparse", "c", "scapy", "kaitai", "pcap", "libpcap", "omi", "suricata"];
    let targets: Vec<&str> = if let Some(tf) = targets_filter {
        tf.split(',').map(|s| s.trim()).collect()
    } else {
        all_targets.clone()
    };

    let table = name_mapping::protocol_table();
    let protos: Vec<&str> = if let Some(pf) = protos_filter {
        pf.split(',').map(|s| s.trim()).collect()
    } else {
        table.iter().map(|p| p.canonical).collect()
    };

    #[derive(serde::Serialize)]
    struct MatrixRow {
        protocol: String,
        results: Vec<PipelineResult>,
        targets_pass: usize,
        targets_total: usize,
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .expect("failed to build rayon thread pool");

    let completed = std::sync::atomic::AtomicUsize::new(0);
    let total = protos.len();
    let num_targets = targets.len();

    eprintln!("Running pipeline-matrix: {} protocols × {} targets = {} cells ({} workers)",
              total, num_targets, total * num_targets, workers);

    let rows: Vec<MatrixRow> = pool.install(|| {
        protos.par_iter().map(|proto| {
            let mut row_results = Vec::new();
            let mut pass_count = 0;

            for t in &targets {
                let result = pipeline_one(proto, t, None, paths);
                if result.pcap_pass { pass_count += 1; }
                row_results.push(result);
            }

            let done = completed.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            eprintln!("[{}/{}] {} {}/{}", done, total, proto, pass_count, num_targets);

            MatrixRow {
                protocol: proto.to_string(),
                results: row_results,
                targets_pass: pass_count,
                targets_total: num_targets,
            }
        }).collect()
    });

    // Recompute totals from collected rows
    let mut totals: Vec<usize> = vec![0; targets.len()];
    for row in &rows {
        for (ti, r) in row.results.iter().enumerate() {
            if r.pcap_pass { totals[ti] += 1; }
        }
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        // Print header
        print!("{:<20}", "Protocol");
        for t in &targets {
            print!(" {:<12}", t);
        }
        println!(" Score");
        println!("{}", "-".repeat(20 + targets.len() * 13 + 8));

        for row in &rows {
            print!("{:<20}", row.protocol);
            for r in &row.results {
                let icon = if r.pcap_pass { "PASS" }
                    else if r.error.is_some() { "ERR" }
                    else { "FAIL" };
                print!(" {:<12}", icon);
            }
            println!(" {}/{}", row.targets_pass, row.targets_total);
        }

        // Print totals
        println!("{}", "-".repeat(20 + targets.len() * 13 + 8));
        print!("{:<20}", "Total PASS");
        for t in &totals {
            print!(" {:<12}", t);
        }
        println!(" {}/{}", totals.iter().sum::<usize>(), protos.len() * targets.len());
    }

    Ok(())
}

pub(crate) fn cmd_crossgen(
    proto: &str,
    target: &str,
    tier: &str,
    report: Option<&Path>,
    min_pass: usize,
    update_cache: bool,
    no_regressions: bool,
    json_output: bool,
    ir_source: Option<&str>,
    paths: &SourcePaths,
) -> Result<()> {
    if ir_source.is_some() && proto == "all" {
        anyhow::bail!("--ir-source applies to a single --proto");
    }
    let targets: Vec<&str> = if target == "all" {
        vec!["etherparse", "c", "scapy", "kaitai", "pcap", "libpcap", "omi", "suricata"]
    } else {
        vec![target]
    };

    if proto == "all" {
        return crossgen_batch(
            &targets, tier, report, min_pass, update_cache, no_regressions, json_output, paths,
        );
    }

    // Single protocol mode
    let mut results = Vec::new();
    for &t in &targets {
        match crossgen_one(proto, t, paths, ir_source) {
            Some(r) => results.push(r),
            None => {
                eprintln!("  [-] {} → not applicable", t);
            }
        }
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        println!("Cross-generator round-trip for {}", proto);
        println!("{:-<60}", "");
        for r in &results {
            let status = if r.passed { "PASS" } else { "FAIL" };
            print!(
                "  {} {:12} fields: {} → {} (agree: {}",
                if r.passed { "✓" } else { "✗" },
                r.target,
                r.original_fields,
                r.roundtrip_fields,
                r.fields_agree,
            );
            if r.fields_mismatch > 0 {
                print!(", mismatch: {}", r.fields_mismatch);
            }
            if let Some(ref class) = r.failure_class {
                print!(", class: {}", class);
            }
            if !r.quality_flags.is_empty() {
                print!(", flags: {}", r.quality_flags.join("+"));
            }
            if let Some(ref e) = r.error {
                print!(", error: {}", e);
            }
            println!(") [{}]", status);
            // Phase 0.1: per-field mismatch detail
            for d in &r.field_diffs {
                println!(
                    "        {:24} @bit {:<4} {:<3}b  {:<10} expected={} actual={}",
                    d.name, d.offset_bits, d.size_bits, d.issue, d.expected, d.actual
                );
            }
        }
    }

    Ok(())
}

/// The scapy crossgen cache entry (no-regressions baseline).
#[derive(serde::Serialize, serde::Deserialize)]
struct ScapyCrossgenCacheEntry {
    passed: bool,
    /// failure bucket (A/B/D/G/other) — a change is a regression only
    /// when pass flips to fail, so buckets are advisory
    failure_class: Option<String>,
    timestamp: String,
}

/// Path of the scapy crossgen cache (PROTO_AUDIT_SCAPY_CROSSGEN_CACHE,
/// default scapy_crossgen_cache.json beside the binary / in the workdir).
fn scapy_crossgen_cache_path() -> PathBuf {
    PathBuf::from(
        std::env::var("PROTO_AUDIT_SCAPY_CROSSGEN_CACHE")
            .unwrap_or_else(|_| "scapy_crossgen_cache.json".to_string()),
    )
}

/// Path of the scapy-build cache (PROTO_AUDIT_SCAPY_BUILD_CACHE, default
/// scapy_build_cache.json) — the Phase 3 byte-exact build gate's
/// no-regressions baseline. Separate from the class-level scapy cache: a
/// build regression must not read as a class regression (and vice versa).
fn scapy_build_cache_path() -> PathBuf {
    PathBuf::from(
        std::env::var("PROTO_AUDIT_SCAPY_BUILD_CACHE")
            .unwrap_or_else(|_| "scapy_build_cache.json".to_string()),
    )
}

/// Batch mode: run every protocol in the selected tier across all targets.
///
/// Phase 0 of the scapy generation plan:
/// - `--tier curated|discovered|all` protocol selection (curated default)
/// - parallel execution (each scapy protocol is a python subprocess)
/// - per-protocol failure bucketing (A/B/D/G + quality flags C/E/F)
/// - the scapy-gap set count (§3.1(a) upstream scope)
/// - ratchet (`--min-pass`) + per-protocol no-regressions gates, mirroring
///   `roundtrip --proto all --gate/--min-byte-exact/--no-regressions`
fn crossgen_batch(
    targets: &[&str],
    tier: &str,
    report: Option<&Path>,
    min_pass: usize,
    update_cache: bool,
    no_regressions: bool,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    use rayon::prelude::*;

    // Regression baselines are read BEFORE --update-cache can overwrite
    // them — each cache only when its target is running (a scapy-build-only
    // run must not demand the class-level cache, and vice versa)
    let wants_scapy = targets.contains(&"scapy");
    let wants_build = targets.contains(&"scapy-build");
    let load_baseline = |path: PathBuf, env: &str| {
        let raw = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "--no-regressions needs a readable baseline cache at {} (set {})",
                path.display(),
                env
            )
        })?;
        serde_json::from_str(&raw)
            .with_context(|| format!("parsing baseline cache {}", path.display()))
    };
    let baseline: Option<std::collections::BTreeMap<String, ScapyCrossgenCacheEntry>> =
        if no_regressions && wants_scapy {
            Some(load_baseline(
                scapy_crossgen_cache_path(),
                "PROTO_AUDIT_SCAPY_CROSSGEN_CACHE",
            )?)
        } else {
            None
        };
    let build_baseline: Option<std::collections::BTreeMap<String, ScapyCrossgenCacheEntry>> =
        if no_regressions && wants_build {
            Some(load_baseline(
                scapy_build_cache_path(),
                "PROTO_AUDIT_SCAPY_BUILD_CACHE",
            )?)
        } else {
            None
        };

    // Tier protocol selection (Phase 0.2). Curated = the name-mapping table
    // (the default, and the ratchet set). Discovered protocols build IR
    // through the batch cache (scapy --dump-all / tshark PDML).
    let tier_filter = TierFilter::from_str(tier);
    let table = name_mapping::protocol_table();
    let mut protos: Vec<(String, Option<crate::discovery::DiscoveredProtocol>)> = table
        .iter()
        .filter(|_| tier_filter != TierFilter::Discovered)
        .map(|p| (p.canonical.to_string(), None))
        .collect();
    if tier_filter != TierFilter::Curated {
        let discovery_state = DiscoveryState::load_from_env();
        let discovered = discovery::all_protocols(&discovery_state);
        let mut extra: Vec<(String, Option<crate::discovery::DiscoveredProtocol>)> = discovered
            .into_iter()
            .filter(|(_, dp)| dp.tier == crate::discovery::Tier::Discovered)
            .map(|(name, dp)| (name, Some(dp)))
            .collect();
        extra.sort_by(|a, b| a.0.cmp(&b.0));
        protos.extend(extra);
    }

    eprintln!(
        "cross-gen --proto all: {} protocols × {} targets (tier: {})",
        protos.len(),
        targets.len(),
        tier
    );

    // The scapy-gap set (Phase 0.4) is computed once, not per protocol
    let scapy_gap = super::scapy_triage::scapy_gap_set();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(std::env::var("CROSSGEN_WORKERS")
            .ok()
            .and_then(|w| w.parse().ok())
            .unwrap_or(8))
        .build()
        .expect("failed to build rayon thread pool");

    let mut triage = super::scapy_triage::ScapyTriage::new();
    let mut all_results: Vec<serde_json::Value> = Vec::new();
    // Per-protocol scapy pass state for the no-regressions gate / cache
    let mut scapy_pass: std::collections::BTreeMap<String, ScapyCrossgenCacheEntry> =
        std::collections::BTreeMap::new();
    // Phase 3 build-gate pass state (its own cache — see
    // scapy_build_cache_path)
    let mut scapy_build_pass: std::collections::BTreeMap<String, ScapyCrossgenCacheEntry> =
        std::collections::BTreeMap::new();
    let timestamp = chrono_timestamp();

    let mut rows: Vec<(String, Vec<CrossGenResult>)> = pool.install(|| {
        protos
            .par_iter()
            .filter_map(|(name, dp)| {
                let mut proto_results = Vec::new();
                for &t in targets {
                    let r = match dp {
                        Some(dp) => {
                            // Discovered protocol: build IR via the batch cache
                            let batch = super::helpers::BatchCache::load(paths, &DiscoveryState::load_from_env());
                            match build_rich_ir_discovered(dp, &batch, paths) {
                                Ok(ir) => crossgen_one_with_ir(name, ir, t, paths),
                                Err(e) => Some(CrossGenResult {
                                    target: t.to_string(),
                                    passed: false,
                                    original_fields: 0,
                                    roundtrip_fields: 0,
                                    fields_agree: 0,
                                    fields_mismatch: 0,
                                    error: Some(format!("cannot build IR: {}", e)),
                                    splits_covered: 0,
                                    field_diffs: Vec::new(),
                                    failure_class: None,
                                    quality_flags: Vec::new(),
                                }),
                            }
                        }
                        None => crossgen_one(name, t, paths, None),
                    };
                    if let Some(r) = r {
                        proto_results.push(r);
                    }
                }
                if proto_results.is_empty() {
                    None
                } else {
                    Some((name.clone(), proto_results))
                }
            })
            .collect()
    });
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, proto_results) in &rows {
        let passed = proto_results.iter().filter(|r| r.passed).count();
        let total = proto_results.len();
        if !json_output {
            let detail: Vec<String> = proto_results
                .iter()
                .map(|r| {
                    let s = if r.passed { "ok" } else { "FAIL" };
                    format!("{}:{}", r.target, s)
                })
                .collect();
            println!(
                "  {} {:20} [{}/{}] {}",
                if passed == total { "✓" } else { "✗" },
                name,
                passed,
                total,
                detail.join(" "),
            );
        }
        // Record the scapy triage row (failure_class is set only for the
        // scapy target; passing scapy results record the quality flags too).
        // IR-build errors escape the scapy arm's decorator — bucket them
        // here so the table keeps §2 classes separate from no-IR protocols.
        if let Some(sr) = proto_results.iter().find(|r| r.target == "scapy") {
            let failure_class = sr.failure_class.as_deref().or_else(|| {
                match sr.error.as_deref() {
                    Some(e)
                        if e.contains("IR has no fields") || e.contains("cannot build IR") =>
                    {
                        Some("no_ir")
                    }
                    _ => None,
                }
            });
            triage.record(name, sr.passed, failure_class, &sr.quality_flags);
            scapy_pass.insert(
                name.clone(),
                ScapyCrossgenCacheEntry {
                    passed: sr.passed,
                    failure_class: failure_class.map(|s| s.to_string()),
                    timestamp: timestamp.clone(),
                },
            );
        }
        // Phase 3 build gate state (own cache)
        if let Some(br) = proto_results.iter().find(|r| r.target == "scapy-build") {
            scapy_build_pass.insert(
                name.clone(),
                ScapyCrossgenCacheEntry {
                    passed: br.passed,
                    failure_class: None,
                    timestamp: timestamp.clone(),
                },
            );
        }
        all_results.push(serde_json::json!({
            "protocol": name,
            "passed": passed,
            "total": total,
            "results": proto_results,
        }));
    }

    // --update-cache writes the refreshed per-protocol baseline — only
    // the caches whose target ran (a build-only run would otherwise wipe
    // the class-level cache with an empty map)
    if update_cache {
        if wants_scapy {
            let path = scapy_crossgen_cache_path();
            std::fs::write(&path, serde_json::to_string_pretty(&scapy_pass)?)
                .with_context(|| format!("writing {}", path.display()))?;
            eprintln!("  scapy crossgen cache written to {}", path.display());
        }
        if wants_build {
            let path = scapy_build_cache_path();
            std::fs::write(&path, serde_json::to_string_pretty(&scapy_build_pass)?)
                .with_context(|| format!("writing {}", path.display()))?;
            eprintln!("  scapy build cache written to {}", path.display());
        }
    }

    let fully_passed = all_results
        .iter()
        .filter(|r| r["passed"] == r["total"])
        .count();

    // The triage bucket table (Phase 0 acceptance artifact) + scapy-gap set
    let triage_text = triage.render(tier, &scapy_gap);
    let report_json = serde_json::json!({
        "summary": {
            "protocols": all_results.len(),
            "fully_passing": fully_passed,
        },
        "scapy_triage": triage,
        "scapy_gap": scapy_gap,
    });
    // Phase 2 acceptance driver outcome summary — the stack target's
    // pass/fail triage (chained / native_shadowed / raw / no route);
    // lands in stdout and at the end of the --report file
    let stack_summary = if targets.contains(&"scapy-stack") {
        let mut chained = 0;
        let mut shadowed = 0;
        let mut raw = 0;
        let mut no_route = 0;
        let mut other = 0;
        for row in &all_results {
            let Some(r) = row["results"]
                .as_array()
                .and_then(|rs| rs.iter().find(|r| r["target"] == "scapy-stack"))
            else {
                continue;
            };
            let err = r["error"].as_str().unwrap_or("");
            if r["passed"].as_bool().unwrap_or(false) {
                chained += 1;
            } else if err.contains("native_shadowed") {
                shadowed += 1;
            } else if err.contains("stack: raw") {
                raw += 1;
            } else if err.contains("no native-parent route")
                || err.contains("IR has no fields")
                || err.contains("empty_leaf")
            {
                no_route += 1;
            } else {
                other += 1;
            }
        }
        Some(format!(
            "scapy-stack outcomes (scapy-generation-plan.md Phase 2): \
             chained {} · native_shadowed {} · raw {} · no-route/no-IR/0-byte {} · other {}\n",
            chained, shadowed, raw, no_route, other
        ))
    } else {
        None
    };

    // Phase 3 build-gate outcome summary — byte-exact / first-diff /
    // length-mismatch / helper-error buckets, printed and appended to the
    // --report file
    let build_summary = if targets.contains(&"scapy-build") {
        let mut exact = 0;
        let mut length = 0;
        let mut diff = 0;
        let mut errors = 0;
        let mut no_ir = 0;
        for row in &all_results {
            let Some(r) = row["results"]
                .as_array()
                .and_then(|rs| rs.iter().find(|r| r["target"] == "scapy-build"))
            else {
                continue;
            };
            let err = r["error"].as_str().unwrap_or("");
            if r["passed"].as_bool().unwrap_or(false) {
                exact += 1;
            } else if err.contains("empty reference") {
                no_ir += 1;
            } else if err.contains("length mismatch") {
                length += 1;
            } else if err.contains("byte ") || err.contains("differs") {
                diff += 1;
            } else {
                errors += 1;
            }
        }
        Some(format!(
            "scapy-build outcomes (scapy-generation-plan.md Phase 3): \
             byte-exact {} · first-diff {} · length-mismatch {} · errors {} · no-fixed-IR {}
",
            exact, diff, length, errors, no_ir
        ))
    } else {
        None
    };

    if let Some(path) = report {
        // The scapy triage table only exists on scapy-target runs —
        // stack-only runs would print an empty 0/0 table
        let mut text = String::new();
        if targets.contains(&"scapy") {
            text.push_str(&triage_text);
        }
        if let Some(ref s) = stack_summary {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(s);
        }
        if let Some(ref s) = build_summary {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(s);
        }
        std::fs::write(path, &text)?;
        let mut jp = path.as_os_str().to_os_string();
        jp.push(".json");
        std::fs::write(PathBuf::from(jp), serde_json::to_string_pretty(&report_json)?)?;
        eprintln!("  triage report written to {}", path.display());
    }

    if json_output {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({
            "summary": {
                "protocols": all_results.len(),
                "fully_passing": fully_passed,
            },
            "scapy_triage": triage,
            "scapy_gap": super::scapy_triage::scapy_gap_set(),
            "results": all_results,
        }))?);
    } else {
        println!(
            "\nCross-generator summary: {}/{} protocols fully passing",
            fully_passed,
            all_results.len()
        );
        // The bucket table is the Phase 0 deliverable — print it on
        // scapy runs (and always to the --report file)
        if targets.contains(&"scapy") {
            println!();
            print!("{}", triage_text);
        }
        // Phase 2 acceptance driver outcome summary
        if let Some(ref s) = stack_summary {
            println!("\n{}", s.trim_end());
        }
        // Phase 3 build-gate outcome summary
        if let Some(ref s) = build_summary {
            println!("\n{}", s.trim_end());
        }
    }

    // Phase 0.5: per-protocol regression gate vs the checked-in baseline
    if let Some(baseline) = &baseline {
        let mut regressions = Vec::new();
        let mut improvements = Vec::new();
        for (name, entry) in baseline.iter() {
            match scapy_pass.get(name) {
                Some(now) => {
                    if !now.passed && entry.passed {
                        regressions.push(name.clone());
                    } else if now.passed && !entry.passed {
                        improvements.push(name.clone());
                    }
                }
                // Protocols missing from the current run (tier change,
                // renamed) do not gate — only measured-worse does
                None => {}
            }
        }
        for name in &improvements {
            eprintln!(
                "  improvement: {} now passing (commit the refreshed cache)",
                name
            );
        }
        if !regressions.is_empty() {
            anyhow::bail!(
                "SCAPY CROSSGEN REGRESSION GATE FAILED: {} protocol(s) worse than the baseline cache: {}",
                regressions.len(),
                regressions.join(", ")
            );
        }
    }

    // Phase 3 build gate: same per-protocol regression contract, own cache
    if let Some(build_baseline) = &build_baseline {
        let mut regressions = Vec::new();
        let mut improvements = Vec::new();
        for (name, entry) in build_baseline.iter() {
            match scapy_build_pass.get(name) {
                Some(now) => {
                    if !now.passed && entry.passed {
                        regressions.push(name.clone());
                    } else if now.passed && !entry.passed {
                        improvements.push(name.clone());
                    }
                }
                None => {}
            }
        }
        for name in &improvements {
            eprintln!(
                "  build improvement: {} now byte-exact (commit the refreshed cache)",
                name
            );
        }
        if !regressions.is_empty() {
            anyhow::bail!(
                "SCAPY BUILD REGRESSION GATE FAILED: {} protocol(s) worse than the baseline cache: {}",
                regressions.len(),
                regressions.join(", ")
            );
        }
    }

    // Ratchet: at least `min_pass` scapy protocols passing (the checked-in
    // scapy_crossgen_baseline). The stack target runs single-target: its
    // own ratchet counts fully_passed (all rows pass == the stack pass)
    if min_pass > 0 {
        let passing = if targets.contains(&"scapy") {
            triage.counts.pass
        } else {
            fully_passed
        };
        if passing < min_pass {
            anyhow::bail!(
                "SCAPY CROSSGEN RATCHET FAILED: {} passing < baseline {}",
                passing,
                min_pass
            );
        }
    }

    Ok(())
}

/// Decode a hex string (from the scapy helper's `--build-test` output) to
/// bytes; odd-length or non-hex input returns None.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}
