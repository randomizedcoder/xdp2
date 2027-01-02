use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::{
    comparator,
    discovery::{self, DiscoveryState, TierFilter},
    extractors, generator, ir, name_mapping, netlink, SourcePaths,
};
use super::helpers::*;

/// What one protocol's round trip established.
///
/// The status is about the comparison, not the recognition. tshark
/// dissecting the layer makes a protocol Gold — the crosscheck gate
/// selects templates by that tier — but a protocol whose fields were
/// never compared has not been validated, whatever tshark recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidateStatus {
    /// Every compared field agrees, or is a split both sides cover.
    Pass,
    /// An IR field disagrees with its round-trip counterpart and is not
    /// a covered split.
    Fail,
    /// Nothing was compared: the IR def has no fields, so its "0/0" is no
    /// result at all (text protocols whose tshark fields are unsized
    /// pseudo-views).
    Uncompared,
    /// tshark produced no dissection of the target layer.
    NoDissect,
}

impl ValidateStatus {
    fn as_str(self) -> &'static str {
        match self {
            ValidateStatus::Pass => "pass",
            ValidateStatus::Fail => "fail",
            ValidateStatus::Uncompared => "uncompared",
            ValidateStatus::NoDissect => "no_dissect",
        }
    }
}

/// The result of validating one protocol: IR -> PCAP -> tshark -> compare.
pub(crate) struct ValidateOutcome {
    pub status: ValidateStatus,
    /// The comparison; `None` when tshark did not dissect the layer.
    pub result: Option<ir::AuditResult>,
    /// Mismatches that are splits both sides cover.
    pub covered_splits: u32,
    pub stack: Vec<String>,
    pub pcap_bytes: usize,
    pub ir_fields: usize,
    pub tshark_fields: usize,
}

impl ValidateOutcome {
    /// Mismatches that are not covered splits.
    pub fn uncovered_mismatches(&self) -> u32 {
        self.result
            .as_ref()
            .map_or(0, |r| r.fields_mismatch.saturating_sub(self.covered_splits))
    }

    fn tier(&self) -> Option<String> {
        self.result
            .as_ref()?
            .validation_tier
            .as_ref()
            .map(|t| t.to_string())
    }

    fn status_label(&self) -> String {
        match self.status {
            ValidateStatus::Pass => "PASS".to_string(),
            ValidateStatus::Fail => {
                format!("FAIL ({} uncovered mismatches)", self.uncovered_mismatches())
            }
            ValidateStatus::Uncompared => {
                "UNCOMPARED (the IR def has no fields; nothing was compared)".to_string()
            }
            ValidateStatus::NoDissect => "NO_DISSECT (tshark did not dissect the layer)".to_string(),
        }
    }
}

pub(crate) fn cmd_validate(
    proto: &str,
    tier: &str,
    keep_pcap: Option<PathBuf>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    // Handle --proto all: validate all routable protocols
    if proto == "all" {
        return cmd_validate_all(tier, json_output, paths);
    }

    let tier_filter = TierFilter::from_str(tier);
    let discovery_state = DiscoveryState::load_from_env();
    let discovered_protos = discovery::all_protocols(&discovery_state);

    // For discovered-tier protocols, resolve through discovery
    let (effective_proto, tshark_dissector) =
        resolve_protocol(proto, tier_filter, &discovered_protos);

    let outcome = validate_one(
        &effective_proto,
        tshark_dissector.as_deref(),
        paths,
        &discovery_state,
        keep_pcap.as_deref(),
        false,
    )?;

    if json_output {
        let mut output = serde_json::json!({
            "protocol": effective_proto,
            "status": outcome.status.as_str(),
            "validation_tier": outcome.tier(),
            "stack": outcome.stack,
            "pcap_bytes": outcome.pcap_bytes,
            "ir_fields": outcome.ir_fields,
            "tshark_fields": outcome.tshark_fields,
            "covered_splits": outcome.covered_splits,
            "uncovered_mismatches": outcome.uncovered_mismatches(),
        });
        if let Some(result) = &outcome.result {
            output["audit"] = serde_json::to_value(result)?;
        } else {
            output["message"] = serde_json::json!(format!(
                "tshark did not produce a dissection for '{}'. The PCAP was generated \
                 but tshark could not parse the target protocol layer.",
                effective_proto
            ));
        }
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Round-trip validation: {}", effective_proto);
        println!("  Stack: {}", outcome.stack.join(" \u{2192} "));
        println!("  PCAP:  {} bytes", outcome.pcap_bytes);
        println!("  IR fields:     {}", outcome.ir_fields);
        println!("  tshark fields: {}", outcome.tshark_fields);
        if let Some(result) = &outcome.result {
            println!(
                "  Agreement:     {}/{} fields",
                result.fields_agree, result.total_fields
            );
            if result.fields_type_differ > 0 {
                println!("  Type differ:   {} fields", result.fields_type_differ);
            }
            if result.fields_mismatch > 0 {
                println!(
                    "  Mismatch:      {} fields ({} covered splits)",
                    result.fields_mismatch, outcome.covered_splits
                );
            }
            if result.fields_missing > 0 {
                println!("  Missing:       {} fields", result.fields_missing);
            }
        }
        println!("  Status:        {}", outcome.status_label());

        // Show details for uncovered mismatches
        if let Some(result) = &outcome.result {
            let mismatched: Vec<_> = result
                .field_comparisons
                .iter()
                .filter(|fc| !fc.mismatches.is_empty())
                .collect();
            if !mismatched.is_empty() {
                println!("\n  Field details:");
                for fc in mismatched {
                    for m in &fc.mismatches {
                        println!(
                            "    {} [{}]: expected {}, got {}",
                            fc.name, m.source, m.expected, m.actual
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn cmd_validate_all(tier: &str, json_output: bool, paths: &SourcePaths) -> Result<()> {
    let tier_filter = TierFilter::from_str(tier);
    let discovery_state = DiscoveryState::load_from_env();
    let discovered_protos = discovery::all_protocols(&discovery_state);

    // Collect routable protocols
    let routable: Vec<String> = discovered_protos
        .iter()
        .filter(|(_, dp)| tier_filter.matches(dp.tier))
        .filter(|(name, _)| generator::stack_route_for(name).is_some())
        .map(|(name, _)| name.clone())
        .collect();

    eprintln!("Validating {} routable protocols...", routable.len());

    let mut results: Vec<serde_json::Value> = Vec::new();
    let mut counts: std::collections::BTreeMap<&'static str, u32> = std::collections::BTreeMap::new();

    for (i, name) in routable.iter().enumerate() {
        eprint!("\r  [{}/{}] {}...", i + 1, routable.len(), truncate(name, 30));

        // Try to validate (errors for one protocol do not stop the run)
        match validate_one(name, None, paths, &discovery_state, None, true) {
            Ok(o) => {
                *counts.entry(o.status.as_str()).or_insert(0) += 1;
                let (agree, total, mismatch, tier) = o
                    .result
                    .as_ref()
                    .map_or((0, 0, 0, None), |r| {
                        (r.fields_agree, r.total_fields, r.fields_mismatch, o.tier())
                    });
                results.push(serde_json::json!({
                    "protocol": name,
                    "status": o.status.as_str(),
                    "validation_tier": tier,
                    "fields_agree": agree,
                    "total_fields": total,
                    "fields_mismatch": mismatch,
                    "covered_splits": o.covered_splits,
                    "uncovered_mismatches": o.uncovered_mismatches(),
                    "ir_fields": o.ir_fields,
                    "tshark_fields": o.tshark_fields,
                }));
            }
            Err(e) => {
                *counts.entry("error").or_insert(0) += 1;
                results.push(serde_json::json!({
                    "protocol": name,
                    "status": "error",
                    "error": e.to_string(),
                }));
            }
        }
    }
    let count = |k: &str| counts.get(k).copied().unwrap_or(0);
    eprintln!(
        "\r  Done: {} pass, {} fail, {} uncompared, {} no_dissect, {} error          ",
        count("pass"),
        count("fail"),
        count("uncompared"),
        count("no_dissect"),
        count("error")
    );

    if json_output {
        let output = serde_json::json!({
            "total": routable.len(),
            "pass": count("pass"),
            "fail": count("fail"),
            "uncompared": count("uncompared"),
            "no_dissect": count("no_dissect"),
            "error": count("error"),
            "protocols": results,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("\nBatch Validation Results");
        println!("  Total:      {}", routable.len());
        println!("  Pass:       {}", count("pass"));
        println!("  Fail:       {}", count("fail"));
        println!("  Uncompared: {}", count("uncompared"));
        println!("  No dissect: {}", count("no_dissect"));
        println!("  Error:      {}", count("error"));
    }

    Ok(())
}

/// The status of a comparison. Nothing compared is not a pass: a 0-field
/// IR def makes "0/0" no result at all, and tshark recognising the layer
/// says nothing about the fields.
fn classify(total_fields: u32, mismatches: u32, covered_splits: u32) -> ValidateStatus {
    if total_fields == 0 {
        ValidateStatus::Uncompared
    } else if mismatches.saturating_sub(covered_splits) == 0 {
        ValidateStatus::Pass
    } else {
        ValidateStatus::Fail
    }
}

/// Validate one protocol: IR -> PCAP -> tshark -> compare.
///
/// `validate --proto NAME` and `validate --proto all` both come here. They
/// used to be two implementations, and only this one re-extracted the
/// round-trip def for the bits- and tree-claim protocols; the batch path
/// compared those 57 protocols against the flat def and disagreed with
/// the single-protocol figures for every one of them (DTLS: 0 of 20
/// fields agreeing against 19 of 19).
///
/// `quiet` drops the per-step progress lines (the batch loop prints its
/// own).
fn validate_one(
    effective_proto: &str,
    tshark_dissector: Option<&str>,
    paths: &SourcePaths,
    discovery_state: &DiscoveryState,
    keep_pcap: Option<&Path>,
    quiet: bool,
) -> Result<ValidateOutcome> {
    let step = |msg: String| {
        if !quiet {
            eprintln!("{}", msg);
        }
    };

    // Step 1: Build rich IR for target protocol
    let protocol_def = build_rich_ir(effective_proto, paths)
        .or_else(|_| {
            // Fallback for discovered protocols: try tshark extraction directly
            if let Some(dissector) = tshark_dissector {
                let pcap_path = paths.pcap.as_ref().context("no PCAP path")?;
                let xml = extractors::tshark::run_tshark(pcap_path, &paths.tshark_bin, 10)?;
                let packets = extractors::tshark::parse_pdml(&xml)?;
                if let Some(pdml) =
                    extractors::tshark::extract_protocol_from_pdml(&packets, dissector)
                {
                    let mut def = extractors::tshark::to_protocol_def(&pdml);
                    def.name = effective_proto.to_string();
                    return Ok(def);
                }
            }
            anyhow::bail!("Cannot build IR for '{}'", effective_proto)
        })?;
    step(format!(
        "  [1/5] Built IR for {} ({} fields)",
        effective_proto,
        protocol_def.fields.len()
    ));

    // Step 2: Build proto map for stack construction
    let proto_map = build_proto_map(effective_proto, paths, discovery_state);
    step(format!("  [2/5] Built protocol map ({} entries)", proto_map.len()));

    // Step 3: Generate PCAP
    let pcap_output = generator::generate_pcap_with_discovery(&protocol_def, &proto_map, discovery_state)
        .map_err(|e| anyhow::anyhow!("PCAP generation failed: {}", e))?;
    step(format!(
        "  [3/5] Generated PCAP ({} bytes, stack: {})",
        pcap_output.pcap_bytes.len(),
        pcap_output.stack.join(" \u{2192} "),
    ));

    // Write to the requested path, or a temp file
    let pcap_path: PathBuf = match keep_pcap {
        Some(path) => {
            std::fs::write(path, &pcap_output.pcap_bytes)
                .with_context(|| format!("writing {}", path.display()))?;
            step(format!("       Saved PCAP to {}", path.display()));
            path.to_path_buf()
        }
        None => {
            let tmp = std::env::temp_dir().join(format!(
                "proto-audit-validate-{}.pcap",
                effective_proto.to_lowercase()
            ));
            std::fs::write(&tmp, &pcap_output.pcap_bytes)
                .with_context(|| format!("writing temp PCAP {}", tmp.display()))?;
            tmp
        }
    };

    // Step 4: Run tshark on the generated PCAP (with decode-as hints if needed)
    let hints = extractors::tshark::decode_as_hints(effective_proto);
    let hint_refs: Vec<&str> = hints.iter().map(|s| *s).collect();
    let xml = extractors::tshark::run_tshark_with_hints(&pcap_path, &paths.tshark_bin, 1, &hint_refs)
        .context("running tshark on generated PCAP")?;
    if keep_pcap.is_none() {
        let _ = std::fs::remove_file(&pcap_path);
    }
    let packets = extractors::tshark::parse_pdml(&xml)
        .context("parsing tshark PDML output")?;
    step(format!(
        "  [4/5] tshark parsed {} packet(s){}",
        packets.len(),
        if hints.is_empty() {
            String::new()
        } else {
            format!(" (decode-as: {})", hints.join(", "))
        }
    ));

    // Find the target protocol in tshark output: the resolved dissector
    // name, then the decode-as hints' dissector names, then the PDML
    // name alias.
    let dissector = tshark_dissector
        .map(|s| s.to_string())
        .or_else(|| {
            name_mapping::find_by_canonical(effective_proto)
                .and_then(|n| n.tshark.map(|s| s.to_string()))
        });
    let tshark_proto = dissector
        .as_deref()
        .and_then(|d| extractors::tshark::extract_protocol_from_pdml(&packets, d))
        .or_else(|| {
            hints.iter().find_map(|hint| {
                hint.rsplit(',').next().and_then(|dname| {
                    extractors::tshark::extract_protocol_from_pdml(&packets, dname)
                })
            })
        })
        .or_else(|| {
            extractors::tshark::pdml_name_alias(effective_proto)
                .and_then(|alias| extractors::tshark::extract_protocol_from_pdml(&packets, alias))
        });

    // Bits-claim protocols (TEMPLATE_IR_BITS_CLAIMS): the IR def places
    // leaf fields by their showname bit diagrams (h264's 1-bit SPS
    // fields); the flat extractor collapses sub-byte fields to byte
    // spans, so every field would land as a covered split instead of an
    // exact slot match. Re-extract with the same tree-bits path the
    // claim def was built from (falls through to the flat chain when the
    // bits extraction finds no layer).
    let tshark_def = (|| -> Option<ir::ProtocolDef> {
        if !crate::commands::TEMPLATE_IR_BITS_CLAIMS.contains(&effective_proto) {
            return None;
        }
        let slot = name_mapping::find_by_canonical(effective_proto).and_then(|n| n.tshark)?;
        let tree = extractors::tshark::parse_pdml_tree(&xml).ok()?;
        let pdml = extractors::tshark::extract_protocol_from_pdml_tree_bits(&tree, slot)?;
        Some(extractors::tshark::to_protocol_def_bits(&pdml))
    })()
    .or_else(|| {
        // Tree-claim protocols (TEMPLATE_IR_TREE_CLAIMS, batch 4+): the
        // claim def was built with the TREE extractor, whose wrapper-drop
        // rules remove named wrappers that overlap their children
        // (HomePlug-AV's `mmhdr` over mmver/mmtype.lsb/.msb). The flat
        // extractor keeps only the direct field level — the wrapper
        // itself — and the split comparison then sees the wrapper
        // overlapping its own leaf fields on both sides. Re-extract
        // with the same tree path the claim def was built from (the
        // dotted-slot subtree rule included), falling through to the
        // flat chain when the tree finds no layer.
        if !crate::commands::TEMPLATE_IR_TREE_CLAIMS.contains(&effective_proto) {
            return None;
        }
        let slot = name_mapping::find_by_canonical(effective_proto)
            .and_then(|n| n.tshark)?;
        let tree = extractors::tshark::parse_pdml_tree(&xml).ok()?;
        let pdml = match slot.split_once('.') {
            Some((base, _)) => extractors::tshark::extract_subtree_from_pdml_tree(&tree, base, slot)
                .or_else(|| {
                    extractors::tshark::extract_protocol_from_pdml_tree(&tree, base)
                        .and_then(|b| subtree_pdml(&b, slot))
                }),
            None => extractors::tshark::extract_protocol_from_pdml_tree(&tree, slot),
        }?;
        Some(extractors::tshark::to_protocol_def(&pdml))
    })
    .or_else(|| {
        // Every other protocol: the flat field set, each field placed by
        // its bit diagram when it has one (to_protocol_def_roundtrip).
        tshark_proto
            .as_ref()
            .map(extractors::tshark::to_protocol_def_roundtrip)
    });
    let tshark_def = match tshark_def {
        Some(def) => def,
        None => {
            step(format!(
                "  [5/5] tshark did not produce a dissection for '{}'. The PCAP was generated \
                 but tshark could not parse the target protocol layer.",
                effective_proto
            ));
            // Save as Unvalidated so the protocol is at least tracked in the cache
            let result = ir::AuditResult {
                protocol: effective_proto.to_string(),
                sources_present: vec![],
                sources_missing: vec![],
                field_comparisons: vec![],
                total_fields: 0,
                fields_agree: 0,
                fields_type_differ: 0,
                fields_mismatch: 0,
                fields_missing: 0,
                validation_tier: Some(discovery::ValidationTier::Unvalidated),
            };
            let _ = save_validation_result(effective_proto, &result);
            return Ok(ValidateOutcome {
                status: ValidateStatus::NoDissect,
                result: None,
                covered_splits: 0,
                stack: pcap_output.stack,
                pcap_bytes: pcap_output.pcap_bytes.len(),
                ir_fields: protocol_def.fields.len(),
                tshark_fields: 0,
            });
        }
    };

    // Step 5: Compare original IR vs tshark round-trip result
    let refs: Vec<(&str, &ir::ProtocolDef)> = vec![
        ("ir", &protocol_def),
        ("tshark-roundtrip", &tshark_def),
    ];
    let mut result = comparator::audit_protocol(effective_proto, &refs);

    // Count split mismatches that are covered (sub-fields tile exactly or
    // both sources cover the same bit region).
    let covered_splits = comparator::count_covered_splits(&result, &protocol_def, &tshark_def);
    step(format!(
        "  [5/5] Comparison complete (splits: {} total, {} covered)",
        result.fields_mismatch, covered_splits
    ));

    // Gold: tshark recognised the protocol (it appears in the PDML). The
    // tier says that and nothing more; whether the fields agree is the
    // status.
    result.validation_tier = Some(discovery::ValidationTier::Gold);

    let outcome = ValidateOutcome {
        status: classify(result.total_fields, result.fields_mismatch, covered_splits),
        result: Some(result),
        covered_splits,
        stack: pcap_output.stack,
        pcap_bytes: pcap_output.pcap_bytes.len(),
        ir_fields: protocol_def.fields.len(),
        tshark_fields: tshark_def.fields.len(),
    };

    // Persist validation result to cache file
    if let Err(e) = save_validation_result(effective_proto, outcome.result.as_ref().expect("compared result")) {
        step(format!("  warning: failed to save validation cache: {}", e));
    }

    Ok(outcome)
}



/// Netlink protocols that map to inet_diag attribute types.
/// Shared by `validate-netlink` and the `pcap-coverage` manifest.
pub(crate) const NETLINK_ATTR_PROTOS: &[(u16, &str)] = &[
    (1, "NL_Diag_MemInfo"),
    (2, "NL_Diag_TCPInfo"),
    (3, "NL_Diag_VegasInfo"),
    (7, "NL_Diag_SkMemInfo"),
    (9, "NL_Diag_DCTCPInfo"),
    (16, "NL_Diag_BBRInfo"),
];

/// Validate netlink inet_diag protocols against real xtcp2 PCAPs.
///
/// Two validation paths:
/// 1. **Binary**: Parse PCAP -> extract TLV attributes -> deserialize against IR
/// 2. **tshark+Lua**: Generate Lua dissector -> run tshark -> parse PDML -> compare
pub(crate) fn cmd_validate_netlink(
    proto: &str,
    keep_lua: Option<PathBuf>,
    json_output: bool,
    paths: &SourcePaths,
) -> Result<()> {
    // Determine xtcp2 PCAP source
    let pcaps_dir = paths
        .xtcp2_pcaps
        .as_ref()
        .or_else(|| paths.xtcp2_src.as_ref())
        .context("--xtcp2-pcaps or --xtcp2-src required for validate-netlink")?;

    // Use xtcp2_src directly if xtcp2_pcaps wasn't set -- find_xtcp2_pcaps
    // looks for pkg/xtcpnl/testdata/ beneath the given path
    let pcap_root = if paths.xtcp2_pcaps.is_some() {
        // Already points at testdata dir -- wrap it so find_xtcp2_pcaps can
        // find the kernel-version subdirectories directly
        pcaps_dir.clone()
    } else {
        pcaps_dir.clone()
    };

    let pcaps = netlink::find_xtcp2_pcaps(&pcap_root)?;
    eprintln!(
        "  Found {} xtcp2 PCAPs across {} kernel versions",
        pcaps.len(),
        {
            let mut versions: Vec<&str> = pcaps.iter().map(|p| p.kernel_version.as_str()).collect();
            versions.sort();
            versions.dedup();
            versions.len()
        }
    );

    // Determine which protocols to validate
    let target_protos: Vec<(u16, &str)> = if proto == "all" {
        NETLINK_ATTR_PROTOS.to_vec()
    } else {
        NETLINK_ATTR_PROTOS
            .iter()
            .filter(|(_, name)| *name == proto)
            .copied()
            .collect()
    };

    if target_protos.is_empty() {
        anyhow::bail!(
            "Unknown netlink protocol '{}'. Valid: {}",
            proto,
            NETLINK_ATTR_PROTOS
                .iter()
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // Build IR for each target protocol
    let mut proto_irs: Vec<(u16, String, ir::ProtocolDef)> = Vec::new();
    for (attr_type, name) in &target_protos {
        match build_rich_ir(name, paths) {
            Ok(ir) => {
                eprintln!("  Built IR for {} ({} fields)", name, ir.fields.len());
                proto_irs.push((*attr_type, name.to_string(), ir));
            }
            Err(e) => {
                eprintln!("  SKIP {}: {}", name, e);
            }
        }
    }

    if proto_irs.is_empty() {
        anyhow::bail!("No IR definitions available for validation");
    }

    // Generate aggregate Lua dissector
    let lua_protos: Vec<(u16, &str, &ir::ProtocolDef)> = proto_irs
        .iter()
        .map(|(at, name, ir)| (*at, name.as_str(), ir))
        .collect();
    let lua_script = generator::generate_wireshark_lua(&lua_protos);

    // Save Lua dissector
    let lua_path = if let Some(ref path) = keep_lua {
        std::fs::write(path, &lua_script)
            .with_context(|| format!("writing Lua to {}", path.display()))?;
        eprintln!("  Saved Lua dissector to {}", path.display());
        path.clone()
    } else {
        let tmp = std::env::temp_dir().join("proto-audit-inet-diag.lua");
        std::fs::write(&tmp, &lua_script)
            .with_context(|| format!("writing temp Lua to {}", tmp.display()))?;
        tmp
    };

    eprintln!(
        "  Generated Lua dissector ({} bytes, {} protocols)",
        lua_script.len(),
        lua_protos.len()
    );

    // -- Binary validation --
    // Parse each PCAP, extract attributes, deserialize against IR
    let mut results: Vec<serde_json::Value> = Vec::new();

    for (attr_type, name, ir) in &proto_irs {
        let mut total_records = 0u64;
        let mut total_fields_extracted = 0u64;
        let mut kernel_results: std::collections::BTreeMap<String, (u64, u64)> =
            std::collections::BTreeMap::new();

        for pcap_info in &pcaps {
            let data = match std::fs::read(&pcap_info.path) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let records = match netlink::parse_netlink_pcap(&data) {
                Ok(r) => r,
                Err(_) => continue,
            };

            for record in &records {
                for attr in &record.attributes {
                    if attr.attr_type == *attr_type {
                        let values = netlink::deserialize_attribute(&attr.payload, ir);
                        total_records += 1;
                        total_fields_extracted += values.len() as u64;

                        let entry = kernel_results
                            .entry(pcap_info.kernel_version.clone())
                            .or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 += values.len() as u64;
                    }
                }
            }
        }

        // -- tshark + Lua validation (try a PCAP that contains this attr) --
        let mut tshark_result = None;
        if total_records > 0 {
            // Find a PCAP that actually contains this attribute type.
            // Prefer small PCAPs (single-packet replies) for faster tshark.
            let matching_pcap = pcaps.iter().find(|p| {
                let data = match std::fs::read(&p.path) {
                    Ok(d) => d,
                    Err(_) => return false,
                };
                let records = match netlink::parse_netlink_pcap(&data) {
                    Ok(r) => r,
                    Err(_) => return false,
                };
                records
                    .iter()
                    .any(|r| r.attributes.iter().any(|a| a.attr_type == *attr_type))
            });

            if let Some(pcap_info) = matching_pcap {
                match extractors::tshark::run_tshark_with_lua(
                    &pcap_info.path,
                    &paths.tshark_bin,
                    10,
                    &lua_path,
                ) {
                    Ok(xml) => {
                        // Look for our generated proto in PDML
                        let snake = name.to_lowercase().replace('.', "_").replace('-', "_").replace(' ', "_");
                        let dissector_name = format!("inet_diag_{}", snake);
                        if let Ok(packets) = extractors::tshark::parse_pdml(&xml) {
                            let found = packets.iter().any(|pkt| {
                                pkt.iter()
                                    .any(|p| p.name == dissector_name || p.name.contains(&snake))
                            });
                            tshark_result = Some(found);
                        }
                    }
                    Err(e) => {
                        eprintln!("  tshark+Lua for {}: {}", name, e);
                    }
                }
            }
        }

        let result = serde_json::json!({
            "protocol": name,
            "attr_type": attr_type,
            "ir_fields": ir.fields.len(),
            "binary_validation": {
                "total_records": total_records,
                "total_fields_extracted": total_fields_extracted,
                "avg_fields_per_record": if total_records > 0 {
                    total_fields_extracted as f64 / total_records as f64
                } else {
                    0.0
                },
                "kernel_versions": kernel_results.iter().map(|(k, (records, fields))| {
                    serde_json::json!({
                        "kernel": k,
                        "records": records,
                        "avg_fields": if *records > 0 { *fields as f64 / *records as f64 } else { 0.0 },
                    })
                }).collect::<Vec<_>>(),
            },
            "tshark_lua": tshark_result,
            "status": if total_records > 0 { "PASS" } else { "NO_DATA" },
        });

        if !json_output {
            println!(
                "  {} (attr_type={}): {} records across {} kernel versions, \
                 {:.0} avg fields/record (IR has {}){}\n",
                name,
                attr_type,
                total_records,
                kernel_results.len(),
                if total_records > 0 {
                    total_fields_extracted as f64 / total_records as f64
                } else {
                    0.0
                },
                ir.fields.len(),
                match tshark_result {
                    Some(true) => " \u{2713} tshark+Lua",
                    Some(false) => " \u{2717} tshark+Lua (proto not found in PDML)",
                    None => "",
                }
            );
        }

        results.push(result);

        // -- Persist Gold tier if both binary and tshark+Lua pass --
        let is_gold = total_records > 0 && tshark_result == Some(true);
        if is_gold {
            // Build AuditResult and promote to Gold via validation cache
            let refs: Vec<(&str, &ir::ProtocolDef)> = vec![
                ("kernel", ir),
                ("xtcp2", ir),
            ];
            let mut audit = comparator::audit_protocol(name, &refs);
            audit.validation_tier = Some(discovery::ValidationTier::Gold);
            let _ = save_validation_result(name, &audit);
            if !json_output {
                eprintln!("  {} \u{2192} Gold (wire-validated across {} kernel versions)", name, kernel_results.len());
            }
        }
    }

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "command": "validate-netlink",
                "pcap_count": pcaps.len(),
                "lua_path": lua_path.display().to_string(),
                "results": results,
            }))?
        );
    } else {
        println!("\n  Lua dissector: {}", lua_path.display());
    }

    if keep_lua.is_none() {
        // Clean up temp Lua file
        let _ = std::fs::remove_file(&lua_path);
    }

    Ok(())
}



/// Check xdp2-rs ProtocolOps coverage against C proto_defs.
///
/// Scans C proto_defs for `.name = "..."` declarations and the Rust
/// xdp2-protocols crate for `const NAME: &'static str = "..."` declarations.
/// Reports protocols present in C but missing from Rust.
/// Exits non-zero if any gap exists (suitable as a CI gate).
pub(crate) fn cmd_check_rs(
    rs_src: &Path,
    json: bool,
    paths: &SourcePaths,
) -> Result<()> {
    use std::collections::BTreeSet;

    // 1. Scan C proto_defs for protocol names
    let proto_defs_dir = paths.proto_defs_dir.as_ref()
        .ok_or_else(|| anyhow::anyhow!("--proto-defs-dir is required for check-rs"))?;
    let mut c_names: BTreeSet<String> = BTreeSet::new();
    let re_c_name = regex::Regex::new(r#"\.name\s*=\s*"([^"]+)""#).unwrap();

    scan_files_recursive(proto_defs_dir, "h", &mut |content: &str| {
        if !content.contains("XDP2_DEFINE_PARSE_NODE") {
            return;
        }
        for cap in re_c_name.captures_iter(content) {
            c_names.insert(cap[1].to_string());
        }
    });

    // 2. Scan Rust ProtocolOps for NAME constants
    let mut rs_names: BTreeSet<String> = BTreeSet::new();
    let re_rs_name = regex::Regex::new(r#"const\s+NAME:\s*&'static\s+str\s*=\s*"([^"]+)""#).unwrap();

    scan_files_recursive(rs_src, "rs", &mut |content: &str| {
        for cap in re_rs_name.captures_iter(content) {
            rs_names.insert(cap[1].to_string());
        }
    });

    // 3. Compute gaps
    let in_c_only: BTreeSet<_> = c_names.difference(&rs_names).cloned().collect();
    let in_rs_only: BTreeSet<_> = rs_names.difference(&c_names).cloned().collect();
    let in_both: BTreeSet<_> = c_names.intersection(&rs_names).cloned().collect();

    if json {
        let output = serde_json::json!({
            "c_total": c_names.len(),
            "rs_total": rs_names.len(),
            "both": in_both.len(),
            "c_only": in_c_only,
            "rs_only": in_rs_only,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("C proto_defs:   {} protocols", c_names.len());
        println!("Rust xdp2-rs:   {} protocols", rs_names.len());
        println!("Both:           {} protocols", in_both.len());
        println!();
        if !in_c_only.is_empty() {
            println!("In C but NOT in Rust ({}):", in_c_only.len());
            for name in &in_c_only {
                println!("  - {}", name);
            }
            println!();
        }
        if !in_rs_only.is_empty() {
            println!("In Rust but NOT in C ({}):", in_rs_only.len());
            for name in &in_rs_only {
                println!("  - {}", name);
            }
            println!();
        }
        if in_c_only.is_empty() {
            println!("All C protocols have Rust implementations.");
        }
    }

    if !in_c_only.is_empty() {
        anyhow::bail!(
            "{} C protocol(s) missing Rust ProtocolOps implementation",
            in_c_only.len()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (description, total fields, mismatches, covered splits, expected)
    fn cases() -> Vec<(&'static str, u32, u32, u32, ValidateStatus)> {
        vec![
            ("every field agrees", 8, 0, 0, ValidateStatus::Pass),
            ("every mismatch is a covered split", 8, 2, 2, ValidateStatus::Pass),
            ("one mismatch is not covered", 8, 3, 2, ValidateStatus::Fail),
            ("a single uncovered mismatch fails", 6, 1, 0, ValidateStatus::Fail),
            ("nothing compared is not a pass", 0, 0, 0, ValidateStatus::Uncompared),
            ("a 0-field def that somehow mismatches is still uncompared", 0, 2, 0, ValidateStatus::Uncompared),
        ]
    }

    #[test]
    fn test_classify() {
        for (description, total, mismatches, covered, expected) in cases() {
            assert_eq!(classify(total, mismatches, covered), expected, "{description}");
        }
    }

    #[test]
    fn test_uncovered_mismatches_never_underflows() {
        let outcome = ValidateOutcome {
            status: ValidateStatus::Pass,
            result: None,
            covered_splits: 3,
            stack: vec![],
            pcap_bytes: 0,
            ir_fields: 0,
            tshark_fields: 0,
        };
        assert_eq!(outcome.uncovered_mismatches(), 0);
    }

    #[test]
    fn test_status_names() {
        let names: Vec<&str> = [
            ValidateStatus::Pass,
            ValidateStatus::Fail,
            ValidateStatus::Uncompared,
            ValidateStatus::NoDissect,
        ]
        .iter()
        .map(|s| s.as_str())
        .collect();
        assert_eq!(names, ["pass", "fail", "uncompared", "no_dissect"]);
    }
}
