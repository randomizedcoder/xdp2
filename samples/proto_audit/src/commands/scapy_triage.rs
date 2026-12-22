//! Scapy cross-gen failure triage (scapy-generation-plan.md Phase 0).
//!
//! `cross-gen --target scapy` class-level failures bucket into the classes
//! the plan's §2 table enumerates. The classification runs where the IR, the
//! round-trip result, and the field-mapping table are all in hand (the
//! scapy arm of `crossgen_one`), so the bucket table is derived from
//! evidence, not hand-bucketed.
//!
//! Failure classes (drive Phase 1):
//!   A. Class-name contract     — scapy_dump.py --extra cannot resolve the
//!                                generated class (lookup key ≠ emitted name)
//!   B. Quantization fallback   — (FieldType, size_bits) missing from
//!                                scapy_gen.toml falls back to the next
//!                                byte-aligned class, shifting the layout
//!                                (fixed in Phase 1.1: unmapped sizes emit
//!                                exact-bit BitField; residual B failures
//!                                point at the underlying split evidence)
//!   D. IR def conflicts        — source-level splits in the IR; the
//!                                validate comparator's covered-split
//!                                tolerance passes these (Phase 2.4), and
//!                                parent fields overlapping a repeat
//!                                group's representatives (Diameter `avp`)
//!                                are def conflicts, not generator bugs
//!   G. >64-bit fallback        — wide fields collapse to LongField
//!                                (fixed in Phase 1.1: unmapped wide sizes
//!                                emit exact-bit BitField)
//!   other                      — unclassified; inspect per-protocol JSON
//!
//! Quality flags (classes C/E/F) do NOT fail the class-level round trip —
//! the layout still round-trips — but mark generator-side weaknesses Phase 1
//! fixes; they are reported on both passing and failing protocols:
//!   C. sub-byte little-endian  — LEBitField absent from [le_prefixes]; the
//!                                generated class is wrong (big-endian
//!                                BitField) but the bit count round-trips
//!   E. empty enum dicts        — dispatch_table values exist in the IR but
//!                                the class emits `{}`
//!   F. name fidelity           — sanitization/dedup renames fields vs IR

use crate::ir::{Endian, FieldType, ProtocolDef};
use crate::type_mapping::ScapyGenMappings;

/// Bucket ids ordered by classification precedence.
pub(crate) const FAILURE_BUCKETS: &[(&str, &str)] = &[
    (
        "A",
        "class-name contract: scapy_dump.py --extra cannot resolve the generated class",
    ),
    (
        "B",
        "quantization fallback: (FieldType, size_bits) missing from scapy_gen.toml falls back to the next byte-aligned class",
    ),
    (
        "D",
        "IR def conflicts: covered splits (validate-style split tolerance) and repeat-group overlaps",
    ),
    (
        "G",
        ">64-bit fallback: wide fields collapse to LongField (8 bytes) — exact-bit fallback since Phase 1.1",
    ),
    (
        "other",
        "unclassified — inspect `cross-gen --proto <name> --target scapy --json`",
    ),
];

/// Harness buckets (not §2 generator classes — reported separately so
/// the failure table stays actionable):
///   no_ir    — the protocol has no extractable IR (nothing to generate)
///   python   — the generated module fails to load (invalid syntax,
///              undefined names, wrong constructor arity) — a generator
///              bug the §2 table did not enumerate; Phase 1 covers it
pub(crate) const HARNESS_BUCKETS: &[(&str, &str)] = &[
    ("no_ir", "no extractable IR — nothing to generate (not testable)"),
    (
        "python",
        "generated module fails to load: invalid syntax / undefined name / bad constructor arity",
    ),
];

/// Output-quality flags (plan §2 classes C/E/F) — reported alongside buckets.
pub(crate) const QUALITY_FLAG_LABELS: &[(&str, &str)] = &[
    (
        "subbyte_le",
        "C. sub-byte little-endian fields (LEBitField for sub-byte sizes since Phase 1.3)",
    ),
    (
        "empty_enum_dicts",
        "E. enum fields beyond the dispatch field still emit {} (no per-field value tables in the IR)",
    ),
    (
        "name_dedup",
        "F. sanitization renames fields vs IR (dedup suffix or separator replacement)",
    ),
];

/// Classify one scapy cross-gen result against the plan §2 classes.
///
/// Returns the bucket id ("A", "B", "D", "G", "other") for a failing
/// result, or `None` when the protocol passed.
pub(crate) fn classify_failure(
    ir: &ProtocolDef,
    passed: bool,
    error: Option<&str>,
    fields_mismatch: u32,
    splits_covered: u32,
    mappings: &ScapyGenMappings,
) -> Option<&'static str> {
    if passed {
        return None;
    }

    // A: the helper could not resolve the generated class by protocol name
    if let Some(err) = error {
        if err.contains("Unknown protocol") {
            return Some("A");
        }
        // no_ir: nothing to generate — not a generator failure
        if err.contains("IR has no fields") || err.contains("cannot build IR") {
            return Some("no_ir");
        }
        // python: the module fails to load — generator emits broken code
        if err.contains("Error loading") {
            return Some("python");
        }
    }
    if fields_mismatch == 0 {
        // Failed without layout disagreements: harness / helper errors
        // (unbuildable IR, python load failures) — not generator buckets
        return Some("other");
    }

    // D: every split is covered — both defs tile the same bit ranges with
    // different internal boundaries; the validate comparator's tolerance
    // would pass these (SAS_Identify-style def conflicts)
    if splits_covered == fields_mismatch {
        return Some("D");
    }

    // D (repeat-group conflicts): the IR carries a parent/summary field at a
    // repeat group's start overlapping the group's flattened representatives
    // (Diameter: `avp` 16b @160 alongside avp_code_0 32b @160) — a def
    // conflict, not a generator bug; the PacketListField cannot match both
    if !ir.repeats.is_empty() {
        let starts = ir
            .repeats
            .iter()
            .map(|r| r.start_bits)
            .collect::<std::collections::HashSet<_>>();
        if ir.fields.iter().any(|f| starts.contains(&f.offset_bits)) {
            return Some("D");
        }
    }

    // G: wide fields the map cannot express collapse to LongField
    let has_unmapped_wide = ir
        .fields
        .iter()
        .any(|f| f.size_bits > 64 && mappings.field_class(&f.field_type, f.size_bits).is_none());
    if has_unmapped_wide {
        return Some("G");
    }

    // B: any (FieldType, size_bits) pair missing from scapy_gen.toml makes
    // the generator fall back to the next byte-aligned class — the layout
    // shifts and every later field splits
    let has_unmapped_sub64 = ir.fields.iter().any(|f| {
        f.size_bits <= 64 && mappings.field_class(&f.field_type, f.size_bits).is_none()
    });
    if has_unmapped_sub64 {
        return Some("B");
    }

    Some("other")
}

/// Output-quality flags (plan §2 classes C/E/F) for a protocol — checked
/// on passing protocols too: these classes do not fail the class-level
/// round trip, they make the generated class quietly wrong or weak.
pub(crate) fn quality_flags(ir: &ProtocolDef, mappings: &ScapyGenMappings) -> Vec<&'static str> {
    let mut flags = Vec::new();

    // C: sub-byte little-endian fields — [le_prefixes] has no LEBitField,
    // so the generator emits a big-endian BitField (byte-swapped values on
    // LE hardware for multi-bit groups)
    if ir
        .fields
        .iter()
        .any(|f| f.size_bits < 8 && f.endian == Endian::Little)
    {
        flags.push("subbyte_le");
    }

    // E: enum-typed fields whose dicts stay empty — the generator populates
    // dicts from the IR dispatch table (Phase 1.4), so an enum field that IS
    // the dispatch field gets its values; every other enum field still
    // emits {} until the IR carries per-field value tables
    if ir.fields.iter().any(|f| {
        f.field_type == FieldType::Enum
            && ir.dispatch_field.as_deref() != Some(f.name.as_str())
    }) {
        flags.push("empty_enum_dicts");
    }

    // F: sanitization renames fields vs the IR (generator-side check —
    // the comparator matches by offset+size so renames pass silently)
    if crate::generator::scapy_field_renames(ir) {
        flags.push("name_dedup");
    }

    flags
}

/// One row of the triage count table.
#[derive(Default, serde::Serialize)]
pub(crate) struct TriageCounts {
    pub pass: usize,
    pub a_class_name: usize,
    pub b_quantization: usize,
    pub d_ir_def_conflict: usize,
    pub g_wide_fallback: usize,
    pub other: usize,
    // Harness buckets (reported separately from §2 classes)
    pub no_ir: usize,
    pub python_load: usize,
    // Quality flags (overlap pass and fail):
    pub flag_subbyte_le: usize,
    pub flag_empty_enum_dicts: usize,
    pub flag_name_dedup: usize,
}

/// Aggregate triage for one scapy target run.
#[derive(serde::Serialize)]
pub(crate) struct ScapyTriage {
    pub protocols: usize,
    pub counts: TriageCounts,
    /// Examples per bucket (first N protocol names) so the table is
    /// actionable without re-running the tool
    pub examples: std::collections::BTreeMap<String, Vec<String>>,
}

impl ScapyTriage {
    pub(crate) fn new() -> Self {
        Self {
            protocols: 0,
            counts: TriageCounts::default(),
            examples: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn record(
        &mut self,
        protocol: &str,
        passed: bool,
        failure_class: Option<&str>,
        flags: &[String],
    ) {
        self.protocols += 1;
        let bucket = if passed {
            self.counts.pass += 1;
            "PASS"
        } else {
            match failure_class {
                Some("A") => {
                    self.counts.a_class_name += 1;
                    "A"
                }
                Some("B") => {
                    self.counts.b_quantization += 1;
                    "B"
                }
                Some("D") => {
                    self.counts.d_ir_def_conflict += 1;
                    "D"
                }
                Some("G") => {
                    self.counts.g_wide_fallback += 1;
                    "G"
                }
                Some("no_ir") => {
                    self.counts.no_ir += 1;
                    "no_ir"
                }
                Some("python") => {
                    self.counts.python_load += 1;
                    "python"
                }
                Some(_) => {
                    self.counts.other += 1;
                    "other"
                }
                None => {
                    // classified failure with no bucket should not happen;
                    // count it as other rather than losing it
                    self.counts.other += 1;
                    "other"
                }
            }
        };
        self.examples
            .entry(bucket.to_string())
            .or_default()
            .push(protocol.to_string());

        for flag in flags {
            match flag.as_str() {
                "subbyte_le" => self.counts.flag_subbyte_le += 1,
                "empty_enum_dicts" => self.counts.flag_empty_enum_dicts += 1,
                "name_dedup" => self.counts.flag_name_dedup += 1,
                _ => {}
            }
        }
    }

    /// Render the bucket table (the Phase 0 acceptance artifact).
    pub(crate) fn render(&self, tier: &str, scapy_gap: &ScapyGapSet) -> String {
        let c = &self.counts;
        let fail = self.protocols - c.pass;
        let pct = |n: usize| {
            if self.protocols == 0 {
                "0.0".to_string()
            } else {
                format!("{:.1}", n as f64 / self.protocols as f64 * 100.0)
            }
        };
        let ex = |b: &str| -> String {
            let names = self.examples.get(b).map(|v| v.as_slice()).unwrap_or(&[]);
            if names.is_empty() {
                String::new()
            } else {
                format!(
                    "  e.g. {}",
                    names
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        };

        let mut s = String::new();
        s.push_str("Scapy cross-gen triage (scapy-generation-plan.md §2)\n");
        s.push_str(&format!(
            "  tier: {}   protocols: {}   pass: {} ({})   fail: {}\n\n",
            tier,
            self.protocols,
            c.pass,
            pct(c.pass),
            fail
        ));
        s.push_str("  Failure classes (drive Phase 1):\n");
        for (id, label) in FAILURE_BUCKETS {
            let n = match *id {
                "A" => c.a_class_name,
                "B" => c.b_quantization,
                "D" => c.d_ir_def_conflict,
                "G" => c.g_wide_fallback,
                _ => c.other,
            };
            s.push_str(&format!(
                "    {:<6} {:>4} ({:>5}%){}\n      {}\n",
                id,
                n,
                pct(n),
                ex(id),
                label
            ));
        }
        s.push_str("\n  Harness buckets (not §2 generator classes):\n");
        for (id, label) in HARNESS_BUCKETS {
            let n = match *id {
                "no_ir" => c.no_ir,
                "python" => c.python_load,
                _ => 0,
            };
            s.push_str(&format!(
                "    {:<8} {:>4} ({:>5}%){}\n      {}\n",
                id,
                n,
                pct(n),
                ex(id),
                label
            ));
        }
        s.push_str("\n  Output-quality flags (classes C/E/F — pass too, fixed in Phase 1):\n");
        for (id, label) in QUALITY_FLAG_LABELS {
            let n = match *id {
                "subbyte_le" => c.flag_subbyte_le,
                "empty_enum_dicts" => c.flag_empty_enum_dicts,
                "name_dedup" => c.flag_name_dedup,
                _ => 0,
            };
            s.push_str(&format!("    {:<18} {:>4} ({:>5}%)\n      {}\n", id, n, pct(n), label));
        }
        s.push_str(&format!(
            "\n  Scapy-gap set (curated protocols with no native scapy layer): {} of {}\n",
            scapy_gap.gap.len(),
            scapy_gap.total
        ));
        if !scapy_gap.gap.is_empty() {
            let names: Vec<&str> = scapy_gap.gap.iter().take(30).map(|s| s.as_str()).collect();
            s.push_str(&format!(
                "    e.g. {}{}\n",
                names.join(", "),
                if scapy_gap.gap.len() > 30 { ", …" } else { "" }
            ));
        }
        s
    }
}

/// The Phase 0.4 scapy-gap set: curated protocols with no native scapy layer.
///
/// A protocol HAS a native layer when the curated table maps a scapy class
/// (`.scapy("ClassName")`) or the cached scapy registry has an exact /
/// normalized class-name match for the canonical name (UDP-Lite → UDPLite).
/// Everything else is the high-value upstream list (plan §3.1(a) scope).
#[derive(serde::Serialize, Default)]
pub(crate) struct ScapyGapSet {
    pub total: usize,
    pub gap: Vec<String>,
    /// Curated-table matches (definitive native layers)
    pub curated_matches: usize,
    /// Registry-only matches (scapy has the class; the curated table just
    /// lacks the mapping)
    pub registry_matches: usize,
}

pub(crate) fn scapy_gap_set() -> ScapyGapSet {
    let table = crate::name_mapping::protocol_table();
    let registry = crate::discovery::DiscoveryState::load_from_env().scapy;

    let mut set = ScapyGapSet {
        total: table.len(),
        gap: Vec::new(),
        curated_matches: 0,
        registry_matches: 0,
    };
    for p in &table {
        if p.scapy.is_some() {
            set.curated_matches += 1;
            continue;
        }
        if let Some(reg) = &registry {
            let pascal = crate::generator::canonical_to_pascal(p.canonical);
            if reg.get_class(&pascal).is_some()
                || reg.fuzzy_match(p.canonical).is_some_and(|m| {
                    // Accept only normalized-exact matches (fuzzy_match also
                    // does loose containment; a containment hit that differs
                    // from the canonical name is not a native layer)
                    crate::discovery::normalize_name(&m) == crate::discovery::normalize_name(p.canonical)
                })
            {
                set.registry_matches += 1;
                continue;
            }
        }
        set.gap.push(p.canonical.to_string());
    }
    set.gap.sort();
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::FieldDef;
    use crate::type_mapping;

    fn mappings() -> ScapyGenMappings {
        type_mapping::load_scapy_gen_mappings(None).unwrap()
    }

    fn ir_with(fields: Vec<FieldDef>) -> ProtocolDef {
        ProtocolDef::new("Test", 0).with_fields(fields)
    }

    #[test]
    fn test_class_a_unknown_protocol() {
        let ir = ir_with(vec![FieldDef::new("a", 0, 8, FieldType::Uint)]);
        let b = classify_failure(&ir, false, Some("scapy helper failed: Unknown protocol: UDP-Lite"), 0, 0, &mappings());
        assert_eq!(b, Some("A"));
    }

    #[test]
    fn test_class_b_unmapped_size() {
        // 12-bit field: absent from scapy_gen.toml → quantization fallback
        let ir = ir_with(vec![FieldDef::new("vid", 0, 12, FieldType::Uint)]);
        let b = classify_failure(&ir, false, None, 3, 0, &mappings());
        assert_eq!(b, Some("B"));
    }

    #[test]
    fn test_class_g_wide_field() {
        // 128-bit field: > 64 bits, absent from the map → LongField fallback
        let ir = ir_with(vec![FieldDef::new("guid", 0, 128, FieldType::Uint)]);
        let b = classify_failure(&ir, false, None, 2, 0, &mappings());
        assert_eq!(b, Some("G"));
    }

    #[test]
    fn test_class_d_covered_splits() {
        // All splits covered → def conflict, not a generator bug
        let ir = ir_with(vec![FieldDef::new("a", 0, 8, FieldType::Uint)]);
        let b = classify_failure(&ir, false, None, 2, 2, &mappings());
        assert_eq!(b, Some("D"));
    }

    #[test]
    fn test_class_d_repeat_group_conflict() {
        // Diameter shape: a parent field at the repeat-group start overlapping
        // the group's representatives — an IR def conflict (D), not G even
        // when the group carries unmapped wide fields
        use crate::ir::{ElementSize, RepeatGroup, RepeatTerm};
        let mut ir = ir_with(vec![
            FieldDef::new("version", 0, 8, FieldType::Uint),
            FieldDef::new("avp", 160, 16, FieldType::Uint),
            FieldDef::new("avp_code_0", 160, 32, FieldType::Uint),
        ]);
        ir.repeats = vec![RepeatGroup {
            name: "avp".to_string(),
            start_bits: 160,
            element: vec![
                FieldDef::new("avp_code", 0, 32, FieldType::Uint),
                FieldDef::new("avp_flags", 32, 8, FieldType::Uint),
            ],
            element_size: ElementSize::LengthField {
                name: "avp_length".to_string(),
                multiplier: 4,
            },
            terminator: RepeatTerm::ToEnd,
            sample_count: 2,
        }];
        let b = classify_failure(&ir, false, None, 2, 1, &mappings());
        assert_eq!(b, Some("D"));
    }

    #[test]
    fn test_error_without_mismatch_is_other() {
        // e.g. "IR has no fields": failed, no layout evidence → other
        let ir = ir_with(vec![FieldDef::new("a", 0, 8, FieldType::Uint)]);
        let b = classify_failure(&ir, false, Some("IR has no fields"), 0, 0, &mappings());
        assert_eq!(b, Some("no_ir"));
        let b = classify_failure(
            &ir,
            false,
            Some("scapy helper failed: Error loading /tmp/x.py: invalid syntax"),
            0,
            0,
            &mappings(),
        );
        assert_eq!(b, Some("python"));
        let b = classify_failure(&ir, false, Some("mystery failure"), 0, 0, &mappings());
        assert_eq!(b, Some("other"));
    }

    #[test]
    fn test_pass_returns_none() {
        let ir = ir_with(vec![FieldDef::new("a", 0, 8, FieldType::Uint)]);
        assert!(classify_failure(&ir, true, None, 0, 0, &mappings()).is_none());
        assert!(classify_failure(&ir, true, Some("other error"), 0, 0, &mappings()).is_none());
    }

    #[test]
    fn test_quality_flags() {
        // C: sub-byte LE
        let ir = ir_with(vec![
            FieldDef::new("a", 0, 3, FieldType::Uint).with_endian(Endian::Little),
        ]);
        let flags = quality_flags(&ir, &mappings());
        assert!(flags.contains(&"subbyte_le"));

        // E: enum field
        let ir = ir_with(vec![FieldDef::new("proto", 0, 8, FieldType::Enum)]);
        assert!(quality_flags(&ir, &mappings()).contains(&"empty_enum_dicts"));

        // none: plain byte-aligned uint
        let ir = ir_with(vec![FieldDef::new("a", 0, 8, FieldType::Uint)]);
        assert!(quality_flags(&ir, &mappings()).is_empty());
    }
}
