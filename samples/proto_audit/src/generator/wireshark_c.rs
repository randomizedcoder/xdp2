//! Wireshark C dissector scaffold generator (wireshark-upstream-plan
//! Phase 3).
//!
//! Generates a `packet-<name>.c` **scaffold** from the IR: `hf`
//! variable declarations, the `hf[]` initializer (name/abbrev/type/
//! base/mask), `proto_tree_add_item` calls in offset order with
//! endianness from the def, and `value_string` skeletons for enum /
//! flag fields.
//!
//! Scope (per the plan): an **accelerator** for hand porting, not a
//! bulk exporter. A human fills in conversation state, reassembly,
//! expert info, and the registration handoff; the boilerplate — the
//! part that costs hours per family and is where transcription
//! mistakes hide — comes out of the IR, which the audit has already
//! reconciled across five sources.

use crate::ir::{Endian, FieldDef, FieldType, ProtocolDef};

use super::canonical_to_snake;

// ---------------------------------------------------------------------------
// IR → Wireshark type mapping
// ---------------------------------------------------------------------------

/// C name for a `hf` variable: dotted layer + field name, flattened.
fn hf_var(layer: &str, field: &str) -> String {
    format!("hf_{}_{}", layer_snake(layer), canonical_to_snake(field))
}

/// Layer name as a C identifier fragment: "ssp.frame_hdr" → "ssp_frame_hdr".
fn layer_snake(layer: &str) -> String {
    layer.replace('.', "_").replace('-', "_").to_lowercase()
}

/// Wireshark `FT_` type and `BASE_` for an IR field, for byte-aligned
/// whole-byte reads.
fn hf_type_base(ft: &FieldType, size_bits: u32) -> Option<(&'static str, &'static str)> {
    match ft {
        FieldType::Uint | FieldType::Enum | FieldType::Flags => match size_bits {
            1..=8 => Some(("FT_UINT8", "BASE_DEC")),
            9..=16 => Some(("FT_UINT16", "BASE_DEC")),
            17..=24 => Some(("FT_UINT24", "BASE_DEC")),
            25..=32 => Some(("FT_UINT32", "BASE_DEC")),
            _ => None,
        },
        FieldType::Sint => match size_bits {
            1..=8 => Some(("FT_INT8", "BASE_DEC")),
            9..=16 => Some(("FT_INT16", "BASE_DEC")),
            17..=24 => Some(("FT_INT24", "BASE_DEC")),
            25..=32 => Some(("FT_INT32", "BASE_DEC")),
            _ => None,
        },
        FieldType::Ipv4Addr if size_bits == 32 => Some(("FT_IPv4", "BASE_NONE")),
        FieldType::Ipv6Addr if size_bits == 128 => Some(("FT_IPv6", "BASE_NONE")),
        FieldType::MacAddr if size_bits == 48 => Some(("FT_ETHER", "BASE_NONE")),
        FieldType::Bytes => Some(("FT_BYTES", "BASE_NONE")),
        _ => None,
    }
}

/// What the generator emits for one field.
enum AddPlan {
    /// An exact `proto_tree_add_item` call.
    Exact {
        /// Offset in bytes from the header start.
        offset: u32,
        /// Read size in bytes (1..=4, or 4/6/16 for addresses).
        size: u32,
        /// ENC_NA / ENC_BIG_ENDIAN / ENC_LITTLE_ENDIAN.
        enc: &'static str,
        /// Mask, 0 when the whole read is the field.
        mask: u64,
    },
    /// A `proto_tree_add_item` with a TODO marker — the human places it.
    Todo(String),
}

/// Decide the add call for one field, or `None` when the field is
/// intentionally skipped (padding).
fn plan_add(f: &FieldDef) -> Option<AddPlan> {
    if f.size_bits == 0 || f.field_type == FieldType::Pad {
        return None;
    }
    let off = f.offset_bits;
    let size = f.size_bits;

    // Addresses: always whole-byte, exact.
    match f.field_type {
        FieldType::Ipv4Addr if size == 32 => {
            return Some(AddPlan::Exact { offset: off / 8, size: 4, enc: "ENC_NA", mask: 0 })
        }
        FieldType::Ipv6Addr if size == 128 => {
            return Some(AddPlan::Exact { offset: off / 8, size: 16, enc: "ENC_NA", mask: 0 })
        }
        FieldType::MacAddr if size == 48 => {
            return Some(AddPlan::Exact { offset: off / 8, size: 6, enc: "ENC_NA", mask: 0 })
        }
        _ => {}
    }

    // Sub-byte field fully inside one byte: one masked byte read.
    // (A ≤8-bit field that CROSSES a byte boundary — e.g. 8 bits at
    // bit offset 6 — falls through to the multi-byte window below,
    // which emits the two-edge mask the Phase-2 hand ports used, e.g.
    // AIS's 0x3FC0-style reads.)
    if size <= 8 && (off % 8) + size <= 8 {
        let shift = 8 - (off % 8) - size;
        return Some(AddPlan::Exact {
            offset: off / 8,
            size: 1,
            enc: "ENC_NA",
            mask: ((1u64 << size) - 1) << shift,
        });
    }

    // Multi-byte. The minimal byte window containing the field.
    let start = off / 8;
    let end = (off + size + 7) / 8; // exclusive
    let window = end - start;
    if window > 4 {
        return Some(AddPlan::Todo(format!(
            "/* TODO: {} is a {}-bit field at bit {} — spans {} bytes; \
             split by hand or use proto_tree_add_bits */",
            f.name, size, off, window
        )));
    }
    // A masked multi-byte read needs an unambiguous mask; only emit it
    // for big-endian reads (Wireshark applies the mask to the
    // extracted host value, so little-endian semantics would surprise).
    let enc = match f.endian {
        Endian::Little => {
            return Some(AddPlan::Todo(format!(
                "/* TODO: {} is a masked little-endian read — place by hand */",
                f.name
            )))
        }
        Endian::Big => "ENC_BIG_ENDIAN",
        Endian::Na => "ENC_NA", // unreachable for multi-byte, but stay total
    };
    if off % 8 == 0 && size % 8 == 0 {
        // Whole-byte, aligned: no mask needed.
        return Some(AddPlan::Exact { offset: start, size: size / 8, enc, mask: 0 });
    }
    let shift = 8 * window - (off % 8) - size;
    let mask = ((1u64 << size) - 1) << shift;
    Some(AddPlan::Exact {
        offset: start,
        size: window,
        enc,
        mask,
    })
}

// ---------------------------------------------------------------------------
// Scaffold emission
// ---------------------------------------------------------------------------

/// Generate a scaffold with the filter prefix derived from the
/// canonical name ("SSP_Command_IU" → "ssp_command_iu").
pub fn generate_wireshark_c_scaffold(proto: &ProtocolDef) -> String {
    generate_wireshark_c_scaffold_with_layer(proto, &canonical_to_snake(&proto.name))
}

/// Generate a scaffold using the given filter prefix / layer name —
/// for name-table protocols this is the `.tshark()` layer ("scsi.srp",
/// "ssp.frame_hdr"), so the scaffold lines up with the hand ports.
pub fn generate_wireshark_c_scaffold_with_layer(proto: &ProtocolDef, layer: &str) -> String {
    let lname = layer_snake(layer);
    let name_c = lname.to_uppercase();
    let mut out = String::new();

    out.push_str(&format!(
        "/* packet-{}.c — GENERATED SCAFFOLD (proto-audit wireshark-c target)\n\
         *\n\
         * Scaffolded from the proto-audit IR for {} ({} fields). The IR\n\
         * is the five-source consensus (see docs/ir-format.md); this file\n\
         * is a starting point, NOT a finished dissector: fill in the TODO\n\
         * markers — conversation state, reassembly, expert info, the\n\
         * registration handoff, and every field the IR models\n\
         * approximately (flagged inline). Delete this notice before\n\
         * submitting upstream.\n\
         *\n\
         * SPDX-License-Identifier: GPL-2.0-or-later\n\
         */\n\n",
        lname, proto.name, proto.fields.len()
    ));
    out.push_str("#include \"config.h\"\n\n#include <epan/packet.h>\n\n");
    out.push_str(&format!(
        "void proto_register_{lname}(void);\nvoid proto_handoff_{lname}(void);\n\n"
    ));
    out.push_str(&format!("static int proto_{lname} = -1;\n\n"));
    out.push_str(&format!("static gint ett_{lname} = -1;\n\n"));

    // hf declarations
    for f in &proto.fields {
        if plan_add(f).is_some() {
            out.push_str(&format!("static int {} = -1;\n", hf_var(layer, &f.name)));
        }
    }
    out.push('\n');

    // dissect function
    out.push_str(&format!(
        "static int\ndissect_{lname}(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)\n{{\n"
    ));
    let min_bytes = std::cmp::max(
        (proto.min_header_bits + 7) / 8,
        proto
            .fields
            .iter()
            .map(|f| (f.offset_bits + f.size_bits + 7) / 8)
            .max()
            .unwrap_or(0),
    );
    out.push_str(&format!(
        "    if (tvb_reported_length(tvb) < {min_bytes})\n        return 0;\n\n"
    ));
    out.push_str("    /* TODO: col_set_str(pinfo->cinfo, COL_PROTOCOL, ...); */\n\n");
    out.push_str(&format!(
        "    proto_item *ti = proto_tree_add_item(tree, proto_{lname}, tvb, 0, -1, ENC_NA);\n\
         proto_tree *t = proto_item_add_subtree(ti, ett_{lname});\n\n"
    ));
    for f in &proto.fields {
        match plan_add(f) {
            None => out.push_str(&format!(
                "    /* IR models \"{}\" as padding — not dissected. */\n",
                f.name
            )),
            Some(AddPlan::Todo(note)) => {
                out.push_str(&format!("    {}\n", note));
                out.push_str(&format!(
                    "    /* TODO: {} — add the hf and the add call by hand */\n",
                    f.name
                ));
            }
            Some(AddPlan::Exact { offset, size, enc, mask }) => {
                let mask_note = if mask == 0 {
                    String::new()
                } else {
                    format!(" /* mask 0x{:X} */", mask)
                };
                out.push_str(&format!(
                    "    proto_tree_add_item(t, {}, tvb, {}, {}, {});{}\n",
                    hf_var(layer, &f.name),
                    offset,
                    size,
                    enc,
                    mask_note
                ));
            }
        }
    }
    out.push_str(&format!(
        "\n    return tvb_captured_length(tvb);\n}}\n\n"
    ));

    // register function
    out.push_str(&format!("void\nproto_register_{lname}(void)\n{{\n"));
    out.push_str("    static hf_register_info hf[] = {\n");
    for f in &proto.fields {
        if plan_add(f).is_none() {
            continue;
        }
        let (ftype, base) = match hf_type_base(&f.field_type, f.size_bits) {
            Some(tb) => tb,
            None => ("FT_BYTES", "BASE_NONE"),
        };
        let abbrev = format!("{}.{}", layer, canonical_to_snake(&f.name));
        let mask_str = sub_byte_mask(f)
            .map(|m| format!("0x{:X}", m))
            .unwrap_or_else(|| "0".to_string());
        out.push_str(&format!(
            "        {{ &{},\n            {{ \"TODO: {}\", \"{}\", {}, {},\n              NULL, {}, NULL, HFILL }} }},\n",
            hf_var(layer, &f.name),
            f.name.replace('_', " "),
            abbrev,
            ftype,
            base,
            mask_str
        ));
    }
    out.push_str("    };\n\n");
    out.push_str(&format!(
        "    static gint *ett[] = {{\n        &ett_{lname}\n    }};\n\n"
    ));
    out.push_str(&format!(
        "    proto_{lname} = proto_register_protocol(\n\
         \"TODO: {} summary\", /* name */\n\
         \"{}\",               /* short name */\n\
         \"{}\");              /* filter_name */\n\n",
        proto.name, name_c, layer
    ));
    out.push_str(&format!(
        "    proto_register_field_array(proto_{lname}, hf, array_length(hf));\n\
         proto_register_subtree_array(ett, array_length(ett));\n\n"
    ));
    out.push_str(&format!(
        "    register_dissector(\"{}\", dissect_{lname}, proto_{lname});\n}}\n\n",
        layer
    ));

    // handoff: intentionally a TODO for the human
    out.push_str(&format!(
        "void\nproto_handoff_{lname}(void)\n{{\n\
         \x20   /* TODO: registration — port table (dissector_add_uint),\n\
         \x20    * ethertype, encap, or name-only (find_dissector via\n\
         \x20    * exported_pdu). Pick per docs/wireshark-upstream-plan.md. */\n}}\n"
    ));

    // value_string skeletons for enum/flag fields, appended as a
    // comment block after the code
    let has_tables = proto
        .fields
        .iter()
        .any(|f| matches!(f.field_type, FieldType::Enum) || f.flag_names.is_some());
    if has_tables {
        out.push_str("\n/*\n * value_string skeletons (IR flag_names / enum defaults):\n");
        for f in &proto.fields {
            if let Some(names) = &f.flag_names {
                out.push_str(&format!(
                    " * {} (flags):\n",
                    hf_var(layer, &f.name)
                ));
                for (i, n) in names.iter().enumerate() {
                    out.push_str(&format!(" *   {{ 0x{:X}, \"{}\" }},\n", 1 << i, n));
                }
            } else if f.field_type == FieldType::Enum {
                out.push_str(&format!(
                    " * {} (enum) — fill from the spec's value table.\n",
                    hf_var(layer, &f.name)
                ));
            }
        }
        out.push_str(" */\n");
    }

    out
}

/// The hf[] mask entry for a field. Delegates to [`plan_add`] so the
/// initializer mask and the proto_tree_add_item mask agree by
/// construction — 0 when the read is whole-byte (or hand-placed,
/// i.e. a TODO plan).
fn sub_byte_mask(f: &FieldDef) -> Option<u64> {
    match plan_add(f) {
        Some(AddPlan::Exact { mask, .. }) if mask != 0 => Some(mask),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proto() -> ProtocolDef {
        ProtocolDef::new("Sample", 32).with_fields(vec![
            FieldDef::new("version", 0, 4, FieldType::Uint),
            FieldDef::new("hlen", 4, 4, FieldType::Uint),
            FieldDef::new("tos", 8, 8, FieldType::Uint),
            FieldDef::new("total_len", 16, 16, FieldType::Uint)
                .with_endian(Endian::Big),
            FieldDef::new("src", 32, 32, FieldType::Ipv4Addr),
            FieldDef::new("seq", 64, 30, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("tail", 96, 32, FieldType::Bytes),
        ])
    }

    #[test]
    fn test_scaffold_structure() {
        let s = generate_wireshark_c_scaffold_with_layer(&sample_proto(), "sample");
        assert!(s.contains("void proto_register_sample(void);"));
        assert!(s.contains("static int hf_sample_version = -1;"));
        assert!(s.contains("register_dissector(\"sample\""));
        assert!(s.contains("proto_register_protocol("));
        assert!(s.contains("if (tvb_reported_length(tvb) < 16)"));
    }

    #[test]
    fn test_masks() {
        // 4-bit field at offset 0: top nibble.
        let f = FieldDef::new("version", 0, 4, FieldType::Uint);
        match plan_add(&f) {
            Some(AddPlan::Exact { mask, .. }) => assert_eq!(mask, 0xF0),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 3 bits at offset 5: low bits of the byte.
        let f = FieldDef::new("x", 5, 3, FieldType::Uint);
        match plan_add(&f) {
            Some(AddPlan::Exact { mask, .. }) => assert_eq!(mask, 0x07),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 30 bits at byte-aligned offset 64 (seq): window 4, top-aligned.
        let f = FieldDef::new("seq", 64, 30, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { size, mask, .. }) => {
                assert_eq!(size, 4);
                assert_eq!(mask, 0xFFFFFFFC);
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 10 bits at unaligned offset 45: 2-byte window, mask 0x07FE.
        let f = FieldDef::new("rot", 45, 10, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { size, mask, .. }) => {
                assert_eq!(size, 2);
                assert_eq!(mask, 0x07FE);
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn test_crossing_sub_byte_field() {
        // Regression: an 8-bit field at bit offset 6 CROSSES the byte
        // boundary — the sub-byte fast path used to underflow its shift
        // (panic in debug, garbage in release). It must fall through to
        // the 2-byte big-endian window: bits 6..13 of the 16-bit value
        // → two-edge mask 0x03FC, the AIS-msgid class of read.
        let f = FieldDef::new("crossing", 6, 8, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { offset, size, mask, .. }) => {
                assert_eq!(offset, 0);
                assert_eq!(size, 2);
                assert_eq!(mask, 0x03FC);
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 4 bits at bit offset 6 also crosses: window 2, bits 6..9 of
        // the 16-bit value → 0x03C0.
        let f = FieldDef::new("nib2", 6, 4, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { offset, size, mask, .. }) => {
                assert_eq!(offset, 0);
                assert_eq!(size, 2);
                assert_eq!(mask, 0x03C0);
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // Little-endian crossing fields stay a hand TODO (masked LE
        // reads have surprising Wireshark semantics).
        let f = FieldDef::new("le_cross", 6, 8, FieldType::Uint).with_endian(Endian::Little);
        match plan_add(&f) {
            Some(AddPlan::Todo(_)) => {}
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn test_todo_paths() {
        // 5-byte-spanning field → TODO.
        let f = FieldDef::new("wide", 6, 30, FieldType::Uint).with_endian(Endian::Big);
        assert!(matches!(plan_add(&f), Some(AddPlan::Todo(_))));
        // Masked little-endian multi-byte → TODO.
        let f = FieldDef::new("le", 45, 10, FieldType::Uint).with_endian(Endian::Little);
        assert!(matches!(plan_add(&f), Some(AddPlan::Todo(_))));
        // Padding → skipped.
        let f = FieldDef::new("pad", 0, 8, FieldType::Pad);
        assert!(plan_add(&f).is_none());
    }

    #[test]
    fn test_hf_types_and_flag_tables() {
        let s = generate_wireshark_c_scaffold_with_layer(&sample_proto(), "sample");
        assert!(s.contains("\"sample.src\", FT_IPv4, BASE_NONE"));
        assert!(s.contains("\"sample.version\", FT_UINT8, BASE_DEC"));
        assert!(s.contains("ENC_BIG_ENDIAN"));
        assert!(s.contains("\"sample.seq\", FT_UINT32, BASE_DEC,"));
    }
    #[test]
    fn test_flag_value_string_skeleton() {
        let mut p = sample_proto();
        p.fields[0] = FieldDef::new("flags", 0, 3, FieldType::Flags)
            .with_flag_names(vec!["R".to_string(), "DF".to_string()]);
        let s = generate_wireshark_c_scaffold_with_layer(&p, "sample");
        assert!(s.contains("value_string skeletons"));
        assert!(s.contains("{ 0x1, \"R\" },"));
        assert!(s.contains("{ 0x2, \"DF\" },"));
    }
}
