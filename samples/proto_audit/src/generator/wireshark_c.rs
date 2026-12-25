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
            // A u64 tag/descriptor reads as one FT_UINT64 (BASE_HEX —
            // the convention the SRP hand port set for tag fields)
            33..=64 => Some(("FT_UINT64", "BASE_HEX")),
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

    // Sub-byte field fully inside one byte: one byte read — masked
    // unless it IS the byte. (A ≤8-bit field that CROSSES a byte
    // boundary — e.g. 8 bits at bit offset 6 — falls through to the
    // multi-byte window below, which emits the two-edge mask the
    // Phase-2 hand ports used, e.g. AIS's 0x3FC0-style reads.)
    if size <= 8 && (off % 8) + size <= 8 {
        let whole = size == 8;
        let shift = 8 - (off % 8) - size;
        return Some(AddPlan::Exact {
            offset: off / 8,
            size: 1,
            enc: "ENC_NA",
            mask: if whole { 0 } else { ((1u64 << size) - 1) << shift },
        });
    }

    // Multi-byte. The minimal byte window containing the field.
    let start = off / 8;
    let end = (off + size + 7) / 8; // exclusive
    let window = end - start;
    // Whole-byte, byte-aligned: a plain read of any size up to 8
    // (FT_UINT64 covers the u64 tag/descriptor class). The IR records
    // no byte order for some kernel structs (Endian::Na); those read
    // big-endian — the network/T10 default — with a TODO to confirm.
    if off % 8 == 0 && size % 8 == 0 && window <= 8 {
        let enc = match f.endian {
            Endian::Little => "ENC_LITTLE_ENDIAN",
            _ => "ENC_BIG_ENDIAN", // Na: unrecorded — the usual default
        };
        return Some(AddPlan::Exact { offset: start, size: window, enc, mask: 0 });
    }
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

// ---------------------------------------------------------------------------
// Family scaffolds — one file per wire protocol with opcode dispatch
// (the SRP shape: many IR structs, one tshark layer, a leading
// whole-byte discriminator selecting the layout). Emits the merged
// file directly — the union/dedup/dispatcher assembly the Phase-3 A/B
// measured as the scaffold's one loss (SRP 0.70×).
// ---------------------------------------------------------------------------

/// One member of an opcode-dispatch family.
pub struct FamilyMember {
    /// Canonical protocol name ("SRP_Login_Req").
    pub canonical: String,
    /// The member's IR definition.
    pub def: ProtocolDef,
    /// Value of the discriminator (byte 0) from the family's spec
    /// opcode table (`specs/<family>.md`); `None` when the spec has no
    /// entry — the switch gets a TODO instead of a case label.
    pub opcode: Option<u8>,
    /// Spec label for the opcode table ("SCSI Command"), when known.
    pub label: Option<String>,
}

/// The member carries a whole-byte discriminator at bit 0 (what the
/// dispatcher's `switch` reads).
fn has_discriminator(def: &ProtocolDef) -> bool {
    def.fields.first().is_some_and(|f| {
        f.offset_bits == 0 && f.size_bits == 8 && f.field_type != FieldType::Pad
    })
}

/// Message part of a canonical name after the family prefix:
/// ("SRP_Login_Req", "srp") → "Login_Req".
fn member_suffix(canonical: &str, fam: &str) -> String {
    let prefix = format!("{}_", fam.to_uppercase());
    match canonical.strip_prefix(&prefix) {
        Some(s) => s.to_string(),
        None => canonical.to_string(),
    }
}

/// One entry of the family's shared `hf[]` union.
struct FamilyHf {
    /// C variable (`hf_srp_tag`).
    var: String,
    /// Filter-name suffix after the layer ("scsi.srp." + this).
    abbrev: String,
    /// Display-name placeholder text.
    display: String,
    /// IR field name this entry came from.
    raw_name: String,
    /// Wireshark type/base for the hf initializer.
    ftype: &'static str,
    base: &'static str,
    /// hf[] mask, 0 when the read is whole-byte.
    mask: u64,
}

/// Build the deduplicated hf union across all members. Key: (field
/// name, width, type) — the SRP `tag` shared by all 10 IUs is ONE hf;
/// a name recurring with different widths is numbered
/// (`reserved1..5`), the convention the SRP hand port used. Returns
/// the union plus the (member, field) → union-index map the
/// per-message add calls go through.
fn family_hf_union(
    members: &[FamilyMember],
    fam: &str,
) -> (
    Vec<FamilyHf>,
    std::collections::BTreeMap<(usize, usize), usize>,
) {
    let mut out: Vec<FamilyHf> = Vec::new();
    let mut by_key: std::collections::HashMap<(String, u32, FieldType), usize> =
        std::collections::HashMap::new();
    // distinct widths each field NAME recurs with, first-seen order
    let mut name_widths: std::collections::HashMap<String, Vec<(u32, FieldType)>> =
        std::collections::HashMap::new();
    let mut field_map: std::collections::BTreeMap<(usize, usize), usize> =
        std::collections::BTreeMap::new();

    for (mi, m) in members.iter().enumerate() {
        for (fi, f) in m.def.fields.iter().enumerate() {
            if plan_add(f).is_none() {
                continue;
            }
            let key = (f.name.clone(), f.size_bits, f.field_type.clone());
            let idx = *by_key.entry(key).or_insert_with(|| {
                let (ftype, base) = hf_type_base(&f.field_type, f.size_bits)
                    .unwrap_or(("FT_BYTES", "BASE_NONE"));
                out.push(FamilyHf {
                    var: String::new(), // assigned in pass 2
                    abbrev: String::new(),
                    display: String::new(),
                    raw_name: f.name.clone(),
                    ftype,
                    base,
                    mask: sub_byte_mask(f).unwrap_or(0),
                });
                out.len() - 1
            });
            field_map.insert((mi, fi), idx);
            let widths = name_widths.entry(f.name.clone()).or_default();
            if !widths.contains(&(f.size_bits, f.field_type.clone())) {
                widths.push((f.size_bits, f.field_type.clone()));
            }
        }
    }

    // Pass 2: variable names, now that the per-name width counts are
    // complete. Number only names recurring with >1 distinct width.
    let mut nth_for_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for e in out.iter_mut() {
        let widths = &name_widths[&e.raw_name];
        let n = nth_for_name.entry(e.raw_name.clone()).and_modify(|c| *c += 1).or_insert(1);
        let stem = if widths.len() > 1 {
            format!("{}{}", canonical_to_snake(&e.raw_name), n)
        } else {
            canonical_to_snake(&e.raw_name)
        };
        e.var = format!("hf_{}_{}", fam, stem);
        e.abbrev = stem;
        e.display = if widths.len() > 1 {
            format!("{}{}", e.raw_name.replace('_', " "), n)
        } else {
            e.raw_name.replace('_', " ")
        };
    }

    (out, field_map)
}

/// Generate the merged family scaffold: one proto, one hf union, one
/// dissector function per member, and a dispatcher switch on the
/// leading discriminator byte. `layer` is the tshark filter name
/// ("scsi.srp"); the C name comes from its last segment ("srp").
pub fn generate_wireshark_c_family(layer: &str, members: &[FamilyMember]) -> String {
    let fam = layer.rsplit('.').next().unwrap_or(layer);
    let fam = fam.replace('-', "_").to_lowercase();
    let lname = fam.clone();
    let name_c = lname.to_uppercase();

    let (union, field_map) = family_hf_union(members, &fam);
    let dispatchable: Vec<usize> = members
        .iter()
        .enumerate()
        .filter(|(_, m)| has_discriminator(&m.def))
        .map(|(i, _)| i)
        .collect();
    let with_op: Vec<usize> = dispatchable
        .iter()
        .copied()
        .filter(|&i| members[i].opcode.is_some())
        .collect();
    // the discriminator hf (first field of the first dispatchable
    // member) carries the value_string, when one exists
    let disc_var: Option<&str> = dispatchable.first().map(|&i| {
        union[field_map[&(i, 0)]].var.as_str()
    });

    let mut out = String::new();
    out.push_str(&format!(
        "/* packet-{}.c — GENERATED FAMILY SCAFFOLD (proto-audit wireshark-c target)\n\
         *\n\
         * Opcode-dispatch family: {} member protocols share the wire\n\
         * layer \"{}\"; a leading discriminator byte selects the layout.\n\
         * Emitted as ONE merged file — a shared hf union (same name +\n\
         * width = one hf; a name recurring with different widths is\n\
         * numbered reserved1..n), one dissector function per message,\n\
         * and a dispatcher switch.\n\
         *\n\
         * The IR is the five-source consensus (see docs/ir-format.md);\n\
         * this file is a starting point, NOT a finished dissector: fill\n\
         * in the TODO markers — labels, registration, conversation\n\
         * state, reassembly, expert info — and every field the IR\n\
         * models approximately (flagged inline). Delete this notice\n\
         * before submitting upstream.\n\
         *\n\
         * SPDX-License-Identifier: GPL-2.0-or-later\n\
         */\n\n",
        lname, members.len(), layer
    ));
    out.push_str("#include \"config.h\"\n\n#include <epan/packet.h>\n\n");
    out.push_str(&format!(
        "void proto_register_{lname}(void);\nvoid proto_handoff_{lname}(void);\n\n"
    ));
    out.push_str(&format!("static int proto_{lname} = -1;\n\n"));
    out.push_str(&format!("static gint ett_{lname} = -1;\n\n"));

    // shared hf declarations
    for e in &union {
        out.push_str(&format!("static int {} = -1;\n", e.var));
    }
    out.push('\n');

    // value_string for the discriminator, from the template pcaps
    if !with_op.is_empty() {
        out.push_str(&format!(
            "static const value_string {}_opcodes[] = {{\n",
            lname
        ));
        for &i in &with_op {
            match &members[i].label {
                Some(label) => out.push_str(&format!(
                    "    {{ 0x{:02X}, \"{}\" }},\n",
                    members[i].opcode.unwrap(),
                    label
                )),
                None => out.push_str(&format!(
                    "    {{ 0x{:02X}, \"{}\" }}, /* TODO: label from the spec */\n",
                    members[i].opcode.unwrap(),
                    member_suffix(&members[i].canonical, &fam).replace('_', " ")
                )),
            }
        }
        out.push_str("    { 0, NULL }\n};\n\n");
    }

    // guarded-add helper: opcode-dispatch families arrive truncated in
    // practice; the Lua reference drops out-of-range adds silently, so
    // a truncated PDU shows exactly the fields that fit
    out.push_str("/* Add a field only when its full range is present in the PDU
");
    out.push_str(" * (truncated IUs show exactly the fields that fit). */
");
    out.push_str("static void
");
    out.push_str(&format!(
        "{lname}_add_item(proto_tree *tree, int hfindex, tvbuff_t *tvb,\n"
    ));
    out.push_str("                const gint offset, const gint length, const guint enc)
");
    out.push_str("{
");
    out.push_str("    if (offset >= 0 && (guint)(offset + length) <= tvb_reported_length(tvb))
");
    out.push_str("        proto_tree_add_item(tree, hfindex, tvb, offset, length, enc);
");
    out.push_str("}

");

    // per-message functions, in member order
    for (mi, m) in members.iter().enumerate() {
        let suffix = canonical_to_snake(&member_suffix(&m.canonical, &fam));
        out.push_str(&format!(
            "/* {} ({} bytes fixed) */\nstatic void\ndissect_{lname}_{suffix}(proto_tree *t, tvbuff_t *tvb)\n{{\n",
            m.canonical,
            (m.def.min_header_bits + 7) / 8
        ));
        let mut fields: Vec<(usize, &FieldDef)> =
            m.def.fields.iter().enumerate().collect();
        fields.sort_by_key(|(_, f)| f.offset_bits);
        for (fi, f) in fields {
            match plan_add(f) {
                None => out.push_str(&format!(
                    "    /* IR models \"{}\" as padding — not dissected. */\n",
                    f.name
                )),
                Some(AddPlan::Todo(note)) => {
                    out.push_str(&format!("    {}\n", note));
                }
                Some(AddPlan::Exact { offset, size, enc, .. }) => {
                    let var = &union[field_map[&(mi, fi)]].var;
                    out.push_str(&format!(
                        "    {lname}_add_item(t, {var}, tvb, {offset}, {size}, {enc});\n"
                    ));
                }
            }
        }
        out.push_str("}\n\n");
    }

    // dispatcher
    out.push_str(&format!(
        "static int\ndissect_{lname}d(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)\n{{\n\
         \x20   if (tvb_reported_length(tvb) < 1)\n\
         \x20       return 0;\n\n\
         \x20   /* TODO: col_set_str(pinfo->cinfo, COL_PROTOCOL, ...); */\n\n\
         \x20   guint8 opcode = tvb_get_uint8(tvb, 0);\n\
         \x20   proto_item *ti = proto_tree_add_item(tree, proto_{lname}, tvb, 0, -1, ENC_NA);\n\
         \x20   proto_tree *t = proto_item_add_subtree(ti, ett_{lname});\n\n"
    ));
    if let Some(dv) = disc_var {
        out.push_str(&format!(
            "    {lname}_add_item(t, {dv}, tvb, 0, 1, ENC_NA);\n\n"
        ));
    }
    for &i in &dispatchable {
        if members[i].opcode.is_none() {
            out.push_str(&format!(
                "    /* TODO: opcode value for {} (no template pcap — fill\n\
                 \x20    * from the spec and add its case). */\n",
                members[i].canonical
            ));
        }
    }
    out.push_str("    switch (opcode) {\n");
    for &i in &dispatchable {
        if let Some(op) = members[i].opcode {
            let suffix = canonical_to_snake(&member_suffix(&members[i].canonical, &fam));
            out.push_str(&format!(
                "    case 0x{:02X}:\n        dissect_{lname}_{suffix}(t, tvb);\n        break;\n",
                op
            ));
        }
    }
    out.push_str(
        "    default:\n        /* TODO: expert info for the unknown opcode */\n        break;\n    }\n",
    );
    out.push_str("    return tvb_captured_length(tvb);\n}\n\n");

    // register
    out.push_str(&format!("void\nproto_register_{lname}(void)\n{{\n"));
    out.push_str("    static hf_register_info hf[] = {\n");
    for e in &union {
        let is_op = disc_var == Some(e.var.as_str()) && !with_op.is_empty();
        let vals = if is_op {
            format!("VALS({}_opcodes)", lname)
        } else {
            "NULL".to_string()
        };
        let base = if is_op { "BASE_HEX" } else { e.base };
        out.push_str(&format!(
            "        {{ &{},\n            {{ \"TODO: {}\", \"{}.{}\", {}, {},\n              {}, 0x{:X}, NULL, HFILL }} }},\n",
            e.var, e.display, layer, e.abbrev, e.ftype, base, vals, e.mask
        ));
    }
    out.push_str("    };\n\n");
    out.push_str(&format!(
        "    static gint *ett[] = {{\n        &ett_{lname}\n    }};\n\n"
    ));
    out.push_str(&format!(
        "    proto_{lname} = proto_register_protocol(\n\
         \"TODO: {} summary\", /* name */\n\
         \"{}\",               /* short name — TODO: check global\n                              * uniqueness */\n\
         \"{}\");              /* filter_name — the exported_pdu name */\n\n",
        name_c, name_c, layer
    ));
    out.push_str(&format!(
        "    proto_register_field_array(proto_{lname}, hf, array_length(hf));\n\
         \x20   proto_register_subtree_array(ett, array_length(ett));\n\n\
         \x20   register_dissector(\"{}\", dissect_{lname}d, proto_{lname});\n}}\n\n",
        layer
    ));
    out.push_str(&format!(
        "void\nproto_handoff_{lname}(void)\n{{\n\
         \x20   /* TODO: registration — port table (dissector_add_uint),\n\
         \x20    * ethertype, encap, or name-only (find_dissector via\n\
         \x20    * exported_pdu). Pick per docs/wireshark-upstream-plan.md. */\n}}\n"
    ));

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

    // ── family scaffolds ──────────────────────────────────────────

    fn srp_like_family() -> Vec<FamilyMember> {
        let mk = |canonical: &str, extra: Vec<FieldDef>, opcode: Option<u8>| {
            let mut fields = vec![
                FieldDef::new("opcode", 0, 8, FieldType::Uint),
                FieldDef::new("tag", 8, 64, FieldType::Uint).with_endian(Endian::Big),
            ];
            fields.extend(extra);
            FamilyMember {
                canonical: canonical.to_string(),
                def: ProtocolDef::new(canonical, 64).with_fields(fields),
                opcode,
                label: Some("Spec Label".to_string()),
            }
        };
        vec![
            mk(
                "SRP_Login_Req",
                vec![FieldDef::new("req_it_iu_len", 128, 32, FieldType::Uint)
                    .with_endian(Endian::Big)],
                Some(0x00),
            ),
            mk(
                "SRP_Cmd",
                vec![FieldDef::new("buf_fmt", 40, 8, FieldType::Uint)],
                Some(0x02),
            ),
            mk(
                "SRP_Login_Rsp",
                vec![FieldDef::new("buf_fmt", 192, 16, FieldType::Uint)
                    .with_endian(Endian::Big)],
                Some(0xC0),
            ),
            // no template/spec entry → TODO case, no switch case
            mk("SRP_AER_Req", vec![], None),
            // not dispatchable (first field is not a u8 at 0)
            FamilyMember {
                canonical: "SRP_Odd".to_string(),
                def: ProtocolDef::new("SRP_Odd", 8).with_fields(vec![FieldDef::new(
                    "wide",
                    0,
                    16,
                    FieldType::Uint,
                )
                .with_endian(Endian::Big)]),
                opcode: Some(0x55),
                label: None,
            },
        ]
    }

    #[test]
    fn test_family_union_dedup_and_numbering() {
        let s = generate_wireshark_c_family("scsi.srp", &srp_like_family());
        // shared fields: ONE declaration each
        assert_eq!(s.matches("static int hf_srp_opcode = -1;").count(), 1);
        assert_eq!(s.matches("static int hf_srp_tag = -1;").count(), 1);
        // "buf_fmt" recurs at 8 and 16 bits → numbered 1, 2
        assert!(s.contains("static int hf_srp_buf_fmt1 = -1;"));
        assert!(s.contains("static int hf_srp_buf_fmt2 = -1;"));
        assert!(!s.contains("hf_srp_buf_fmt "));
        // both abbreviation filters exist
        assert!(s.contains("scsi.srp.buf_fmt1"));
        assert!(s.contains("scsi.srp.buf_fmt2"));
    }

    #[test]
    fn test_family_switch_value_string_and_todos() {
        let s = generate_wireshark_c_family("scsi.srp", &srp_like_family());
        // value_string with the spec labels
        assert!(s.contains("static const value_string srp_opcodes[] = {"));
        assert!(s.contains("{ 0x00, \"Spec Label\" }"));
        assert!(s.contains("{ 0, NULL }"));
        // switch: one case per member with a known opcode
        assert!(s.contains("case 0x00:\n        dissect_srp_login_req(t, tvb);"));
        assert!(s.contains("case 0x02:\n        dissect_srp_cmd(t, tvb);"));
        assert!(s.contains("case 0xC0:\n        dissect_srp_login_rsp(t, tvb);"));
        // unknown opcode → TODO, no case
        assert!(s.contains("TODO: opcode value for SRP_AER_Req"));
        assert!(!s.contains("case 0x55"));
        // the non-dispatchable member is excluded from the switch
        assert!(!s.contains("dissect_srp_odd(t, tvb)"));
    }

    #[test]
    fn test_family_structure() {
        let s = generate_wireshark_c_family("scsi.srp", &srp_like_family());
        assert!(s.contains("void proto_register_srp(void);"));
        assert!(s.contains(
            "static void\ndissect_srp_login_req(proto_tree *t, tvbuff_t *tvb)"
        ));
        // one proto + the exported_pdu filter name
        assert!(s.contains("proto_register_protocol("));
        assert!(s.contains("\"scsi.srp\");"));
        // guarded-add helper + per-message use
        assert!(s.contains("static void\nsrp_add_item(proto_tree"));
        assert!(s.contains("srp_add_item(t, hf_srp_tag, tvb, 1, 8, ENC_BIG_ENDIAN);"));
        // tag is a real FT_UINT64 read, not a TODO
        assert!(s.contains("hf_srp_tag"));
        assert!(!s.contains("TODO: tag is a 64-bit field"));
        // the discriminator hf carries the value_string
        assert!(s.contains(
            "{ \"TODO: opcode\", \"scsi.srp.opcode\", FT_UINT8, BASE_HEX,\n              VALS(srp_opcodes),"
        ));
    }

    #[test]
    fn test_u64_and_aligned_reads() {
        // 64-bit aligned big-endian: one 8-byte FT_UINT64 read.
        let f = FieldDef::new("tag", 8, 64, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { offset, size, enc, mask }) => {
                assert_eq!((offset, size, mask), (1, 8, 0));
                assert_eq!(enc, "ENC_BIG_ENDIAN");
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // Endian::Na (kernel struct without __be annotation) still
        // reads big-endian — the network default.
        let f = FieldDef::new("tag", 8, 64, FieldType::Uint);
        match plan_add(&f) {
            Some(AddPlan::Exact { enc, .. }) => assert_eq!(enc, "ENC_BIG_ENDIAN"),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 40-bit aligned: 5-byte window, FT_UINT64.
        let f = FieldDef::new("v40", 0, 40, FieldType::Uint).with_endian(Endian::Big);
        match plan_add(&f) {
            Some(AddPlan::Exact { offset, size, mask, .. }) => {
                assert_eq!((offset, size, mask), (0, 5, 0));
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // whole-byte u8: mask 0 (not 0xFF — 0xFF is a no-op but noisy)
        let f = FieldDef::new("opcode", 0, 8, FieldType::Uint);
        match plan_add(&f) {
            Some(AddPlan::Exact { mask, .. }) => assert_eq!(mask, 0),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        // 9-byte window is still a hand TODO.
        let f = FieldDef::new("wide", 0, 72, FieldType::Uint).with_endian(Endian::Big);
        assert!(matches!(plan_add(&f), Some(AddPlan::Todo(_))));
    }
}
