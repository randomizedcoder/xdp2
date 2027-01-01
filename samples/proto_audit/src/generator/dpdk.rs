//! DPDK `lib/net` header generator: IR ProtocolDef → `rte_<proto>.h`.
//!
//! Emits a header in the shape DPDK's own `lib/net` headers use (the PTP
//! header is the model): BSD-3 SPDX line, Doxygen `@file` block, a packed
//! struct with a `/**< */` comment on each member, multi-byte numbers as
//! `rte_be*_t` / `rte_le*_t`, opaque bytes as `uint8_t[]`, and sub-byte
//! fields as the IPv4-style anonymous union of a whole-octet container and
//! a bitfield struct whose member order follows `RTE_BYTE_ORDER`. Every
//! bitfield container is one octet: a C bitfield is contiguous in the
//! *host* value of its container, so a sub-field crossing an octet
//! boundary cannot be one member — it is split into per-octet parts, as
//! the MPLS label is in `rte_mpls.h` (see `split_containers`).
//!
//! The output is a scaffold, not a finished contribution: it carries layout
//! and the IR's field descriptions, and nothing else. Constants, flag macros
//! and helper functions come from the public specification and are
//! hand-finished in the kit (`upstream/dpdk/<family>/`).
//!
//! A layout the IR cannot express as one packed struct is refused with the
//! reason — a variable length, repeating or conditional fields, a
//! whole-byte field off a byte boundary — the discipline the PCAP
//! serializer applies.

use crate::ir::{Endian, FieldDef, FieldType, ProtocolDef};

/// Name and attribution choices for one generated header.
#[derive(Debug, Clone)]
pub struct DpdkOptions {
    /// Header stem without directory or extension (`rte_erspan` →
    /// `rte_erspan.h`, struct `rte_erspan_hdr`). Derived from the
    /// protocol name when `None`.
    pub header_name: Option<String>,
    /// Text after `Copyright(c) <year> `. The kit sets the real owner.
    pub copyright_owner: String,
    /// Year in the copyright line.
    pub copyright_year: u32,
}

impl Default for DpdkOptions {
    fn default() -> Self {
        Self {
            header_name: None,
            copyright_owner: std::env::var("PROTO_AUDIT_DPDK_COPYRIGHT")
                .unwrap_or_else(|_| "Contributor".to_string()),
            copyright_year: 2026,
        }
    }
}

/// A header cannot be generated for this IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpdkGenError(pub String);

impl std::fmt::Display for DpdkGenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dpdk header: {}", self.0)
    }
}

/// A bit range inside a one-byte bitfield container: an IR field (whole,
/// or the part of a field that crosses a byte boundary), or bits no IR
/// field covers.
#[derive(Debug, Clone, PartialEq)]
enum BitSlot {
    /// A field lying within the byte.
    Field(FieldDef),
    /// Part of a field that spans several bytes: the field, the part's
    /// first bit and width, and which part it is (first = most significant).
    Part { field: FieldDef, offset_bits: u32, size_bits: u32, part: usize, parts: usize },
    Reserved { offset_bits: u32, size_bits: u32 },
}

impl BitSlot {
    fn offset_bits(&self) -> u32 {
        match self {
            BitSlot::Field(f) => f.offset_bits,
            BitSlot::Part { offset_bits, .. } | BitSlot::Reserved { offset_bits, .. } => *offset_bits,
        }
    }

    fn size_bits(&self) -> u32 {
        match self {
            BitSlot::Field(f) => f.size_bits,
            BitSlot::Part { size_bits, .. } | BitSlot::Reserved { size_bits, .. } => *size_bits,
        }
    }

    /// The IR field the slot comes from, if any.
    fn source(&self) -> Option<&FieldDef> {
        match self {
            BitSlot::Field(f) => Some(f),
            BitSlot::Part { field, .. } => Some(field),
            BitSlot::Reserved { .. } => None,
        }
    }

    /// Member name: the field's name; a field split across bytes has
    /// its most significant part named `<name>_msb`, any middle parts
    /// `<name>_mid`, and its least significant part `<name>_lsb` (the
    /// `tag_msb` / `tag_lsb` of DPDK's MPLS header).
    fn member_name(&self) -> String {
        match self {
            BitSlot::Field(f) => dpdk_snake(&f.name),
            BitSlot::Part { field, part, parts, .. } => {
                let name = dpdk_snake(&field.name);
                if *part + 1 == *parts {
                    format!("{}_lsb", name)
                } else if *part == 0 {
                    format!("{}_msb", name)
                } else {
                    format!("{}_mid", name)
                }
            }
            BitSlot::Reserved { offset_bits, .. } => format!("reserved_{}", offset_bits),
        }
    }

    fn doc(&self) -> String {
        match self {
            BitSlot::Field(f) => field_doc(f),
            BitSlot::Part { field, part, parts, .. } => {
                let which = if *part + 1 == *parts {
                    "least significant".to_string()
                } else if *part == 0 {
                    "most significant".to_string()
                } else {
                    "middle".to_string()
                };
                format!("{} ({}, split across bytes).", field_doc(field).trim_end_matches('.'), which)
            }
            BitSlot::Reserved { .. } => "Reserved.".to_string(),
        }
    }
}

/// One member of the generated struct, in declaration order.
#[derive(Debug, Clone, PartialEq)]
enum Member {
    /// A whole number of bytes: `c_type name` or `c_type name[array_len]`.
    Scalar {
        field: FieldDef,
        c_type: String,
        array_len: Option<u32>,
    },
    /// One byte shared by sub-byte fields, with the whole byte as a
    /// second union member.
    Bitfields {
        /// Bit ranges in wire order, holes included.
        slots: Vec<BitSlot>,
        /// Container bits (always 8).
        container_bits: u32,
        /// Member name of the container (the IR fields' names joined).
        container_name: String,
    },
    /// Bytes no IR field covers.
    Padding { byte_offset: u32, bytes: u32 },
}

impl Member {
    /// First bit after this member.
    fn end_bits(&self) -> u32 {
        match self {
            Member::Scalar { field, array_len, .. } => {
                field.offset_bits + field.size_bits * array_len.unwrap_or(1)
            }
            Member::Bitfields { slots, container_bits, .. } => {
                slots[0].offset_bits() + container_bits
            }
            Member::Padding { byte_offset, bytes } => (byte_offset + bytes) * 8,
        }
    }
}

/// Lower-case C identifier: ASCII alphanumerics, runs of anything else
/// folded to one `_`, no leading or trailing `_`. An identifier that would
/// start with a digit is prefixed with `f`.
pub fn dpdk_snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_us = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_us = false;
        } else if !last_us {
            out.push('_');
            last_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, 'f');
        out.insert(1, '_');
    }
    if out.is_empty() {
        out.push_str("field");
    }
    out
}

/// The header stem (`rte_<name>`), with the `rte_` prefix added when absent.
pub fn dpdk_stem(header_name: &str) -> String {
    let snake = dpdk_snake(header_name);
    if snake.starts_with("rte_") {
        snake
    } else {
        format!("rte_{}", snake)
    }
}

/// The stem a header generated for `def` takes under `opts`.
pub fn dpdk_header_stem(def: &ProtocolDef, opts: &DpdkOptions) -> String {
    match &opts.header_name {
        Some(n) => dpdk_stem(n),
        None => dpdk_stem(&def.name),
    }
}

/// The struct a header generated for `def` defines (`rte_<name>_hdr`).
pub fn dpdk_struct_name(def: &ProtocolDef, opts: &DpdkOptions) -> String {
    format!("{}_hdr", dpdk_header_stem(def, opts))
}

/// C type for a numeric field of `bytes` bytes (1, 2, 4 or 8).
fn scalar_type(endian: &Endian, bytes: u32) -> &'static str {
    match (bytes, endian) {
        (1, _) => "uint8_t",
        (2, Endian::Big) => "rte_be16_t",
        (4, Endian::Big) => "rte_be32_t",
        (8, Endian::Big) => "rte_be64_t",
        (2, Endian::Little) => "rte_le16_t",
        (4, Endian::Little) => "rte_le32_t",
        (8, Endian::Little) => "rte_le64_t",
        // A multi-byte number of unknown byte order is a byte array: a
        // plain uint16_t/uint32_t would store host order, which is the
        // wrong wire order on half of all hosts.
        _ => unreachable!("scalar_type called for a size with no scalar type"),
    }
}


/// Whether a field is a number (as opposed to opaque bytes): emitted as a
/// scalar type when its size is 1, 2, 4 or 8 bytes, as a byte array otherwise.
fn is_number(field: &FieldDef) -> bool {
    matches!(
        field.field_type,
        FieldType::Uint | FieldType::Sint | FieldType::Enum | FieldType::Flags
    )
}

/// Group the IR's fields into declaration-order members.
fn members(def: &ProtocolDef) -> Result<Vec<Member>, DpdkGenError> {
    let mut fields: Vec<&FieldDef> = def.fields.iter().collect();
    fields.sort_by_key(|f| f.offset_bits);
    let mut out: Vec<Member> = Vec::new();
    // First bit not yet laid down.
    let mut cursor = 0u32;
    let mut i = 0usize;
    while i < fields.len() {
        let f = fields[i];
        if f.offset_bits < cursor {
            return Err(DpdkGenError(format!(
                "field '{}' at bit {} overlaps the previous field",
                f.name, f.offset_bits
            )));
        }
        if f.offset_bits > cursor {
            out.push(Member::Padding {
                byte_offset: cursor / 8,
                bytes: (f.offset_bits - cursor) / 8,
            });
            cursor = f.offset_bits;
        }
        // A scalar needs both a whole number of bytes and a byte boundary;
        // anything else is laid out through one-byte containers.
        if f.size_bits % 8 == 0 && f.offset_bits % 8 == 0 {
            let bytes = f.size_bits / 8;
            let typed = is_number(f) && matches!(bytes, 1 | 2 | 4 | 8) && (bytes == 1 || f.endian != Endian::Na);
            let (c_type, array_len) = match (typed, bytes) {
                (true, 1 | 2 | 4 | 8) => (scalar_type(&f.endian, bytes).to_string(), None),
                (true, _) => ("uint8_t".to_string(), Some(bytes)),
                (false, 1) => ("uint8_t".to_string(), None),
                (false, _) => ("uint8_t".to_string(), Some(bytes)),
            };
            out.push(Member::Scalar {
                field: f.clone(),
                c_type,
                array_len,
            });
            cursor += f.size_bits;
            i += 1;
            continue;
        }
        // Sub-byte field: lay the following fields into one-byte containers.
        if f.offset_bits % 8 != 0 {
            return Err(DpdkGenError(format!(
                "sub-byte field '{}' starts at bit {}, not on a byte boundary",
                f.name, f.offset_bits
            )));
        }
        let (containers, consumed) = split_containers(&fields[i..])?;
        // Whole bytes of one split field that hold no other field are one
        // scalar member (`uint16_t tag_msb` in DPDK's MPLS header), not a
        // byte each: the first such container starts it and the next ones
        // extend it while they continue the same field.
        // (field, source name, first part's member name, last part's
        // member name, first byte offset, reached the final part)
        let mut pending: Option<(FieldDef, String, String, String, u32, bool)> = None;
        for (slots, container_bits) in containers {
            let byte_offset = slots[0].offset_bits() / 8;
            // A byte holding one whole-byte slot (a part of a field split
            // across bytes) is a plain scalar, not a one-member union.
            let single = match slots.as_slice() {
                [s] if s.size_bits() == 8 && s.source().is_some() => Some(s),
                _ => None,
            };
            if let Some(s) = single {
                let src = s.source().unwrap();
                let member = s.member_name();
                let is_last = matches!(s, BitSlot::Part { part, parts, .. } if part + 1 == *parts);
                if let Some((p, source, _, last, off, reached_last)) = &mut pending {
                    if source == &src.name && *off + p.size_bits / 8 == byte_offset {
                        p.size_bits += 8;
                        *last = member;
                        *reached_last = is_last;
                        cursor += 8;
                        continue;
                    }
                }
                flush_whole_bytes(&mut pending, &mut out);
                let mut field = src.clone();
                field.offset_bits = byte_offset * 8;
                field.size_bits = 8;
                pending = Some((
                    field,
                    src.name.clone(),
                    member.clone(),
                    member,
                    byte_offset,
                    is_last,
                ));
                cursor += 8;
                continue;
            }
            flush_whole_bytes(&mut pending, &mut out);
            // Named after the IR fields it holds (each once); a lone IR
            // field shares its container with a filler (a whole-byte field
            // would be a scalar), so the filler's name keeps the two apart.
            let mut ir_fields: Vec<&str> = Vec::new();
            for s in &slots {
                if let Some(f) = s.source() {
                    if !ir_fields.contains(&f.name.as_str()) {
                        ir_fields.push(f.name.as_str());
                    }
                }
            }
            let container_name = dpdk_snake(&if ir_fields.len() == 1 {
                slots
                    .iter()
                    .map(|s| s.member_name())
                    .collect::<Vec<_>>()
                    .join("_")
            } else {
                ir_fields.join("_")
            });
            out.push(Member::Bitfields {
                slots,
                container_bits,
                container_name,
            });
            cursor += container_bits;
        }
        flush_whole_bytes(&mut pending, &mut out);
        i += consumed;
    }
    let total = cursor;
    // The IR's minimum is byte-rounded: a header is a whole number of bytes.
    let min_bits = def.min_header_bits.div_ceil(8) * 8;
    if min_bits != 0 && min_bits < total {
        return Err(DpdkGenError(format!(
            "fields reach bit {} but min_header_bits is {}",
            total, def.min_header_bits
        )));
    }
    if min_bits > total {
        out.push(Member::Padding {
            byte_offset: total / 8,
            bytes: (min_bits - total) / 8,
        });
    }
    Ok(out)
}

/// Lay the run of non-scalar fields from `fields[0]` (on a byte boundary:
/// sub-byte fields, and whole-byte ones that start off a byte boundary)
/// into one-byte bitfield containers — the only kind that is correct for
/// network-order data on any host byte order. A C bitfield occupies
/// contiguous bits of the *host* value of its container, while a sub-field
/// that crosses a byte boundary is contiguous only in the *wire* value: a
/// 12-bit VLAN at bit 4 is bits 0-3 and 8-15 of the little-endian value of
/// its 16-bit word, which no bitfield can name. A crossing field is
/// therefore split into per-byte members, most significant part first —
/// the kernel's `vlan_upper:4` and `vlan:8`.
///
/// Bits no field covers become `reserved` members, so every container is
/// fully accounted for. Returns the containers and the number of fields
/// consumed.
fn split_containers(fields: &[&FieldDef]) -> Result<(Vec<(Vec<BitSlot>, u32)>, usize), DpdkGenError> {
    // Consume up to the next scalar (whole bytes on a byte boundary).
    let mut n = 0usize;
    while n < fields.len() && !(fields[n].size_bits % 8 == 0 && fields[n].offset_bits % 8 == 0) {
        n += 1;
    }
    let start = fields[0].offset_bits;
    let end = fields[..n]
        .iter()
        .map(|f| f.offset_bits + f.size_bits)
        .max()
        .unwrap_or(start);
    // A run may end mid-byte: the rest of that byte is a reserved filler,
    // and any following field must itself be byte-aligned.
    let mut out = Vec::new();
    let mut byte = start;
    while byte < end {
        let byte_end = byte + 8;
        let mut slots: Vec<BitSlot> = Vec::new();
        // First bit of the byte not yet laid down.
        let mut at = byte;
        for f in fields[..n].iter().copied() {
            let fend = f.offset_bits + f.size_bits;
            if fend <= byte || f.offset_bits >= byte_end {
                continue;
            }
            if f.offset_bits > at {
                slots.push(BitSlot::Reserved {
                    offset_bits: at,
                    size_bits: f.offset_bits - at,
                });
            }
            let lo = f.offset_bits.max(byte);
            let hi = fend.min(byte_end);
            let width = hi - lo;
            if width == f.size_bits {
                slots.push(BitSlot::Field(f.clone()));
            } else {
                let part = ((lo / 8) - (f.offset_bits / 8)) as usize;
                let parts = ((f.offset_bits % 8) + f.size_bits).div_ceil(8) as usize;
                slots.push(BitSlot::Part {
                    field: f.clone(),
                    offset_bits: lo,
                    size_bits: width,
                    part,
                    parts,
                });
            }
            at = hi;
        }
        if at < byte_end {
            slots.push(BitSlot::Reserved {
                offset_bits: at,
                size_bits: byte_end - at,
            });
        }
        out.push((slots, 8));
        byte = byte_end;
    }
    Ok((out, n))
}

/// Emit the scalar member for whole bytes of a split field gathered so
/// far, if any: one byte is `uint8_t`, more are a byte array. It is named
/// for the part it ends at — `<name>_lsb` when the run reaches the
/// field's last part, else for the part it starts at (`tag_msb` for the
/// first two label bytes of DPDK's MPLS header, whose last four bits are
/// `tag_lsb`).
fn flush_whole_bytes(
    pending: &mut Option<(FieldDef, String, String, String, u32, bool)>,
    out: &mut Vec<Member>,
) {
    if let Some((mut field, _, first, last, _, reached_last)) = pending.take() {
        field.name = if reached_last { last } else { first };
        let bytes = field.size_bits / 8;
        out.push(Member::Scalar {
            field,
            c_type: "uint8_t".to_string(),
            array_len: if bytes > 1 { Some(bytes) } else { None },
        });
    }
}

/// The IR field (or generator-added member) a member name came from, for
/// duplicate-name diagnostics.
fn first_member_source(m: &Member) -> String {
    match m {
        Member::Scalar { field, .. } => field.name.clone(),
        Member::Bitfields { slots, .. } => match slots.first() {
            Some(BitSlot::Field(f)) => f.name.clone(),
            Some(BitSlot::Part { field, .. }) => field.name.clone(),
            _ => "a reserved filler".to_string(),
        },
        Member::Padding { .. } => "a reserved filler".to_string(),
    }
}

/// Comment text with any `*/` or control characters removed and runs of
/// whitespace collapsed.
fn clean_doc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_space = false;
    for ch in text.replace("*/", "* /").chars() {
        if ch.is_control() {
            continue;
        }
        let space = ch.is_whitespace();
        if space && last_space {
            continue;
        }
        out.push(if space { ' ' } else { ch });
        last_space = space;
    }
    out.trim().to_string()
}

/// `/**< doc */` on the same line when it fits in 100 columns, else on the
/// next line (DPDK coding style).
fn member_line(code: &str, doc: &str) -> String {
    let doc = clean_doc(doc);
    if doc.is_empty() {
        return format!("\t{};\n", code);
    }
    let same = format!("\t{}; /**< {} */", code, doc);
    if same.len() <= 100 {
        format!("{}\n", same)
    } else {
        format!("\t{};\n\t/**< {} */\n", code, doc)
    }
}

/// A member's comment: the IR's description when it has one, otherwise a
/// placeholder the kit replaces with prose from the specification (the kit
/// gate fails while any placeholder remains).
fn field_doc(field: &FieldDef) -> String {
    let doc = clean_doc(&field.description);
    if doc.is_empty() {
        "TODO: describe from the specification.".to_string()
    } else {
        format!("{}.", doc.trim_end_matches('.').trim())
    }
}

fn bitfield_members(slots: &[BitSlot], c_type: &str) -> String {
    slots
        .iter()
        .map(|slot| {
            let same = format!(
                "\t\t\t{} {}:{};",
                c_type,
                slot.member_name(),
                slot.size_bits()
            );
            let doc = slot.doc();
            if same.len() + doc.len() + 10 <= 100 {
                format!("{} /**< {} */\n", same, doc)
            } else {
                format!("{}\n\t\t\t/**< {} */\n", same, doc)
            }
        })
        .collect()
}

fn bitfield_block(m: &Member) -> String {
    let (slots, _container_bits, container_name) = match m {
        Member::Bitfields {
            slots,
            container_bits,
            container_name,
        } => (slots, container_bits, container_name),
        _ => unreachable!("bitfield block for a non-bitfield member"),
    };
    let mut out = String::new();
    out.push_str("\t__extension__\n\tunion {\n");
    out.push_str(&format!(
        "\t\tuint8_t {};\n\t\t/**< The whole byte, in wire order. */\n",
        container_name
    ));
    out.push_str("\t\tstruct {\n");
    out.push_str("#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN\n");
    // On little-endian hosts the first wire bit is the most significant, so
    // the members are declared in reverse order.
    out.push_str(&bitfield_members(
        &slots.iter().rev().cloned().collect::<Vec<_>>(),
        "uint8_t",
    ));
    out.push_str("#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN\n");
    out.push_str(&bitfield_members(slots, "uint8_t"));
    out.push_str("#endif\n\t\t};\n\t};\n");
    out
}

/// Render the header for `def`.
pub fn generate_dpdk_header_with(
    def: &ProtocolDef,
    opts: &DpdkOptions,
) -> Result<String, DpdkGenError> {
    if def.is_variable_length {
        return Err(DpdkGenError(
            "the protocol is variable-length; a DPDK header is one fixed-layout struct"
                .to_string(),
        ));
    }
    if !def.repeats.is_empty() {
        return Err(DpdkGenError(format!(
            "{} repeat group(s); a packed struct cannot carry them",
            def.repeats.len()
        )));
    }
    if let Some(bad) = def.fields.iter().find(|f| f.present_when.is_some()) {
        return Err(DpdkGenError(format!(
            "field '{}' is conditional; a packed struct cannot carry it",
            bad.name
        )));
    }
    if def.fields.is_empty() {
        return Err(DpdkGenError("the IR has no fields".to_string()));
    }
    if let Some(zero) = def.fields.iter().find(|f| f.size_bits == 0) {
        return Err(DpdkGenError(format!(
            "field '{}' has size 0; C has no zero-width member",
            zero.name
        )));
    }

    let stem = dpdk_header_stem(def, opts);
    let guard = format!("_{}_H_", stem.to_ascii_uppercase());
    let struct_name = dpdk_struct_name(def, opts);
    let members = members(def)?;
    // A struct with two members of one name is not C. Repeated names mean
    // the IR flattened a repeated sub-structure (TLVs, options, questions).
    let mut seen = std::collections::BTreeMap::new();
    for m in &members {
        let names: Vec<String> = match m {
            Member::Scalar { field, .. } => vec![dpdk_snake(&field.name)],
            Member::Bitfields {
                slots, container_name, ..
            } => {
                let mut v = vec![container_name.clone()];
                v.extend(slots.iter().map(|s| s.member_name()));
                v
            }
            Member::Padding { byte_offset, .. } => {
                vec![format!("reserved_{}", byte_offset)]
            }
        };
        for name in names {
            if let Some(first) = seen.insert(name.clone(), first_member_source(m)) {
                return Err(DpdkGenError(format!(
                    "two members would both be named '{}': the IR repeats a sub-structure \
                     (first from '{}'), which one packed struct cannot carry",
                    name, first
                )));
            }
        }
    }


    let mut out = String::new();
    out.push_str(&format!(
        "/* SPDX-License-Identifier: BSD-3-Clause\n * Copyright(c) {} {}\n */\n\n",
        opts.copyright_year, opts.copyright_owner
    ));
    out.push_str(&format!("#ifndef {guard}\n#define {guard}\n\n"));
    out.push_str("/**\n * @file\n *\n");
    out.push_str(&format!(" * {} protocol definitions\n", clean_doc(&def.name)));
    if let Some(std) = def.standards.first() {
        out.push_str(&format!(" *\n * {}\n", clean_doc(&std.id)));
    }
    out.push_str(" */\n\n");
    out.push_str("#include <stdint.h>\n#include <stdbool.h>\n\n");
    out.push_str("#include <rte_byteorder.h>\n#include <rte_common.h>\n\n");
    out.push_str("#ifdef __cplusplus\nextern \"C\" {\n#endif\n\n");
    out.push_str(&format!(
        "/**\n * {} header.\n */\nstruct __rte_packed_begin {} {{\n",
        clean_doc(&def.name),
        struct_name
    ));
    for m in &members {
        match m {
            Member::Padding {
                byte_offset,
                bytes,
            } => {
                let code = match bytes {
                    1 => format!("uint8_t reserved_{}", byte_offset),
                    n => format!("uint8_t reserved_{}[{}]", byte_offset, n),
                };
                out.push_str(&member_line(&code, "Reserved."));
            }
            Member::Scalar {
                field,
                c_type,
                array_len,
            } => {
                let name = dpdk_snake(&field.name);
                let code = match array_len {
                    Some(n) => format!("{} {}[{}]", c_type, name, n),
                    None => format!("{} {}", c_type, name),
                };
                out.push_str(&member_line(&code, &field_doc(field)));
            }
            Member::Bitfields { .. } => out.push_str(&bitfield_block(m)),
        }
    }
    out.push_str("} __rte_packed_end;\n\n");
    out.push_str("#ifdef __cplusplus\n}\n#endif\n\n");
    out.push_str(&format!("#endif /* {guard} */\n"));
    Ok(out)
}

/// Render the header with default options.
pub fn generate_dpdk_header(def: &ProtocolDef) -> Result<String, DpdkGenError> {
    generate_dpdk_header_with(def, &DpdkOptions::default())
}

/// Render a C file of compile-time layout checks for a generated header:
/// every IR field's offset (a sub-byte group's container stands for its
/// members, since a bit-field has no address of its own) and the struct's
/// total size.
pub fn generate_dpdk_layout_checks(
    def: &ProtocolDef,
    opts: &DpdkOptions,
) -> Result<String, DpdkGenError> {
    let stem = dpdk_header_stem(def, opts);
    let struct_name = dpdk_struct_name(def, opts);
    let members = members(def)?;
    let mut out = String::new();
    out.push_str("/* SPDX-License-Identifier: BSD-3-Clause\n");
    out.push_str(" * Layout checks derived from the proto-audit IR. */\n");
    out.push_str("#include <stddef.h>\n#include <stdint.h>\n\n");
    out.push_str(&format!("#include <{}.h>\n\n", stem));
    for m in &members {
        match m {
            Member::Scalar { field, .. } => {
                out.push_str(&format!(
                    "_Static_assert(offsetof(struct {s}, {f}) == {off}, \"{f} offset\");\n",
                    s = struct_name,
                    f = dpdk_snake(&field.name),
                    off = field.offset_bits / 8
                ));
            }
            Member::Bitfields {
                slots,
                container_name,
                ..
            } => {
                let off = slots[0].offset_bits() / 8;
                out.push_str(&format!(
                    "_Static_assert(offsetof(struct {s}, {c}) == {off}, \"{c} offset\");\n",
                    s = struct_name,
                    c = container_name,
                    off = off
                ));
            }
            Member::Padding { .. } => {}
        }
    }
    let total = def
        .fields
        .iter()
        .map(|f| f.offset_bits + f.size_bits)
        .max()
        .unwrap_or(0)
        .max(def.min_header_bits);
    out.push_str(&format!(
        "_Static_assert(sizeof(struct {s}) == {n}, \"{s} size\");\n",
        s = struct_name,
        n = total / 8
    ));
    Ok(out)
}

/// A C initializer for `value` (which fits `c_type`): byte-order macros
/// for DPDK's typed scalars, a plain literal otherwise.
fn c_scalar_literal(c_type: &str, value: u64) -> String {
    let hex = format!("{:#x}", value);
    match c_type {
        "rte_be16_t" => format!("RTE_BE16({})", hex),
        "rte_be32_t" => format!("RTE_BE32({})", hex),
        "rte_be64_t" => format!("RTE_BE64({}ULL)", hex),
        "rte_le16_t" => format!("RTE_LE16({})", hex),
        "rte_le32_t" => format!("RTE_LE32({})", hex),
        "rte_le64_t" => format!("RTE_LE64({}ULL)", hex),
        _ => hex,
    }
}

/// Set the bits of `value` (given in wire order: bit 0 first) at
/// `offset_bits` in a wire-order byte image.
fn pack_bits(bytes: &mut [u8], offset_bits: u32, size_bits: u32, value: u128) {
    for j in 0..size_bits as usize {
        // The field's most significant bit is its first bit on the wire.
        if (value >> (size_bits as usize - 1 - j)) & 1 == 1 {
            let bit = offset_bits as usize + j;
            bytes[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
}

/// Render a C program proving a generated header's layout at run time on
/// the host byte order: it sets every IR field through its member(s) — a
/// field split across bytes through its parts — and after each one
/// compares the struct's bytes with an image packed independently from the
/// IR's offsets. Bit-field position bugs that a structural round trip
/// cannot see show up here as a byte difference.
pub fn generate_dpdk_runtime_check(
    def: &ProtocolDef,
    opts: &DpdkOptions,
) -> Result<String, DpdkGenError> {
    // Runs the refusal checks, so an unsupported layout never reaches a check.
    let _ = generate_dpdk_header_with(def, opts)?;
    let members = members(def)?;
    let stem = dpdk_header_stem(def, opts);
    let struct_name = dpdk_struct_name(def, opts);
    let mut fields: Vec<&FieldDef> = def.fields.iter().collect();
    fields.sort_by_key(|f| f.offset_bits);
    let total_bits = members
        .iter()
        .map(|m| m.end_bits())
        .max()
        .unwrap_or(0)
        .max(def.min_header_bits.div_ceil(8) * 8);
    let total = (total_bits / 8) as usize;
    if total == 0 {
        return Err(DpdkGenError("no bytes to check".to_string()));
    }
    let mut out = String::new();
    out.push_str(&format!(
        "/* SPDX-License-Identifier: BSD-3-Clause\n * Runtime layout check for {}, generated by proto-audit.\n *\n * Every IR field is set through its member(s) and the struct's bytes\n * are compared, after each field, with an image packed from the IR's\n * field offsets and sizes, so the header is proven to lay the protocol\n * out on the wire on this host.\n */\n",
        stem
    ));
    out.push_str("#include <stdio.h>\n#include <string.h>\n\n#include <rte_byteorder.h>\n#include <rte_common.h>\n\n");
    out.push_str(&format!("#include \"{}\"\n", opts.header_name.clone().unwrap_or_else(|| format!("{}.h", stem))));
    // Expected images: fields 1..k set.
    let mut image = vec![0u8; total];
    let mut expected: Vec<String> = Vec::new();
    // A different, non-degenerate value for each field: never all-zero
    // or all-one (a single bit is always 1, the only value that tests it).
    let value_for = |k: usize, size_bits: u32| -> u128 {
        if size_bits >= 128 {
            return u128::MAX;
        }
        if size_bits == 1 {
            return 1;
        }
        let mask = (1u128 << size_bits) - 1;
        let mut v = 0x9E3779B97F4A7C15u128.rotate_left((k as u32).wrapping_mul(7)) & mask;
        let mut attempt = 1;
        while (v == 0 || v == mask) && attempt < 16 {
            v = 0x9E3779B97F4A7C15u128
                .rotate_left(((k + attempt) as u32).wrapping_mul(7))
                & mask;
            attempt += 1;
        }
        v
    };
    for (k, f) in fields.iter().enumerate() {
        let value = value_for(k, f.size_bits);
        pack_bits(&mut image, f.offset_bits, f.size_bits, value);
        let bytes = image
            .iter()
            .map(|b| format!("{:#04x}", b))
            .collect::<Vec<_>>()
            .join(", ");
        expected.push(format!(
            "/* IR fields 1..{} set: up to '{}' at bit {} */\nstatic const uint8_t expected_{}[{}] = {{ {} }};\n",
            k + 1,
            f.name,
            f.offset_bits,
            k + 1,
            total,
            bytes
        ));
    }
    out.push_str("\n");
    for e in &expected {
        out.push_str(e);
    }
    out.push_str(&format!(
        "\nint main(void)\n{{\n\tstruct {} h;\n\tint rc = 0;\n\n\tmemset(&h, 0, sizeof(h));\n",
        struct_name
    ));
    let key_of = |f: &FieldDef| dpdk_snake(&f.name);
    for (k, f) in fields.iter().enumerate() {
        let key = key_of(f);
        let value = value_for(k, f.size_bits);
        let end = f.offset_bits + f.size_bits;
        out.push_str(&format!(
            "\t/* IR field '{}' ({} bits at bit {}) */\n",
            f.name, f.size_bits, f.offset_bits
        ));
        // The members this field is laid out as, in wire order.
        let mut found = false;
        for m in &members {
            match m {
                Member::Scalar { field, c_type, array_len } => {
                    let name = dpdk_snake(&field.name);
                    let is_part = ["_msb", "_mid", "_lsb"]
                        .iter()
                        .any(|s| name == format!("{}{}", key, s));
                    if name != key && !is_part {
                        continue;
                    }
                    found = true;
                    match array_len {
                        Some(n) => {
                            for j in 0..*n {
                                let bit = field.offset_bits + j * 8;
                                let shift = end.saturating_sub(bit + 8);
                                let byte = ((value >> shift) & 0xFF) as u8;
                                out.push_str(&format!(
                                    "\th.{}[{}] = {:#04x};\n",
                                    name, j, byte
                                ));
                            }
                        }
                        None => {
                            let shift = end - (field.offset_bits + field.size_bits);
                            let v = ((value >> shift) & ((1u128 << field.size_bits) - 1)) as u64;
                            out.push_str(&format!(
                                "\th.{} = {};\n",
                                name,
                                c_scalar_literal(c_type, v)
                            ));
                        }
                    }
                }
                Member::Bitfields { slots, .. } => {
                    for s in slots {
                        if !s
                            .source()
                            .is_some_and(|src| dpdk_snake(&src.name) == key)
                        {
                            continue;
                        }
                        found = true;
                        let name = s.member_name();
                        let shift = end - (s.offset_bits() + s.size_bits());
                        let v = ((value >> shift) & ((1u128 << s.size_bits()) - 1)) as u64;
                        out.push_str(&format!("\th.{} = {:#x};\n", name, v));
                    }
                }
                Member::Padding { .. } => {}
            }
        }
        if !found {
            return Err(DpdkGenError(format!(
                "IR field '{}' has no member in the generated struct",
                f.name
            )));
        }
        out.push_str(&format!(
            "\tif (memcmp(&h, expected_{}, sizeof(h)) != 0) {{\n",
            k + 1
        ));
        out.push_str(&format!(
            "\t\tprintf(\"layout differs after setting field '{}' (check {})\\n\");\n",
            f.name,
            k + 1
        ));
        out.push_str("\t\trc = 1;\n\t}\n");
    }
    out.push_str("\n\treturn rc;\n}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::FieldCond;

    fn def(name: &str, fields: Vec<FieldDef>) -> ProtocolDef {
        let mut d = ProtocolDef::new(name, 0);
        d.min_header_bits = fields.iter().map(|f| f.offset_bits + f.size_bits).max().unwrap_or(0);
        d.fields = fields;
        d
    }

    fn u(name: &str, off: u32, bits: u32, endian: Endian) -> FieldDef {
        FieldDef::new(name, off, bits, FieldType::Uint).with_endian(endian)
    }

    fn flags(name: &str, off: u32, bits: u32) -> FieldDef {
        FieldDef::new(name, off, bits, FieldType::Flags)
    }

    fn bytes(name: &str, off: u32, bits: u32) -> FieldDef {
        FieldDef::new(name, off, bits, FieldType::Bytes)
    }

    #[test]
    fn test_generate_dpdk_scalars_arrays_and_guard() {
        let d = def(
            "Geneve",
            vec![
                u("ver_opt_len", 0, 16, Endian::Big),
                u("protocol", 16, 16, Endian::Big),
                u("vni", 32, 24, Endian::Big),
                bytes("rsvd1", 56, 8),
            ],
        );
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.starts_with("/* SPDX-License-Identifier: BSD-3-Clause\n"), "{out}");
        assert!(out.contains("#ifndef _RTE_GENEVE_H_\n#define _RTE_GENEVE_H_"), "{out}");
        assert!(out.contains("struct __rte_packed_begin rte_geneve_hdr {"), "{out}");
        assert!(out.contains("rte_be16_t ver_opt_len; /**< "), "{out}");
        assert!(out.contains("uint8_t vni[3]; /**< "), "{out}");
        assert!(out.contains("uint8_t rsvd1; /**< "), "{out}");
        assert!(out.contains("} __rte_packed_end;"), "{out}");
        assert!(out.ends_with("#endif /* _RTE_GENEVE_H_ */\n"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_bitfields_follow_byte_order() {
        let d = def(
            "Demo",
            vec![
                flags("version", 0, 4),
                flags("ihl", 4, 4),
                u("tos", 8, 8, Endian::Big),
            ],
        );
        let out = generate_dpdk_header(&d).unwrap();
        let le_start = out
            .find("#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN\n")
            .unwrap();
        let be_start = out.find("#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN\n").unwrap();
        let le = &out[le_start..be_start];
        let be = &out[be_start..];
        assert!(
            be.find("uint8_t version:4;").unwrap() < be.find("uint8_t ihl:4;").unwrap(),
            "big-endian declares wire order: {be}"
        );
        assert!(
            le.find("uint8_t ihl:4;").unwrap() < le.find("uint8_t version:4;").unwrap(),
            "little-endian reverses it: {le}"
        );
        assert!(
            out.contains("\t\tuint8_t version_ihl;\n\t\t/**< The whole byte"),
            "container member: {out}"
        );
        assert!(out.contains("/**< TODO: describe from the specification. */"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_splits_crossing_fields_per_byte() {
        // ERSPAN type II: Ver 4 | VLAN 12 | COS 3 | En 2 | T 1 | Session ID
        // 10 | Reserved 12 | Index 20. Only one-byte bitfield containers are
        // correct for network-order data, so each crossing field is split:
        // vlan_msb:4 + vlan_lsb, session_id_msb:2 + session_id_lsb,
        // reserved_msb + reserved_lsb:4, index_msb:4 + index_lsb[2].
        let d = def(
            "ERSPAN",
            vec![
                u("ver", 0, 4, Endian::Big),
                u("vlan", 4, 12, Endian::Big),
                u("cos", 16, 3, Endian::Big),
                u("en", 19, 2, Endian::Big),
                u("t", 21, 1, Endian::Big),
                u("session_id", 22, 10, Endian::Big),
                flags("reserved", 32, 12),
                u("index", 44, 20, Endian::Big),
            ],
        );
        let out = generate_dpdk_header(&d).unwrap();
        let le_start = out.find("#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN\n").unwrap();
        let be_start = out.find("#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN\n").unwrap();
        let le = &out[le_start..be_start];
        let be = &out[be_start..];
        assert!(out.contains("uint8_t ver_vlan;"), "{out}");
        assert!(out.contains("uint8_t vlan_msb:4;"), "{out}");
        assert!(
            le.find("uint8_t vlan_msb:4;").unwrap() < le.find("uint8_t ver:4;").unwrap(),
            "little-endian reverses wire order within the byte: {le}"
        );
        assert!(
            be.find("uint8_t ver:4;").unwrap() < be.find("uint8_t vlan_msb:4;").unwrap(),
            "big-endian declares wire order within the byte: {be}"
        );
        assert!(out.contains("\tuint8_t vlan_lsb;"), "{out}");
        assert!(out.contains("uint8_t cos_en_t_session_id;"), "{out}");
        assert!(out.contains("uint8_t session_id_msb:2;"), "{out}");
        assert!(out.contains("uint8_t t:1;"), "{out}");
        assert!(out.contains("\tuint8_t session_id_lsb;"), "{out}");
        assert!(out.contains("\tuint8_t reserved_msb;"), "{out}");
        assert!(out.contains("uint8_t reserved_index;"), "{out}");
        assert!(out.contains("uint8_t index_msb:4;"), "{out}");
        assert!(out.contains("uint8_t reserved_lsb:4;"), "{out}");
        assert!(out.contains("\tuint8_t index_lsb[2];"), "{out}");
        // Every bitfield member is one byte wide: no multi-byte container.
        for line in out.lines().filter(|l| l.contains(':') && l.contains("uint")) {
            assert!(line.trim_start().starts_with("uint8_t"), "multi-byte bitfield: {line}");
        }
        assert!(!out.contains("uint16_t") && !out.contains("uint32_t"), "{out}");
        assert_eq!(out.matches("union {").count(), 3, "{out}");
    }

    #[test]
    fn test_generate_dpdk_merges_whole_bytes_of_a_split_field() {
        // MPLS: label 20, TC 3, S 1, TTL 8. DPDK's own header has
        // `uint16_t tag_msb` and `tag_lsb:4`; the generator's equivalent is
        // the label's first two bytes as one array.
        let d = def(
            "MPLS",
            vec![
                u("label", 0, 20, Endian::Big),
                u("tc", 20, 3, Endian::Big),
                u("s", 23, 1, Endian::Big),
                u("ttl", 24, 8, Endian::Na),
            ],
        );
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("\tuint8_t label_msb[2];"), "{out}");
        assert!(out.contains("uint8_t label_lsb:4;"), "{out}");
        assert!(out.contains("uint8_t tc:3;"), "{out}");
        assert!(out.contains("uint8_t s:1;"), "{out}");
        assert!(out.contains("\tuint8_t ttl;"), "{out}");
        assert_eq!(out.matches("union {").count(), 1, "{out}");
        assert!(!out.contains("reserved"), "{out}");

        // ERSPAN's 20-bit index: its last two whole bytes are one array
        // named for the part it ends at.
        let d = def(
            "Idx",
            vec![flags("r", 0, 12), u("index", 12, 20, Endian::Big)],
        );
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("\tuint8_t r_msb;"), "{out}");
        assert!(out.contains("uint8_t r_lsb:4;"), "{out}");
        assert!(out.contains("uint8_t index_msb:4;"), "{out}");
        assert!(out.contains("\tuint8_t index_lsb[2];"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_fills_uncovered_bits_with_reserved() {
        let d = def("Six", vec![flags("a", 0, 3), flags("b", 3, 3)]);
        let out = generate_dpdk_header(&d).unwrap();
        assert!(
            out.contains("uint8_t a:3; /**< TODO: describe from the specification. */\n\t\t\tuint8_t b:3; /**< TODO: describe from the specification. */\n\t\t\tuint8_t reserved_6:2; /**< Reserved. */"),
            "{out}"
        );
        let d = def("Hole", vec![flags("a", 0, 3), flags("b", 5, 3)]);
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("uint8_t a:3;"), "{out}");
        assert!(out.contains("uint8_t reserved_3:2; /**< Reserved. */"), "{out}");
        assert!(out.contains("uint8_t b:3;"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_splits_byte_field_off_a_byte_boundary() {
        // Teredo: an 8-bit traffic class at bit 4, then a 20-bit flow
        // label at bit 12. Neither can be a scalar; both are split into
        // per-byte parts that tile them exactly.
        let mut d = def(
            "Teredo",
            vec![
                flags("a", 0, 4),
                u("traffic_class", 4, 8, Endian::Big),
                u("flow_label", 12, 20, Endian::Big),
            ],
        );
        d.min_header_bits = 32;
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("uint8_t traffic_class_msb:4;"), "{out}");
        assert!(out.contains("uint8_t traffic_class_lsb:4;"), "{out}");
        assert!(out.contains("uint8_t flow_label_msb:4;"), "{out}");
        assert!(out.contains("\tuint8_t flow_label_lsb[2];"), "{out}");
        let check = generate_dpdk_runtime_check(&d, &DpdkOptions::default()).unwrap();
        assert!(check.contains("\th.traffic_class_msb = "), "{check}");
        assert!(check.contains("\th.flow_label_lsb[1] = "), "{check}");
    }

    #[test]
    fn test_generate_dpdk_non_byte_multiple_field() {
        // A 70-bit field starts on a byte boundary and is a byte array.
        let d = def("Wide", vec![u("a", 0, 72, Endian::Big)]);
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("uint8_t a[9];"), "{out}");
        // 70 bits is not a whole number of bytes: its eight whole bytes
        // are one array and its last six bits a bitfield, which is exact.
        let d = def("Wide", vec![u("a", 0, 70, Endian::Big)]);
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("\tuint8_t a_msb[8];"), "{out}");
        assert!(out.contains("uint8_t a_lsb:6;"), "{out}");
        assert!(out.contains("uint8_t reserved_70:2;"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_padding_for_gaps() {
        let d = def(
            "Gap",
            vec![u("a", 0, 8, Endian::Na), u("b", 24, 16, Endian::Big)],
        );
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("uint8_t reserved_1[2]; /**< Reserved. */"), "{out}");
    }

    #[test]
    fn test_generate_dpdk_refusals() {
        struct Case {
            description: &'static str,
            def: ProtocolDef,
            expected: &'static str,
        }
        let mut variable = def("Var", vec![u("a", 0, 8, Endian::Na)]);
        variable.is_variable_length = true;
        let mut conditional = def("Cond", vec![u("a", 0, 8, Endian::Na)]);
        conditional.fields[0].present_when = Some(FieldCond::Eq {
            field: "x".to_string(),
            value: 1,
        });
        let cases = vec![
            Case {
                description: "variable-length protocol",
                def: variable,
                expected: "variable-length",
            },
            Case {
                description: "conditional field",
                def: conditional,
                expected: "conditional",
            },
            Case {
                description: "overlapping fields",
                def: def(
                    "Ov",
                    vec![u("a", 0, 16, Endian::Big), u("b", 8, 8, Endian::Big)],
                ),
                expected: "overlaps",
            },
            Case {
                description: "no fields",
                def: def("Empty", vec![]),
                expected: "no fields",
            },
            Case {
                description: "zero-size field",
                def: def("Zero", vec![u("a", 0, 0, Endian::Na)]),
                expected: "size 0",
            },
            Case {
                description: "repeated sub-structure (two members named tlv_type)",
                def: def(
                    "Tlv",
                    vec![
                        u("tlv.type", 0, 16, Endian::Big),
                        u("tlv.len", 16, 16, Endian::Big),
                        u("tlv.type", 32, 16, Endian::Big),
                        u("tlv.len", 48, 16, Endian::Big),
                    ],
                ),
                expected: "both be named 'tlv_type'",
            },
            Case {
                description: "IR field collides with a reserved filler",
                def: def(
                    "Collide",
                    vec![flags("a", 0, 3), u("reserved_3", 8, 8, Endian::Na)],
                ),
                expected: "both be named 'reserved_3'",
            },
            Case {
                description: "fields extend past min_header_bits",
                def: ProtocolDef {
                    min_header_bits: 8,
                    ..def("Min", vec![u("a", 0, 16, Endian::Big)])
                },
                expected: "min_header_bits",
            },
        ];
        for case in cases {
            let err = generate_dpdk_header(&case.def).unwrap_err().0;
            assert!(err.contains(case.expected), "{}: {err}", case.description);
        }
    }

    #[test]
    fn test_generate_dpdk_layout_checks() {
        let d = def(
            "Demo",
            vec![
                flags("version", 0, 4),
                flags("ihl", 4, 4),
                u("tos", 8, 8, Endian::Big),
                u("total_length", 16, 16, Endian::Big),
            ],
        );
        let checks = generate_dpdk_layout_checks(&d, &DpdkOptions::default()).unwrap();
        assert!(checks.contains("#include <rte_demo.h>"), "{checks}");
        assert!(
            checks.contains("_Static_assert(offsetof(struct rte_demo_hdr, version_ihl) == 0,"),
            "{checks}"
        );
        assert!(
            checks.contains("_Static_assert(offsetof(struct rte_demo_hdr, total_length) == 2,"),
            "{checks}"
        );
        assert!(
            checks.contains("_Static_assert(sizeof(struct rte_demo_hdr) == 4,"),
            "{checks}"
        );
    }

    #[test]
    fn test_generate_dpdk_runtime_check() {
        // ERSPAN: the 12-bit VLAN is set through its two parts, and every
        // check compares the whole struct with an image packed from the IR.
        let d = def(
            "ERSPAN",
            vec![
                u("ver", 0, 4, Endian::Big),
                u("vlan", 4, 12, Endian::Big),
                u("cos", 16, 3, Endian::Big),
                u("en", 19, 2, Endian::Big),
                u("t", 21, 1, Endian::Big),
                u("session_id", 22, 10, Endian::Big),
                flags("reserved", 32, 12),
                u("index", 44, 20, Endian::Big),
            ],
        );
        let check = generate_dpdk_runtime_check(&d, &DpdkOptions::default()).unwrap();
        assert!(check.contains("#include \"rte_erspan.h\""), "{check}");
        assert!(check.contains("\th.ver = "), "{check}");
        assert!(check.contains("\th.vlan_msb = "), "{check}");
        assert!(check.contains("\th.vlan_lsb = "), "{check}");
        assert!(check.contains("\th.index_lsb[0] = "), "{check}");
        assert!(check.contains("\th.index_lsb[1] = "), "{check}");
        assert_eq!(check.matches("memcmp(&h, expected_").count(), 8, "{check}");
        // Expected image after the first field: Ver's value in the top nibble.
        let line = check
            .lines()
            .find(|l| l.contains("static const uint8_t expected_1["))
            .unwrap();
        let v: u64 = u64::from_str_radix(
            check
                .lines()
                .find(|l| l.contains("h.ver = "))
                .unwrap()
                .rsplit('x')
                .next()
                .unwrap()
                .trim_end_matches(';'),
            16,
        )
        .unwrap();
        assert!(
            line.contains(&format!("{{ {:#04x},", (v as u8) << 4)),
            "image bit 0-3 is Ver: {line}"
        );
        // A single-bit field is always set: zero would test nothing.
        assert!(check.contains("\th.t = 0x1;"), "{check}");

        // Scalars of known byte order use DPDK's conversion macros.
        let g = def("G", vec![u("a", 0, 16, Endian::Big), u("b", 16, 32, Endian::Little), bytes("c", 48, 24)]);
        let check = generate_dpdk_runtime_check(&g, &DpdkOptions::default()).unwrap();
        assert!(check.contains("\th.a = RTE_BE16(0x"), "{check}");
        assert!(check.contains("\th.b = RTE_LE32(0x"), "{check}");
        assert!(check.contains("\th.c[0] = "), "{check}");
        assert!(check.contains("\th.c[2] = "), "{check}");
    }

    #[test]
    fn test_dpdk_unknown_byte_order_multi_byte_is_a_byte_array() {
        // A 16-bit number of unknown byte order must not become a
        // host-order uint16_t member.
        let d = def("Na", vec![u("a", 0, 16, Endian::Na), u("b", 16, 16, Endian::Big)]);
        let out = generate_dpdk_header(&d).unwrap();
        assert!(out.contains("\tuint8_t a[2];"), "{out}");
        assert!(out.contains("\trte_be16_t b;"), "{out}");
        assert!(!out.contains("uint16_t a"), "{out}");
    }

    #[test]
    fn test_dpdk_snake_names() {
        struct Case {
            description: &'static str,
            input: &'static str,
            expected: &'static str,
        }
        let cases = vec![
            Case { description: "upper and hyphen fold", input: "ERSPAN-III", expected: "erspan_iii" },
            Case { description: "dot folds", input: "ipv6.src", expected: "ipv6_src" },
            Case { description: "leading digit is prefixed", input: "6in4", expected: "f_6in4" },
            Case { description: "only punctuation", input: "---", expected: "field" },
        ];
        for case in cases {
            assert_eq!(dpdk_snake(case.input), case.expected, "{}", case.description);
        }
        assert_eq!(dpdk_stem("erspan"), "rte_erspan");
        assert_eq!(dpdk_stem("rte_erspan"), "rte_erspan");
    }
}
