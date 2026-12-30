//! PCAP serialization: header encoding, fixups, and PCAP file generation.

use std::collections::BTreeMap;

use crate::ir::{FieldDef, FieldType, ProtocolDef};

use super::routing::{
    build_protocol_stack, is_root, load_pcap_template, upper_pdu_preamble, PcapTemplate,
    StackLayer, STACK_ROUTES, UPPER_PDU_DISSECTORS,
};

/// Output from PCAP generation.
pub struct PcapOutput {
    /// Complete PCAP file bytes (global header + record header + packet)
    pub pcap_bytes: Vec<u8>,
    /// Raw packet bytes (no PCAP framing)
    pub packet_bytes: Vec<u8>,
    /// Protocols in encapsulation order (e.g., ["Ethernet", "IPv4", "TCP"])
    pub stack: Vec<String>,
    /// PCAP Data Link Type used for this packet
    pub link_type: u32,
}

/// Generate a complete PCAP file containing one packet for the target protocol.
pub fn generate_pcap(
    target_proto: &ProtocolDef,
    all_protos: &BTreeMap<String, ProtocolDef>,
) -> Result<PcapOutput, String> {
    let discovery_state = crate::discovery::DiscoveryState::load_from_env();
    generate_pcap_with_discovery(target_proto, all_protos, &discovery_state)
}

/// Generate a PCAP with an externally-provided DiscoveryState (avoids reloading).
pub fn generate_pcap_with_discovery(
    target_proto: &ProtocolDef,
    all_protos: &BTreeMap<String, ProtocolDef>,
    discovery_state: &crate::discovery::DiscoveryState,
) -> Result<PcapOutput, String> {
    // Pre-build the protocol map once for discovery route lookups
    let discovered_protos = crate::discovery::all_protocols(discovery_state);

    // Try PCAP template first — templates contain valid protocol content
    // (e.g., real DHCP Discover, NTP query, BGP OPEN) that tshark can dissect,
    // whereas synthetic generation produces zero-filled payloads that tshark
    // often can't identify as the target protocol.
    // Skip templates only for protocols whose ONLY route is UpperPDU
    // (no TCP/UDP/Ethernet alternative). Protocols with both UpperPDU and
    // normal STACK_ROUTES benefit from templates since the normal route
    // is preferred by build_protocol_stack.
    let has_non_upper_pdu_route = STACK_ROUTES.iter().any(|(child, parent, _, _)| {
        super::routing::route_key(child) == super::routing::route_key(&target_proto.name)
            && *parent != "UpperPDU"
    });
    let is_upper_pdu_only = UPPER_PDU_DISSECTORS.iter().any(|(proto, _)| {
        super::routing::route_key(proto) == super::routing::route_key(&target_proto.name)
    }) && !has_non_upper_pdu_route
        // Link-layer roots (ATM DLT 100, PPI DLT 192) keep their UpperPDU route
        // for P2 packet-walking, but as roots they generate from their own
        // link-type header — a template overrides the bare root frame
        && !super::routing::is_root(&target_proto.name);
    // Template-IR claims are exempt (ir-def-quality batch 7): the claim
    // def IS tshark's dissection of that template, so the template is
    // the honest emission — and the UpperPDU synthesis from a small
    // claim def (AIS's single comm_state_lo view) produces a payload
    // tshark cannot recognize, which dropped the batch tier Gold→
    // Bronze when the claim stopped being evicted from build_rich_ir.
    let is_template_claim = target_proto.generation_source.as_deref()
        == Some("tshark-template-claim");
    if !is_upper_pdu_only || is_template_claim {
        if let Some(tmpl) = load_pcap_template(&target_proto.name) {
            return Ok(PcapOutput {
                pcap_bytes: tmpl.pcap_bytes,
                packet_bytes: tmpl.packet_bytes,
                stack: vec![format!("template:{}", target_proto.name)],
                link_type: tmpl.link_type,
            });
        }
    }

    // Fall back to synthetic stack construction
    let result = match build_protocol_stack(
        &target_proto.name,
        all_protos,
        discovery_state,
        &discovered_protos,
    ) {
        Ok(r) => r,
        Err(e) => {
            return Err(e);
        }
    };
    let link_type = result.link_type;

    // Serialize each layer. Opcode-overlay stacks (NVMe/TCP, iSCSI) dispatch
    // the specific PDU from the generic header's own field, and the child
    // re-describes the parent's bytes from the same origin — the record is
    // ONE header, not parent-bytes followed by child-bytes.
    let mut packet = Vec::new();
    let stack_names: Vec<String> = result.layers.iter().map(|l| l.proto_name.clone()).collect();

    let mut i = 0;
    while i < result.layers.len() {
        let layer = &result.layers[i];
        if i == 0 && layer.proto_name == "UpperPDU" {
            // UpperPDU root: emit TLV preamble instead of serializing a header
            let target_name = stack_names.last().map(|s| s.as_str()).unwrap_or("");
            let dissector = UPPER_PDU_DISSECTORS
                .iter()
                .find(|(proto, _)| {
                    super::routing::route_key(proto) == super::routing::route_key(target_name)
                })
                .map(|(_, d)| *d)
                .unwrap_or("data");
            packet.extend_from_slice(&upper_pdu_preamble(dissector));
            i += 1;
            continue;
        }
        // Opcode-overlay: layer i+1 is dispatched from layer i's field (the
        // single override an intermediate layer carries) and its def
        // restates that field at the parent's dispatch offset — the child
        // replaces the parent's bytes entirely, PROVIDED its def's minimum
        // header covers the parent's (emitting a shorter child would
        // truncate the PDU: the kernel iscsi_scsi_req spans 33 bytes but
        // the BHS it overlays is 48 — those serialize sequentially, while
        // the hand-flattened NVMe/TCP children (16/24 B over the 8-byte
        // common header) and NVGRE (8 B GRE-with-key over the 4-byte GRE
        // base) are true overlays).
        if let (Some(next_layer), Some((rf, rv))) =
            (result.layers.get(i + 1), layer.overrides.iter().next())
        {
            if super::routing::route_key(&layer.proto_name)
                != super::routing::route_key(&next_layer.proto_name)
                && crate::packet_parser::overlay_def_match(
                    &layer.proto_def,
                    &next_layer.proto_def,
                    rf,
                )
                && next_layer.proto_def.min_header_bits >= layer.proto_def.min_header_bits
            {
                // Deeper overlay preference (falcon switch-header chains:
                // version switch header → packet-type switch header →
                // message, each re-describing the same bytes). When the
                // overlay child is itself an overlay parent, emitting it
                // here would orphan its own child pair (the pairwise loop
                // consumes two layers at a time); skipping this layer
                // lets the deeper pair emit the deepest overlay alone —
                // the real wire format (a bare falcon message, no dispatch
                // preamble).
                if let (Some(n2), Some((rf2, _))) =
                    (result.layers.get(i + 2), next_layer.overrides.iter().next())
                {
                    if super::routing::route_key(&next_layer.proto_name)
                        != super::routing::route_key(&n2.proto_name)
                        && crate::packet_parser::overlay_def_match(
                            &next_layer.proto_def,
                            &n2.proto_def,
                            rf2,
                        )
                        && n2.proto_def.min_header_bits
                            >= next_layer.proto_def.min_header_bits
                    {
                        i += 1;
                        continue;
                    }
                }
                let mut merged = next_layer.overrides.clone();
                merged.insert(rf.clone(), *rv);
                packet.extend_from_slice(&serialize_header(&next_layer.proto_def, &merged));
                i += 2;
                continue;
            }
        }
        let header = serialize_header(&layer.proto_def, &layer.overrides);
        packet.extend_from_slice(&header);
        i += 1;
    }

    // Fixup: IPv4 total_length and checksum
    fixup_ipv4(&mut packet, &result.layers);
    // Fixup: IPv6 payload_length
    fixup_ipv6(&mut packet, &result.layers);
    // Fixup: UDP length
    fixup_udp_length(&mut packet, &result.layers);
    // Fixup: 802.3 length field
    fixup_802_3_length(&mut packet, &result.layers);

    // Build PCAP file
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&pcap_global_header(link_type));
    pcap.extend_from_slice(&pcap_record_header(packet.len() as u32));
    pcap.extend_from_slice(&packet);

    Ok(PcapOutput {
        pcap_bytes: pcap,
        packet_bytes: packet,
        stack: stack_names,
        link_type,
    })
}

/// Serialize one protocol header to bytes.
pub fn serialize_header(proto: &ProtocolDef, overrides: &BTreeMap<String, u64>) -> Vec<u8> {
    // Conditional defs (ir-def-quality batch 12) lay out as a sequential
    // cursor: absent fields emit no bytes and later fields shift up, so
    // the header is exactly as long as the fields present under these
    // values — the mirror of the native parser's `parse_layer`.
    if proto.has_conditional_fields() {
        return serialize_header_conditional(proto, overrides);
    }
    let byte_len = (proto.min_header_bits + 7) / 8;
    let mut buf = vec![0u8; byte_len as usize];

    for field in &proto.fields {
        if field.offset_bits + field.size_bits > proto.min_header_bits {
            continue; // skip fields beyond minimum header
        }
        let value = select_field_value(field, overrides);
        pack_field(&mut buf, field, value);
        // Text gap emission (ir-def-quality batch 7): the text-claim
        // defs carry the template's separator bytes (spaces, CRLFs)
        // for the gap after each byte-aligned field. They are written
        // into what is otherwise a zero-filled gap between adjacent
        // fields — the next field starts after them, so no described
        // byte is touched.
        if let Some(gap_hex) = &field.text_gap {
            if field.offset_bits % 8 == 0 && field.size_bits % 8 == 0 {
                let at = ((field.offset_bits + field.size_bits) / 8) as usize;
                if let Some(bytes) = decode_hex(gap_hex) {
                    if at + bytes.len() <= buf.len() {
                        buf[at..at + bytes.len()].copy_from_slice(&bytes);
                    }
                }
            }
        }
    }

    buf
}

/// `serialize_header` for a def with presence conditions: evaluate each
/// condition against the values this emission will write (overrides, then
/// defaults), place the present fields back to back.
fn serialize_header_conditional(
    proto: &ProtocolDef,
    overrides: &BTreeMap<String, u64>,
) -> Vec<u8> {
    let values: BTreeMap<String, u64> = proto
        .fields
        .iter()
        .map(|f| (f.name.clone(), select_field_value(f, overrides)))
        .collect();
    let layout = proto.conditional_layout(&|name| values.get(name).copied());
    let end_bits = layout
        .iter()
        .map(|&(i, at)| at + proto.fields[i].size_bits)
        .max()
        .unwrap_or(0);
    let mut buf = vec![0u8; ((end_bits + 7) / 8) as usize];
    for (i, at) in layout {
        let f = &proto.fields[i];
        if f.size_bits == 0 {
            continue;
        }
        let placed = FieldDef {
            offset_bits: at,
            ..f.clone()
        };
        pack_field(&mut buf, &placed, values[&f.name]);
    }
    buf
}

/// The scapy build reference (scapy-generation-plan.md §Phase 3, build
/// direction): `serialize_header` packed from the def defaults, then the
/// same header-length rule the generated class's `post_build` applies —
/// `packet_parser::KNOWN_HEADER_LENGTH_FIELDS` semantics: a length field
/// in N-byte units stores (header - skipped-octets)/N, a plain one stores
/// the whole layer length. Both packers (Rust here, scapy there) apply
/// the identical rule, so the byte-exact comparison checks the packers,
/// not the rule. Returns (bytes, Some((field_name, rule_value))) — the
/// patched length field is reported so callers can name it.
pub fn serialize_header_build_reference(
    proto: &ProtocolDef,
) -> (Vec<u8>, Option<(&str, u64)>) {
    let mut buf = serialize_header(proto, &BTreeMap::new());
    let patched = apply_header_length_rule(&mut buf, proto);
    (buf, patched.map(|(name, v)| (name, v)))
}

/// The header-length rule shared with the scapy generator's post_build
/// (generator/scapy.rs) and the native parser
/// (packet_parser::KNOWN_HEADER_LENGTH_FIELDS): find the length field,
/// recompute it from the built header, patch it in place.
fn apply_header_length_rule<'a>(
    buf: &mut [u8],
    proto: &'a ProtocolDef,
) -> Option<(&'a str, u64)> {
    let len_field = proto
        .fields
        .iter()
        .filter(|f| f.offset_bits + f.size_bits <= proto.min_header_bits)
        .find_map(|f| {
            if f.is_length {
                Some((f, f.length_multiplier.unwrap_or(1), 0u32))
            } else {
                match f.name.as_str() {
                    "ihl" | "doff" | "dataofs" | "data_offset" => Some((f, 4, 0)),
                    "hdr_ext_len" => Some((f, 8, 8)),
                    _ => None,
                }
            }
        })?;
    let (f, mult, add) = len_field;
    // Same byte-alignment gate as the generator: a length field spanning
    // byte boundaries cannot be patched in place
    let byte_ok = (f.offset_bits % 8 == 0 && f.size_bits % 8 == 0 && f.size_bits >= 8)
        || (f.size_bits <= 8 && f.offset_bits % 8 + f.size_bits <= 8);
    if !byte_ok {
        return None;
    }
    let header_len = buf.len() as u64;
    let v: u64 = if mult > 1 {
        header_len.saturating_sub(add as u64) / mult as u64
    } else {
        // the generated post_build adds the (empty) payload; the build
        // reference has no payload
        header_len
    };
    let byte = (f.offset_bits / 8) as usize;
    if f.offset_bits % 8 == 0 && f.size_bits % 8 == 0 && f.size_bits >= 8 {
        let n = (f.size_bits / 8) as usize;
        // v.to_bytes(n, bo) — the low n bytes of the wide encoding
        let bytes = if f.endian == crate::ir::Endian::Little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        let src = if f.endian == crate::ir::Endian::Little {
            &bytes[..n]
        } else {
            &bytes[8 - n..]
        };
        buf[byte..byte + n].copy_from_slice(src);
    } else {
        // sub-byte field within one byte: masked patch
        let shift = 8 - (f.offset_bits % 8) - f.size_bits;
        let mask: u8 = ((1u32 << f.size_bits) - 1) as u8;
        buf[byte] = (buf[byte] & !((mask) << shift)) | (((v as u8) & mask) << shift);
    }
    Some((f.name.as_str(), v))
}

/// Choose a value for a field: override > default_value > type-based default > 0.
pub(super) fn select_field_value(field: &FieldDef, overrides: &BTreeMap<String, u64>) -> u64 {
    // Check overrides (match by field name or any source name)
    if let Some(&val) = overrides.get(&field.name) {
        return val;
    }
    for src_name in field.source_names.values() {
        if let Some(&val) = overrides.get(src_name) {
            return val;
        }
    }

    // Check default_value
    if let Some(ref dv) = field.default_value {
        if let Some(val) = parse_int_value(dv) {
            return val;
        }
    }

    // Type-based defaults
    match field.field_type {
        FieldType::Ipv4Addr => {
            // Honor a dotted-quad default (ICMPv4 gw "0.0.0.0"): the
            // generated scapy class emits it verbatim, so both packers
            // must derive the same bytes from the same string
            // (scapy-generation-plan.md Phase 3 build parity)
            if let Some(ref dv) = field.default_value {
                if let Some(v) = parse_ipv4_addr(dv) {
                    return u64::from(v);
                }
            }
            let name_lower = field.name.to_lowercase();
            if name_lower.contains("src") || name_lower.contains("source") {
                // 10.0.0.1
                return u64::from(u32::from_be_bytes([10, 0, 0, 1]));
            }
            // 10.0.0.2
            u64::from(u32::from_be_bytes([10, 0, 0, 2]))
        }
        FieldType::Ipv6Addr => {
            // We handle IPv6 specially in pack_field since it's 128 bits
            // Return 0 here; pack_field will use embedded addresses
            0
        }
        FieldType::MacAddr => {
            // Honor a colon-separated default, same rule as Ipv4Addr
            if let Some(ref dv) = field.default_value {
                if let Some(v) = parse_mac_addr(dv) {
                    return v;
                }
            }
            let name_lower = field.name.to_lowercase();
            if name_lower.contains("src") || name_lower.contains("source") {
                // 02:00:00:00:00:01
                return 0x020000000001;
            }
            // 02:00:00:00:00:02
            0x020000000002
        }
        FieldType::Uint if field.is_length => {
            // Compute from min_header_bits if multiplier is set
            if let Some(mult) = field.length_multiplier {
                if mult > 0 {
                    return (field.offset_bits + field.size_bits) as u64 / 8 / mult as u64;
                }
            }
            0
        }
        FieldType::Flags | FieldType::Pad => 0,
        _ => 0,
    }
}

/// Parse a dotted-quad IPv4 address default ("0.0.0.0", "10.0.0.1") →
/// its big-endian u32. Phase 3 build parity: the generated scapy class
/// emits the string verbatim; both packers must agree on its bytes.
fn parse_ipv4_addr(s: &str) -> Option<u32> {
    let s = s.trim().trim_matches('"');
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        bytes[i] = p.parse::<u8>().ok()?;
    }
    Some(u32::from_be_bytes(bytes))
}

/// Parse a colon-separated MAC address default ("02:00:00:00:00:01") →
/// its 48-bit big-endian value. Same rule as parse_ipv4_addr.
fn parse_mac_addr(s: &str) -> Option<u64> {
    let s = s.trim().trim_matches('"');
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut v: u64 = 0;
    for p in &parts {
        v = (v << 8) | u64::from(u8::from_str_radix(p, 16).ok()?);
    }
    Some(v)
}

/// Parse an integer from a string (supports decimal, 0x hex, 0b binary).
pub(super) fn parse_int_value(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = s.strip_prefix("0b") {
        u64::from_str_radix(bin, 2).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// Pack a single field value into a byte buffer at the correct bit offset.
/// Network order: MSB-first within each byte.
/// Decode a hex string (tshark PDML `value` style, big-endian byte
/// order) into bytes; returns None on any non-hex character or an odd
/// length.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

pub fn pack_field(buf: &mut [u8], field: &FieldDef, value: u64) {
    // Text-template bytes (ir-def-quality batch 7): the text-claim
    // defs carry each field's template bytes (hex) — write them
    // verbatim, byte-aligned. This runs before every other path so a
    // text claim's tokens always win over the numeric value.
    if let Some(hex) = &field.text_value {
        if field.offset_bits % 8 == 0 && field.size_bits % 8 == 0 {
            let start_byte = (field.offset_bits / 8) as usize;
            let num_bytes = (field.size_bits / 8) as usize;
            if start_byte + num_bytes <= buf.len() {
                if let Some(bytes) = decode_hex(hex) {
                    if bytes.len() == num_bytes {
                        buf[start_byte..start_byte + num_bytes]
                            .copy_from_slice(&bytes);
                        return;
                    }
                }
            }
        }
    }
    let offset = field.offset_bits as usize;
    let size = field.size_bits as usize;

    if size == 0 || offset + size > buf.len() * 8 {
        return;
    }

    // Special handling for IPv6 addresses (128 bits)
    if field.field_type == FieldType::Ipv6Addr && size == 128 {
        pack_ipv6_addr(buf, offset, field);
        return;
    }

    // Special handling for MAC addresses (48 bits)
    if field.field_type == FieldType::MacAddr && size == 48 {
        let bytes = value.to_be_bytes();
        let start_byte = offset / 8;
        // MAC is in the lower 6 bytes of u64
        buf[start_byte..start_byte + 6].copy_from_slice(&bytes[2..8]);
        return;
    }

    // Byte-aligned fast path
    if offset % 8 == 0 && size % 8 == 0 {
        let start_byte = offset / 8;
        let num_bytes = size / 8;
        if num_bytes <= 8 {
            // Endian::Little: the semantic value is little-endian on the
            // wire (SocketCAN can_id — the scapy class emits
            // LEIntField). Na/Big keep network order: preserve-mode
            // re-packs raw wire bits through a Na FieldDef, so it is
            // unaffected either way.
            let le = field.endian == crate::ir::Endian::Little;
            let enc = if le {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            };
            let src_start = if le { 0 } else { 8 - num_bytes };
            buf[start_byte..start_byte + num_bytes]
                .copy_from_slice(&enc[src_start..src_start + num_bytes]);
        } else {
            // Large field (>64 bits): zero-fill, write low 8 bytes at the end
            let end = start_byte + num_bytes;
            let buf_len = buf.len();
            let clamped_end = end.min(buf_len);
            for i in start_byte..clamped_end {
                buf[i] = 0;
            }
            let be_bytes = value.to_be_bytes();
            let write_start = end.saturating_sub(8);
            if write_start < clamped_end {
                let copy_len = clamped_end - write_start;
                let src_start = 8 - copy_len;
                buf[write_start..clamped_end]
                    .copy_from_slice(&be_bytes[src_start..src_start + copy_len]);
            }
        }
        return;
    }

    // Bitfield path: pack MSB-first. Guard shifts >= 64 (fields wider than
    // a u64, e.g. libpcap pad arrays): their high bits are always zero since
    // the value itself is only 64 bits wide.
    for i in 0..size {
        let shift = size - 1 - i;
        let bit_val = if shift < 64 { (value >> shift) & 1 } else { 0 };
        let target_bit = offset + i;
        let byte_idx = target_bit / 8;
        let bit_in_byte = 7 - (target_bit % 8); // MSB-first
        if bit_val == 1 {
            buf[byte_idx] |= 1 << bit_in_byte;
        }
    }
}

/// Pack an IPv6 address into the buffer. Uses fd00::1 for src, fd00::2 for dst.
pub(super) fn pack_ipv6_addr(buf: &mut [u8], offset: usize, field: &FieldDef) {
    let start_byte = offset / 8;
    let name_lower = field.name.to_lowercase();
    let addr: [u8; 16] = if name_lower.contains("src") || name_lower.contains("source") {
        // fd00::1
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    } else {
        // fd00::2
        [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    };
    buf[start_byte..start_byte + 16].copy_from_slice(&addr);
}

/// Fixup IPv4 total_length and header checksum after all layers are serialized.
pub(super) fn fixup_ipv4(packet: &mut [u8], stack: &[StackLayer]) {
    let mut ipv4_offset: Option<usize> = None;
    let mut byte_offset = 0usize;

    for layer in stack {
        if layer.proto_name == "IPv4" {
            ipv4_offset = Some(byte_offset);
        }
        byte_offset += (layer.proto_def.min_header_bits as usize + 7) / 8;
    }

    if let Some(off) = ipv4_offset {
        // Ensure version=4 in upper nibble and IHL=5 in lower nibble of byte 0.
        // When IR comes from tshark, these sub-byte fields are byte-aligned
        // and would otherwise produce invalid headers (version=0 or version=5).
        packet[off] = 0x45;

        let total_len = (packet.len() - off) as u16;
        // total_length is at offset 16 bits (2 bytes) from IPv4 header start
        packet[off + 2] = (total_len >> 8) as u8;
        packet[off + 3] = (total_len & 0xFF) as u8;

        // Zero checksum field first (at offset 80 bits = 10 bytes)
        packet[off + 10] = 0;
        packet[off + 11] = 0;

        // Compute and set checksum over 20-byte IPv4 header
        let cksum = ipv4_checksum(&packet[off..off + 20]);
        packet[off + 10] = (cksum >> 8) as u8;
        packet[off + 11] = (cksum & 0xFF) as u8;
    }
}

/// IPv4 header checksum (RFC 791): ones-complement sum of 16-bit words.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for i in (0..header.len()).step_by(2) {
        let word = if i + 1 < header.len() {
            ((header[i] as u32) << 8) | (header[i + 1] as u32)
        } else {
            (header[i] as u32) << 8
        };
        sum += word;
    }
    // Fold carry
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Fixup IPv6 payload_length after all layers are serialized.
pub(super) fn fixup_ipv6(packet: &mut [u8], stack: &[StackLayer]) {
    let mut ipv6_offset: Option<usize> = None;
    let mut byte_offset = 0usize;

    for layer in stack {
        if layer.proto_name == "IPv6" {
            ipv6_offset = Some(byte_offset);
        }
        byte_offset += (layer.proto_def.min_header_bits as usize + 7) / 8;
    }

    if let Some(off) = ipv6_offset {
        // payload_length = packet_len - ipv6_offset - 40 (IPv6 header is 40 bytes)
        let payload_len = (packet.len() - off - 40) as u16;
        // payload_length is at offset 32 bits (4 bytes) from IPv6 header start
        packet[off + 4] = (payload_len >> 8) as u8;
        packet[off + 5] = (payload_len & 0xFF) as u8;

        // Ensure a valid IPv6 first-word. When IR comes from tshark PDML the
        // sub-byte fields (version=4b, tclass=8b, flow_label=20b) are flattened
        // into byte-aligned fields, so byte 0 ends up holding version in the
        // lower nibble (invalid header). Force the four header bytes to encode
        // version=6 with traffic_class=0 and flow_label=0 — round-trip still
        // succeeds because the output path applies the same fixup.
        packet[off] = 0x60;
        packet[off + 1] = 0x00;
        packet[off + 2] = 0x00;
        packet[off + 3] = 0x00;
    }
}

/// Fixup UDP length field after all layers are serialized.
pub(super) fn fixup_udp_length(packet: &mut [u8], stack: &[StackLayer]) {
    let mut udp_offset: Option<usize> = None;
    let mut byte_offset = 0usize;

    for layer in stack {
        if layer.proto_name == "UDP" {
            udp_offset = Some(byte_offset);
        }
        byte_offset += (layer.proto_def.min_header_bits as usize + 7) / 8;
    }

    if let Some(off) = udp_offset {
        // UDP length = packet_len - udp_offset (includes UDP header + payload)
        let udp_len = (packet.len() - off) as u16;
        // length field is at offset 32 bits (4 bytes) from UDP header start
        packet[off + 4] = (udp_len >> 8) as u8;
        packet[off + 5] = (udp_len & 0xFF) as u8;
    }
}

/// Fixup 802.3 Ethernet length field (bytes 12-13 = payload length).
pub(super) fn fixup_802_3_length(packet: &mut [u8], stack: &[StackLayer]) {
    if stack.is_empty() || stack[0].proto_name != "Ethernet_802_3" {
        return;
    }
    if packet.len() > 14 {
        let payload_len = (packet.len() - 14) as u16;
        packet[12] = (payload_len >> 8) as u8;
        packet[13] = (payload_len & 0xFF) as u8;
    }
}

/// PCAP global header: magic, version 2.4, snaplen 65535, parameterized linktype.
pub(super) fn pcap_global_header(link_type: u32) -> [u8; 24] {
    let mut hdr = [0u8; 24];
    // Magic number (little-endian PCAP)
    hdr[0..4].copy_from_slice(&0xA1B2C3D4u32.to_le_bytes());
    // Version 2.4
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
    // thiszone, sigfigs = 0
    // snaplen = 65535
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes());
    // linktype
    hdr[20..24].copy_from_slice(&link_type.to_le_bytes());
    hdr
}

/// PCAP record header: timestamp=0, captured_len=original_len=packet_len.
pub(super) fn pcap_record_header(packet_len: u32) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    // ts_sec, ts_usec = 0
    // incl_len
    hdr[8..12].copy_from_slice(&packet_len.to_le_bytes());
    // orig_len
    hdr[12..16].copy_from_slice(&packet_len.to_le_bytes());
    hdr
}

pub fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", i * 16));
        for (j, byte) in chunk.iter().enumerate() {
            out.push_str(&format!("{:02x} ", byte));
            if j == 7 {
                out.push(' ');
            }
        }
        // Pad if short line
        if chunk.len() < 16 {
            let pad = (16 - chunk.len()) * 3 + if chunk.len() <= 8 { 1 } else { 0 };
            for _ in 0..pad {
                out.push(' ');
            }
        }
        out.push(' ');
        for byte in chunk {
            if byte.is_ascii_graphic() || *byte == b' ' {
                out.push(*byte as char);
            } else {
                out.push('.');
            }
        }
        out.push('\n');
    }
    out
}
