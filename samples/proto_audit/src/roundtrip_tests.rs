//! Roundtrip tests: source → IR → reverse lookup confirms consistency.
//!
//! Each test verifies:
//! 1. Forward: extractor produces correct IR field properties
//! 2. Reverse: TOML reverse lookup confirms the original mapping is consistent

use crate::extractors::{etherparse, kernel, libpcap, omi, scapy, tshark};
use crate::ir::{Endian, FieldDef, FieldType};
use crate::test_data::*;
use crate::type_mapping;

/// Assert a field exists with the expected properties.
fn assert_field(
    fields: &[FieldDef],
    name: &str,
    offset: u32,
    size: u32,
    ft: FieldType,
    endian: Endian,
) {
    let field = fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("field '{}' not found", name));
    assert_eq!(field.offset_bits, offset, "{}: offset", name);
    assert_eq!(field.size_bits, size, "{}: size", name);
    assert_eq!(field.field_type, ft, "{}: field_type", name);
    assert_eq!(field.endian, endian, "{}: endian", name);
}

// ── Kernel roundtrip tests ──

#[test]
fn roundtrip_kernel_ipv4() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_IPHDR, "iphdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 11);
    assert_field(&fields, "version", 0, 4, FieldType::Uint, Endian::Na);
    assert_field(&fields, "ihl", 4, 4, FieldType::Uint, Endian::Na);
    assert_field(&fields, "tos", 8, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "tot_len", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "id", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "frag_off", 48, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "ttl", 64, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "protocol", 72, 8, FieldType::Enum, Endian::Na);
    assert_field(&fields, "check", 80, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "saddr", 96, 32, FieldType::Ipv4Addr, Endian::Big);
    assert_field(&fields, "daddr", 128, 32, FieldType::Ipv4Addr, Endian::Big);

    // Reverse: protocol is in Enum overrides, __be32 matches (32, Big)
    assert!(mappings
        .field_names_for_type(&FieldType::Enum)
        .contains(&"protocol"));
    assert!(mappings.c_types_for(32, &Endian::Big).contains(&"__be32"));
}

#[test]
fn roundtrip_kernel_ethernet() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_ETHHDR, "ethhdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 3);
    assert_field(&fields, "h_dest", 0, 48, FieldType::MacAddr, Endian::Big);
    assert_field(&fields, "h_source", 48, 48, FieldType::MacAddr, Endian::Big);
    assert_field(&fields, "h_proto", 96, 16, FieldType::Enum, Endian::Big);

    assert!(mappings
        .field_names_for_type(&FieldType::Enum)
        .contains(&"h_proto"));
    assert!(mappings.c_types_for(16, &Endian::Big).contains(&"__be16"));
}

#[test]
fn roundtrip_kernel_udp() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_UDPHDR, "udphdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 4);
    assert_field(&fields, "source", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "dest", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "len", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "check", 48, 16, FieldType::Uint, Endian::Big);

    // Total: 64 bits = 8 bytes
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 64);
}

#[test]
fn roundtrip_kernel_tcp() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_TCPHDR, "tcphdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    // source, dest, seq, ack_seq, doff, res1, cwr..fin (8 flags), window, check, urg_ptr
    assert!(
        fields.len() >= 13,
        "TCP should have ≥13 fields, got {}",
        fields.len()
    );
    assert_field(&fields, "source", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "dest", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "seq", 32, 32, FieldType::Uint, Endian::Big);
    assert_field(&fields, "ack_seq", 64, 32, FieldType::Uint, Endian::Big);
    assert_field(&fields, "doff", 96, 4, FieldType::Uint, Endian::Na);
    assert_field(&fields, "window", 112, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "check", 128, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "urg_ptr", 144, 16, FieldType::Uint, Endian::Big);

    // Total: 160 bits = 20 bytes (TCP minimum header)
    // Bitfield region: doff:4 + res1:4 + 8 flag bits = 16 bits
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 160);
}

#[test]
fn roundtrip_kernel_arp() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_ARPHDR, "arphdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 5);
    assert_field(&fields, "ar_hrd", 0, 16, FieldType::Enum, Endian::Big);
    assert_field(&fields, "ar_pro", 16, 16, FieldType::Enum, Endian::Big);
    assert_field(&fields, "ar_hln", 32, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "ar_pln", 40, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "ar_op", 48, 16, FieldType::Enum, Endian::Big);

    // Reverse: all three Enum fields in overrides
    let enum_names = mappings.field_names_for_type(&FieldType::Enum);
    assert!(enum_names.contains(&"ar_hrd"));
    assert!(enum_names.contains(&"ar_pro"));
    assert!(enum_names.contains(&"ar_op"));
}

#[test]
fn roundtrip_kernel_vlan() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_VLANHDR, "vlan_hdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 2);
    assert_field(&fields, "h_vlan_TCI", 0, 16, FieldType::Flags, Endian::Big);
    assert_field(
        &fields,
        "h_vlan_encapsulated_proto",
        16,
        16,
        FieldType::Enum,
        Endian::Big,
    );

    assert!(mappings
        .field_names_for_type(&FieldType::Flags)
        .contains(&"h_vlan_TCI"));
    assert!(mappings
        .field_names_for_type(&FieldType::Enum)
        .contains(&"h_vlan_encapsulated_proto"));
}

#[test]
fn roundtrip_kernel_icmp() {
    let mappings = type_mapping::load_kernel_mappings(None).unwrap();
    let ks = kernel::parse_kernel_struct(KERNEL_ICMPHDR, "icmphdr")
        .unwrap()
        .unwrap();
    let fields = kernel::to_field_defs_with(&ks, &mappings);

    assert_eq!(fields.len(), 5);
    assert_field(&fields, "type", 0, 8, FieldType::Enum, Endian::Na);
    assert_field(&fields, "code", 8, 8, FieldType::Enum, Endian::Na);
    assert_field(&fields, "checksum", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "id", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "sequence", 48, 16, FieldType::Uint, Endian::Big);

    let enum_names = mappings.field_names_for_type(&FieldType::Enum);
    assert!(enum_names.contains(&"type"));
    assert!(enum_names.contains(&"code"));
}

// ── Scapy roundtrip tests ──

#[test]
fn roundtrip_scapy_ipv4() {
    let mappings = type_mapping::load_scapy_mappings(None).unwrap();
    let sp = scapy::parse_scapy_json(SCAPY_IP_JSON).unwrap();
    let proto = scapy::to_protocol_def_with(&sp, &mappings);

    assert_eq!(proto.fields.len(), 12);
    assert_eq!(proto.min_header_bits, 160);
    assert_field(&proto.fields, "version", 0, 4, FieldType::Uint, Endian::Na);
    assert_field(&proto.fields, "ihl", 4, 4, FieldType::Uint, Endian::Na);
    assert_field(&proto.fields, "tos", 8, 8, FieldType::Uint, Endian::Na);
    assert_field(&proto.fields, "len", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "flags", 48, 3, FieldType::Flags, Endian::Na);
    assert_field(&proto.fields, "proto", 72, 8, FieldType::Enum, Endian::Na);
    assert_field(
        &proto.fields,
        "src",
        96,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "dst",
        128,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );

    // Reverse: ByteEnumField → Enum, SourceIPField → Ipv4Addr
    assert!(mappings
        .classes_for_type(&FieldType::Enum)
        .contains(&"ByteEnumField"));
    assert!(mappings
        .classes_for_type(&FieldType::Ipv4Addr)
        .contains(&"SourceIPField"));
}

#[test]
fn roundtrip_scapy_tcp() {
    let mappings = type_mapping::load_scapy_mappings(None).unwrap();
    let sp = scapy::parse_scapy_json(SCAPY_TCP_JSON).unwrap();
    let proto = scapy::to_protocol_def_with(&sp, &mappings);

    assert_eq!(proto.fields.len(), 10);
    assert_eq!(proto.min_header_bits, 160);
    assert_field(&proto.fields, "sport", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "dport", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "seq", 32, 32, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "ack", 64, 32, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "dataofs", 96, 4, FieldType::Uint, Endian::Na);
    assert_field(
        &proto.fields,
        "reserved",
        100,
        3,
        FieldType::Pad,
        Endian::Na,
    );
    assert_field(
        &proto.fields,
        "flags",
        103,
        9,
        FieldType::Flags,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "window",
        112,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "chksum",
        128,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "urgptr",
        144,
        16,
        FieldType::Uint,
        Endian::Big,
    );
}

#[test]
fn roundtrip_scapy_udp() {
    let mappings = type_mapping::load_scapy_mappings(None).unwrap();
    let sp = scapy::parse_scapy_json(SCAPY_UDP_JSON).unwrap();
    let proto = scapy::to_protocol_def_with(&sp, &mappings);

    assert_eq!(proto.fields.len(), 4);
    assert_eq!(proto.min_header_bits, 64);
    assert_field(&proto.fields, "sport", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "dport", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(&proto.fields, "len", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &proto.fields,
        "chksum",
        48,
        16,
        FieldType::Uint,
        Endian::Big,
    );
}

#[test]
fn roundtrip_scapy_ethernet() {
    let mappings = type_mapping::load_scapy_mappings(None).unwrap();
    let sp = scapy::parse_scapy_json(SCAPY_ETHER_JSON).unwrap();
    let proto = scapy::to_protocol_def_with(&sp, &mappings);

    assert_eq!(proto.fields.len(), 3);
    assert_eq!(proto.min_header_bits, 112);
    assert_field(&proto.fields, "dst", 0, 48, FieldType::MacAddr, Endian::Big);
    assert_field(
        &proto.fields,
        "src",
        48,
        48,
        FieldType::MacAddr,
        Endian::Big,
    );
    assert_field(&proto.fields, "type", 96, 16, FieldType::Enum, Endian::Big);

    assert!(mappings
        .classes_for_type(&FieldType::MacAddr)
        .contains(&"DestMACField"));
    assert!(mappings
        .classes_for_type(&FieldType::Enum)
        .contains(&"XShortEnumField"));
}

// ── tshark roundtrip tests ──

#[test]
fn roundtrip_tshark_ipv4() {
    let mappings = type_mapping::load_tshark_mappings(None).unwrap();
    let packets = tshark::parse_pdml(TSHARK_ETH_IP_PDML).unwrap();
    let ip = tshark::extract_protocol_from_pdml(&packets, "ip").unwrap();
    let proto = tshark::to_protocol_def_with(&ip, &mappings);

    assert_eq!(proto.min_header_bits, 160);
    assert_field(
        &proto.fields,
        "ip.proto",
        72,
        8,
        FieldType::Enum,
        Endian::Na,
    );
    assert_field(
        &proto.fields,
        "ip.src",
        96,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "ip.dst",
        128,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "ip.flags",
        48,
        8,
        FieldType::Flags,
        Endian::Na,
    );

    // Reverse: tshark rules can produce these types at these bit widths
    assert!(mappings.matches_for(&FieldType::Enum, 8));
    assert!(mappings.matches_for(&FieldType::Ipv4Addr, 32));
    assert!(mappings.matches_for(&FieldType::Flags, 8));
}

#[test]
fn roundtrip_tshark_ethernet() {
    let mappings = type_mapping::load_tshark_mappings(None).unwrap();
    let packets = tshark::parse_pdml(TSHARK_ETH_IP_PDML).unwrap();
    let eth = tshark::extract_protocol_from_pdml(&packets, "eth").unwrap();
    let proto = tshark::to_protocol_def_with(&eth, &mappings);

    assert_eq!(proto.min_header_bits, 112);
    assert_field(
        &proto.fields,
        "eth.dst",
        0,
        48,
        FieldType::MacAddr,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "eth.src",
        48,
        48,
        FieldType::MacAddr,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "eth.type",
        96,
        16,
        FieldType::Enum,
        Endian::Big,
    );

    assert!(mappings.matches_for(&FieldType::MacAddr, 48));
    assert!(mappings.matches_for(&FieldType::Enum, 16));
}

#[test]
fn roundtrip_tshark_udp() {
    let mappings = type_mapping::load_tshark_mappings(None).unwrap();
    let packets = tshark::parse_pdml(TSHARK_UDP_PDML).unwrap();
    let udp = tshark::extract_protocol_from_pdml(&packets, "udp").unwrap();
    let proto = tshark::to_protocol_def_with(&udp, &mappings);

    assert_eq!(proto.min_header_bits, 64);
    // payload and checksum.status should be filtered out
    assert_eq!(proto.fields.len(), 4);
    assert_field(
        &proto.fields,
        "udp.srcport",
        0,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "udp.dstport",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "udp.length",
        32,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &proto.fields,
        "udp.checksum",
        48,
        16,
        FieldType::Uint,
        Endian::Big,
    );

    assert!(mappings.matches_for(&FieldType::Uint, 16));
}

// ── Etherparse roundtrip tests ──

#[test]
fn roundtrip_etherparse_ethernet() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_ETHERNET2_HEADER, "Ethernet2Header")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 3);
    assert_field(&fields, "source", 0, 48, FieldType::MacAddr, Endian::Big);
    assert_field(
        &fields,
        "destination",
        48,
        48,
        FieldType::MacAddr,
        Endian::Big,
    );
    assert_field(&fields, "ether_type", 96, 16, FieldType::Enum, Endian::Big);

    // Total: 112 bits = 14 bytes
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 112);
}

#[test]
fn roundtrip_etherparse_udp() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_UDP_HEADER, "UdpHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 4);
    assert_field(&fields, "source_port", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "destination_port",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "length", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "checksum", 48, 16, FieldType::Uint, Endian::Big);

    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 64);
}

#[test]
fn roundtrip_etherparse_ipv4() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_IPV4_HEADER, "Ipv4Header")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    // dscp(6)+ecn(2)+total_len(16)+identification(16)+dont_fragment(1)+more_fragments(1)
    // +fragment_offset(13)+time_to_live(8)+protocol(8)+header_checksum(16)+source(32)+destination(32)
    // = 12 fields (options skipped)
    assert_eq!(fields.len(), 12);

    // dscp starts at offset 8 (version:4 + ihl:4 implicit)
    assert_field(&fields, "dscp", 8, 6, FieldType::Uint, Endian::Na);
    assert_field(&fields, "ecn", 14, 2, FieldType::Uint, Endian::Na);
    assert_field(&fields, "total_len", 16, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "identification",
        32,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    // After identification: +1 reserved bit gap
    assert_field(&fields, "dont_fragment", 49, 1, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "more_fragments",
        50,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(
        &fields,
        "fragment_offset",
        51,
        13,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "time_to_live", 64, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "protocol", 72, 8, FieldType::Enum, Endian::Na);
    assert_field(
        &fields,
        "header_checksum",
        80,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "source", 96, 32, FieldType::Ipv4Addr, Endian::Big);
    assert_field(
        &fields,
        "destination",
        128,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
}

#[test]
fn roundtrip_etherparse_tcp() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_TCP_HEADER, "TcpHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    // source_port, destination_port, sequence_number, acknowledgment_number,
    // ns, fin, syn, rst, psh, ack, urg, ece, cwr, window_size, checksum, urgent_pointer
    // = 16 fields (options skipped)
    assert_eq!(fields.len(), 16);

    assert_field(&fields, "source_port", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "destination_port",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &fields,
        "sequence_number",
        32,
        32,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &fields,
        "acknowledgment_number",
        64,
        32,
        FieldType::Uint,
        Endian::Big,
    );

    // TCP flags at explicit wire positions
    assert_field(&fields, "ns", 103, 1, FieldType::Flags, Endian::Na);
    assert_field(&fields, "cwr", 104, 1, FieldType::Flags, Endian::Na);
    assert_field(&fields, "ece", 105, 1, FieldType::Flags, Endian::Na);
    assert_field(&fields, "fin", 111, 1, FieldType::Flags, Endian::Na);

    assert_field(
        &fields,
        "window_size",
        112,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "checksum", 128, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "urgent_pointer",
        144,
        16,
        FieldType::Uint,
        Endian::Big,
    );

    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 160);
}

#[test]
fn roundtrip_etherparse_ipv6() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_IPV6_HEADER, "Ipv6Header")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    // traffic_class(8)+flow_label(20)+payload_length(16)+next_header(8)+hop_limit(8)
    // +source(128)+destination(128) = 7 fields
    assert_eq!(fields.len(), 7);

    // Starts at offset 4 (version:4 implicit)
    assert_field(&fields, "traffic_class", 4, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "flow_label", 12, 20, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "payload_length",
        32,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "next_header", 48, 8, FieldType::Enum, Endian::Na);
    assert_field(&fields, "hop_limit", 56, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "source", 64, 128, FieldType::Ipv6Addr, Endian::Big);
    assert_field(
        &fields,
        "destination",
        192,
        128,
        FieldType::Ipv6Addr,
        Endian::Big,
    );

    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 320); // 40 bytes
}

// ── libpcap gencode roundtrip tests ──

#[test]
fn roundtrip_libpcap_ipv4_gencode() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let def = libpcap::extract_from_gencode("IPv4", "IPv4", &mappings)
        .unwrap()
        .unwrap();

    assert_eq!(def.fields.len(), 4);
    assert_field(&def.fields, "protocol", 72, 8, FieldType::Enum, Endian::Na);
    assert_field(
        &def.fields,
        "frag_off",
        48,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &def.fields,
        "src_addr",
        96,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
    assert_field(
        &def.fields,
        "dst_addr",
        128,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );

    // Source info
    let info = def.sources.get("libpcap").unwrap();
    assert!(info.present);
    assert_eq!(info.field_count, 4);
}

#[test]
fn roundtrip_libpcap_udp_gencode() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let def = libpcap::extract_from_gencode("UDP", "UDP", &mappings)
        .unwrap()
        .unwrap();

    assert_eq!(def.fields.len(), 2);
    assert_field(&def.fields, "src_port", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &def.fields,
        "dst_port",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );

    let total = def
        .fields
        .last()
        .map(|f| f.offset_bits + f.size_bits)
        .unwrap();
    assert_eq!(total, 32);
}

#[test]
fn roundtrip_libpcap_tcp_gencode() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let def = libpcap::extract_from_gencode("TCP", "TCP", &mappings)
        .unwrap()
        .unwrap();

    assert_eq!(def.fields.len(), 2);
    assert_field(&def.fields, "src_port", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &def.fields,
        "dst_port",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
}

#[test]
fn roundtrip_libpcap_ipv6_gencode() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let def = libpcap::extract_from_gencode("IPv6", "IPv6", &mappings)
        .unwrap()
        .unwrap();

    assert_eq!(def.fields.len(), 3);
    assert_field(
        &def.fields,
        "next_header",
        48,
        8,
        FieldType::Enum,
        Endian::Na,
    );
    assert_field(
        &def.fields,
        "src_addr",
        64,
        128,
        FieldType::Ipv6Addr,
        Endian::Big,
    );
    assert_field(
        &def.fields,
        "dst_addr",
        192,
        128,
        FieldType::Ipv6Addr,
        Endian::Big,
    );

    let total = def
        .fields
        .last()
        .map(|f| f.offset_bits + f.size_bits)
        .unwrap();
    assert_eq!(total, 320); // 40 bytes
}

#[test]
fn roundtrip_libpcap_arp_gencode() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let def = libpcap::extract_from_gencode("ARP", "ARP", &mappings)
        .unwrap()
        .unwrap();

    assert_eq!(def.fields.len(), 2);
    assert_field(
        &def.fields,
        "src_addr",
        112,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
    assert_field(
        &def.fields,
        "dst_addr",
        192,
        32,
        FieldType::Ipv4Addr,
        Endian::Big,
    );
}

// ── libpcap struct roundtrip tests ──

#[test]
fn roundtrip_libpcap_sll_struct() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let ls = libpcap::parse_libpcap_struct(LIBPCAP_SLL_HEADER, "sll_header")
        .unwrap()
        .unwrap();
    let fields = libpcap::struct_to_field_defs(&ls, &mappings);

    assert_eq!(fields.len(), 5);
    assert_field(&fields, "sll_pkttype", 0, 16, FieldType::Enum, Endian::Big);
    assert_field(&fields, "sll_hatype", 16, 16, FieldType::Enum, Endian::Big);
    assert_field(&fields, "sll_halen", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "sll_addr", 48, 64, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "sll_protocol",
        112,
        16,
        FieldType::Enum,
        Endian::Big,
    );

    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 128); // 16 bytes
}

#[test]
fn roundtrip_libpcap_vlan_struct() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let ls = libpcap::parse_libpcap_struct(LIBPCAP_VLAN_TAG, "vlan_tag")
        .unwrap()
        .unwrap();
    let fields = libpcap::struct_to_field_defs(&ls, &mappings);

    assert_eq!(fields.len(), 2);
    assert_field(&fields, "vlan_tci", 0, 16, FieldType::Flags, Endian::Big);
    assert_field(&fields, "vlan_tpid", 16, 16, FieldType::Enum, Endian::Big);

    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 32); // 4 bytes
}

// ── Etherparse overlay roundtrip tests ──

#[test]
fn roundtrip_etherparse_overlay_gre() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_GRE_HEADER, "GreHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 7);
    assert_field(
        &fields,
        "checksum_present",
        0,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(&fields, "reserved0", 1, 1, FieldType::Flags, Endian::Na);
    assert_field(&fields, "key_present", 2, 1, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "sequence_present",
        3,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(&fields, "reserved1", 4, 9, FieldType::Flags, Endian::Big);
    assert_field(&fields, "version", 13, 3, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "protocol_type",
        16,
        16,
        FieldType::Enum,
        Endian::Big,
    );
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 32); // 4 bytes
}

#[test]
fn roundtrip_etherparse_overlay_sctp() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_SCTP_HEADER, "SctpHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 4);
    assert_field(&fields, "source_port", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(
        &fields,
        "destination_port",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &fields,
        "verification_tag",
        32,
        32,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(&fields, "checksum", 64, 32, FieldType::Uint, Endian::Big);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 96); // 12 bytes
}

#[test]
fn roundtrip_etherparse_overlay_esp() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_ESP_HEADER, "EspHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 2);
    assert_field(&fields, "spi", 0, 32, FieldType::Uint, Endian::Big);
    assert_field(&fields, "seq_number", 32, 32, FieldType::Uint, Endian::Big);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 64); // 8 bytes
}

#[test]
fn roundtrip_etherparse_overlay_ah() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_AH_HEADER, "AhHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 5);
    assert_field(&fields, "next_header", 0, 8, FieldType::Enum, Endian::Na);
    assert_field(&fields, "payload_len", 8, 8, FieldType::Uint, Endian::Na);
    assert_field(&fields, "reserved", 16, 16, FieldType::Flags, Endian::Big);
    assert_field(&fields, "spi", 32, 32, FieldType::Uint, Endian::Big);
    assert_field(&fields, "seq_number", 64, 32, FieldType::Uint, Endian::Big);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 96); // 12 bytes
}

#[test]
fn roundtrip_etherparse_overlay_dns() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_DNS_HEADER, "DnsHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 6);
    assert_field(&fields, "id", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "flags", 16, 16, FieldType::Flags, Endian::Big);
    assert_field(&fields, "qd_count", 32, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "ar_count", 80, 16, FieldType::Uint, Endian::Big);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 96); // 12 bytes
}

#[test]
fn roundtrip_etherparse_overlay_vxlan() {
    let mappings = type_mapping::load_etherparse_mappings(None).unwrap();
    let es = etherparse::parse_etherparse_struct(ETHERPARSE_VXLAN_HEADER, "VxlanHeader")
        .unwrap()
        .unwrap();
    let fields = etherparse::to_field_defs_with(&es, &mappings);

    assert_eq!(fields.len(), 6);
    assert_field(
        &fields,
        "reserved_flags0",
        0,
        4,
        FieldType::Flags,
        Endian::Na,
    );
    assert_field(&fields, "vni_valid", 4, 1, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "reserved_flags1",
        5,
        3,
        FieldType::Flags,
        Endian::Na,
    );
    assert_field(&fields, "reserved1", 8, 24, FieldType::Flags, Endian::Big);
    assert_field(&fields, "vni", 32, 24, FieldType::Uint, Endian::Big);
    assert_field(&fields, "reserved2", 56, 8, FieldType::Flags, Endian::Na);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 64); // 8 bytes
}

// ── libpcap overlay roundtrip tests ──

#[test]
fn roundtrip_libpcap_overlay_gre() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let ls = libpcap::parse_libpcap_struct(LIBPCAP_GRE_HEADER, "gre_header")
        .unwrap()
        .unwrap();
    let fields = libpcap::struct_to_field_defs(&ls, &mappings);

    assert_eq!(fields.len(), 7);
    assert_field(
        &fields,
        "gre_checksum_present",
        0,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(&fields, "gre_reserved0", 1, 1, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "gre_key_present",
        2,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(
        &fields,
        "gre_sequence_present",
        3,
        1,
        FieldType::Uint,
        Endian::Na,
    );
    assert_field(&fields, "gre_reserved1", 4, 9, FieldType::Uint, Endian::Na);
    assert_field(&fields, "gre_version", 13, 3, FieldType::Uint, Endian::Na);
    assert_field(
        &fields,
        "gre_protocol_type",
        16,
        16,
        FieldType::Enum,
        Endian::Big,
    );
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 32); // 4 bytes
}

#[test]
fn roundtrip_libpcap_overlay_esp() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let ls = libpcap::parse_libpcap_struct(LIBPCAP_ESP_HEADER, "esp_header")
        .unwrap()
        .unwrap();
    let fields = libpcap::struct_to_field_defs(&ls, &mappings);

    assert_eq!(fields.len(), 2);
    assert_field(&fields, "esp_spi", 0, 32, FieldType::Uint, Endian::Big);
    assert_field(&fields, "esp_seq", 32, 32, FieldType::Uint, Endian::Big);
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 64); // 8 bytes
}

#[test]
fn roundtrip_libpcap_overlay_dns() {
    let mappings = type_mapping::load_libpcap_mappings(None).unwrap();
    let ls = libpcap::parse_libpcap_struct(LIBPCAP_DNS_HEADER, "dns_header")
        .unwrap()
        .unwrap();
    let fields = libpcap::struct_to_field_defs(&ls, &mappings);

    assert_eq!(fields.len(), 6);
    assert_field(&fields, "dns_id", 0, 16, FieldType::Uint, Endian::Big);
    assert_field(&fields, "dns_flags", 16, 16, FieldType::Flags, Endian::Big);
    assert_field(
        &fields,
        "dns_qd_count",
        32,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &fields,
        "dns_ar_count",
        80,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    let total = fields.last().map(|f| f.offset_bits + f.size_bits).unwrap();
    assert_eq!(total, 96); // 12 bytes
}

// ── PCAP generation unit tests ──
// These test the generator directly without tshark (no #[ignore]).

use crate::generator::pcap;
use crate::ir::ProtocolDef;
use std::collections::BTreeMap;

#[test]
fn pcap_generate_ipv4_valid_checksum() {
    // Synthetic stack: never consult pcap_templates (deterministic under
    // parallel test runs — a real ipv4.pcap template changes the bytes)
    let _guard = crate::generator::pcap::test_util::NoTemplatesGuard::new();
    let protos = BTreeMap::new();
    let target = ProtocolDef::new("IPv4", 160);
    let output = pcap::generate_pcap(&target, &protos).unwrap();

    // IPv4 header starts at byte 14 (after Ethernet)
    let ipv4_hdr = &output.packet_bytes[14..34];
    assert_eq!(
        pcap::ipv4_checksum(ipv4_hdr),
        0,
        "IPv4 checksum should verify to 0"
    );
}

#[test]
fn pcap_generate_tcp_stack_correct() {
    // Point to non-existent dir so test exercises synthetic stack construction
    // (guard restores the value — a leaked set_var races every other test)
    let _guard = crate::generator::pcap::test_util::NoTemplatesGuard::new();
    let mut protos = BTreeMap::new();
    protos.insert(
        "TCP".to_string(),
        ProtocolDef::new("TCP", 160).with_fields(vec![
            FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("seq", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("ack", 64, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("data_offset", 96, 4, FieldType::Uint).with_default_value("5"),
            FieldDef::new("reserved", 100, 3, FieldType::Pad),
            FieldDef::new("flags", 103, 9, FieldType::Flags),
            FieldDef::new("window", 112, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("checksum", 128, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("urgent_ptr", 144, 16, FieldType::Uint).with_endian(Endian::Big),
        ]),
    );
    let target = protos.get("TCP").unwrap().clone();
    let output = pcap::generate_pcap(&target, &protos).unwrap();

    // Ethernet + IPv4 + TCP = 14 + 20 + 20 = 54 bytes
    assert_eq!(output.packet_bytes.len(), 54);
    assert_eq!(output.stack, vec!["Ethernet", "IPv4", "TCP"]);

    // EtherType = 0x0800
    assert_eq!(&output.packet_bytes[12..14], &[0x08, 0x00]);
    // IPv4 protocol = 6 (TCP)
    assert_eq!(output.packet_bytes[23], 6);
}

#[test]
fn pcap_generate_udp_stack_correct() {
    let _guard = crate::generator::pcap::test_util::NoTemplatesGuard::new();
    let mut protos = BTreeMap::new();
    protos.insert(
        "UDP".to_string(),
        ProtocolDef::new("UDP", 64).with_fields(vec![
            FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("length", 32, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("checksum", 48, 16, FieldType::Uint).with_endian(Endian::Big),
        ]),
    );
    let target = protos.get("UDP").unwrap().clone();
    let output = pcap::generate_pcap(&target, &protos).unwrap();

    // Ethernet + IPv4 + UDP = 14 + 20 + 8 = 42 bytes
    assert_eq!(output.packet_bytes.len(), 42);
    // IPv4 protocol = 17 (UDP)
    assert_eq!(output.packet_bytes[23], 17);
}

#[test]
fn pcap_file_starts_with_magic() {
    let _guard = crate::generator::pcap::test_util::NoTemplatesGuard::new();
    let protos = BTreeMap::new();
    let target = ProtocolDef::new("IPv4", 160);
    let output = pcap::generate_pcap(&target, &protos).unwrap();
    // Little-endian PCAP magic: D4 C3 B2 A1
    assert_eq!(&output.pcap_bytes[0..4], &[0xD4, 0xC3, 0xB2, 0xA1]);
}

// ── PCAP round-trip tests (require tshark at runtime) ──

#[test]
#[ignore]
fn pcap_roundtrip_ipv4_tshark() {
    let protos = BTreeMap::new();
    let target = ProtocolDef::new("IPv4", 160);
    let output = pcap::generate_pcap(&target, &protos).unwrap();

    // Write PCAP to temp file
    let tmp = std::env::temp_dir().join("proto-audit-test-ipv4.pcap");
    std::fs::write(&tmp, &output.pcap_bytes).unwrap();

    // Run tshark
    let xml = tshark::run_tshark(&tmp, "tshark", 1).unwrap();
    let packets = tshark::parse_pdml(&xml).unwrap();
    let ip = tshark::extract_protocol_from_pdml(&packets, "ip");
    assert!(
        ip.is_some(),
        "tshark should find IP protocol in generated PCAP"
    );

    let _ = std::fs::remove_file(&tmp);
}

#[test]
#[ignore]
fn pcap_roundtrip_tcp_tshark() {
    let mut protos = BTreeMap::new();
    protos.insert(
        "TCP".to_string(),
        ProtocolDef::new("TCP", 160).with_fields(vec![
            FieldDef::new("src_port", 0, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("dst_port", 16, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("seq", 32, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("ack", 64, 32, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("data_offset", 96, 4, FieldType::Uint).with_default_value("5"),
            FieldDef::new("reserved", 100, 3, FieldType::Pad),
            FieldDef::new("flags", 103, 9, FieldType::Flags),
            FieldDef::new("window", 112, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("checksum", 128, 16, FieldType::Uint).with_endian(Endian::Big),
            FieldDef::new("urgent_ptr", 144, 16, FieldType::Uint).with_endian(Endian::Big),
        ]),
    );
    let target = protos.get("TCP").unwrap().clone();
    let output = pcap::generate_pcap(&target, &protos).unwrap();

    let tmp = std::env::temp_dir().join("proto-audit-test-tcp.pcap");
    std::fs::write(&tmp, &output.pcap_bytes).unwrap();

    let xml = tshark::run_tshark(&tmp, "tshark", 1).unwrap();
    let packets = tshark::parse_pdml(&xml).unwrap();
    let tcp = tshark::extract_protocol_from_pdml(&packets, "tcp");
    assert!(
        tcp.is_some(),
        "tshark should find TCP protocol in generated PCAP"
    );

    let _ = std::fs::remove_file(&tmp);
}

// ── OMI (Open Markets Initiative) roundtrip tests ──

#[test]
fn roundtrip_omi_soupbin_packet_header() {
    let mappings = type_mapping::load_omi_mappings(None).unwrap();
    let def = omi::extract_from_source(
        OMI_SOUPBIN_PACKET_HEADER,
        "SoupBinTCP_PacketHeader",
        "PacketHeaderT",
        "nasdaq/Nasdaq.Common.SoupBinTcp.Ouch.v3.0.h",
        &mappings,
    )
    .unwrap()
    .unwrap();

    assert_eq!(def.fields.len(), 2);
    assert_eq!(def.min_header_bits, 24);
    assert_field(
        &def.fields,
        "PacketLength",
        0,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    // char PacketType → Enum via field_type_overrides
    assert_field(
        &def.fields,
        "PacketType",
        16,
        8,
        FieldType::Enum,
        Endian::Na,
    );
}

#[test]
fn roundtrip_omi_itch_non_cross_trade() {
    let mappings = type_mapping::load_omi_mappings(None).unwrap();
    let def = omi::extract_from_source(
        OMI_ITCH_NON_CROSS_TRADE,
        "ITCH v5 NonCrossTrade",
        "NonCrossTradeMessageT",
        "nasdaq/Nasdaq.Equities.TotalView.Itch.v5.0.h",
        &mappings,
    )
    .unwrap()
    .unwrap();

    assert_eq!(def.fields.len(), 9);
    // 16+16+8+64+8+32+64+32+64 = 304 bits = 38 bytes
    assert_eq!(def.min_header_bits, 304);

    assert_field(
        &def.fields,
        "StockLocate",
        0,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    assert_field(
        &def.fields,
        "TrackingNumber",
        16,
        16,
        FieldType::Uint,
        Endian::Big,
    );
    // OMI's char Timestamp is 1 byte — a known wire/struct divergence
    // (wire format uses 6 bytes). Preserved as a cross-source finding.
    assert_field(&def.fields, "Timestamp", 32, 8, FieldType::Uint, Endian::Na);
    assert_field(
        &def.fields,
        "OrderReferenceNumber",
        40,
        64,
        FieldType::Uint,
        Endian::Big,
    );
    // BuySellIndicator → Enum via field_type_overrides
    assert_field(
        &def.fields,
        "BuySellIndicator",
        104,
        8,
        FieldType::Enum,
        Endian::Na,
    );
    assert_field(&def.fields, "Shares", 112, 32, FieldType::Uint, Endian::Big);
    // char[8] → 64 bits, Na endian (ASCII symbol override)
    assert_field(&def.fields, "Stock", 144, 64, FieldType::Uint, Endian::Na);
    assert_field(&def.fields, "Price", 208, 32, FieldType::Uint, Endian::Big);
    assert_field(
        &def.fields,
        "MatchNumber",
        240,
        64,
        FieldType::Uint,
        Endian::Big,
    );
}

#[test]
fn roundtrip_omi_sbe_message_header() {
    let mappings = type_mapping::load_omi_mappings(None).unwrap();
    let def = omi::extract_from_source(
        OMI_SBE_MESSAGE_HEADER,
        "SBE_MDP3_MessageHeader",
        "MessageHeaderT",
        "cme/Cme.Futures.Mdp3.Sbe.v1.13.h",
        &mappings,
    )
    .unwrap()
    .unwrap();

    assert_eq!(def.fields.len(), 4);
    assert_eq!(def.min_header_bits, 64);
    // CME SBE is little-endian by spec
    assert_field(
        &def.fields,
        "BlockLength",
        0,
        16,
        FieldType::Uint,
        Endian::Little,
    );
    assert_field(
        &def.fields,
        "TemplateId",
        16,
        16,
        FieldType::Uint,
        Endian::Little,
    );
    assert_field(
        &def.fields,
        "SchemaId",
        32,
        16,
        FieldType::Uint,
        Endian::Little,
    );
    assert_field(
        &def.fields,
        "Version",
        48,
        16,
        FieldType::Uint,
        Endian::Little,
    );
}

#[test]
fn roundtrip_omi_name_mapping_lookup() {
    let p = crate::name_mapping::find_by_canonical("ITCH v5 NonCrossTrade").unwrap();
    assert_eq!(p.omi_struct, Some("NonCrossTradeMessageT"));
    assert_eq!(
        p.omi_file,
        Some("nasdaq/Nasdaq.Equities.TotalView.Itch.v5.0.h")
    );

    let p2 = crate::name_mapping::find_by_omi_struct("NonCrossTradeMessageT").unwrap();
    assert_eq!(p2.canonical, "ITCH v5 NonCrossTrade");
}

#[test]
fn roundtrip_omi_eobi_v3_triangle_entries() {
    // Workstream 1: EOBI v3.0 entries with full c-struct + Lua + PCAP triangle.
    // Verify each entry carries omi / tshark / omi_tshark slots so the tshark
    // extractor can descend into the per-message PDML field.
    for (canonical, struct_name, pcap_path, field_name, expected_bytes) in [
        (
            "EOBI_v3_OrderAdd",
            "OrderAddT",
            "Eurex/Eobi.T7.v3.0/OrderAdd.pcap",
            "eurex.derivatives.eobi.t7.v3.0.orderadd",
            40u32,
        ),
        (
            "EOBI_v3_SnapshotOrder",
            "SnapshotOrderT",
            "Eurex/Eobi.T7.v3.0/SnapshotOrder.pcap",
            "eurex.derivatives.eobi.t7.v3.0.snapshotorder",
            24,
        ),
        (
            "EOBI_v3_Heartbeat",
            "HeartbeatT",
            "Eurex/Eobi.T7.v3.0/Heartbeat.pcap",
            "eurex.derivatives.eobi.t7.v3.0.heartbeat",
            8,
        ),
    ] {
        let p = crate::name_mapping::find_by_canonical(canonical).unwrap();
        assert_eq!(p.omi_struct, Some(struct_name));
        assert_eq!(p.omi_file, Some("eurex/Eurex.Derivatives.Eobi.T7.v3.0.h"));
        assert_eq!(p.tshark, Some("eurex.derivatives.eobi.t7.v3.0.lua"));
        assert_eq!(
            p.omi_lua,
            Some("Eurex/Eurex_Derivatives_Eobi_T7_v3_0_Dissector.lua")
        );
        assert_eq!(p.omi_pcap, Some(pcap_path));
        assert_eq!(p.omi_tshark_field, Some(field_name));
        assert_eq!(p.min_header_bytes, expected_bytes);
    }
}

/// SourcePaths filled from the PROTO_AUDIT_* environment (the way clap
/// fills them for the binary); tests that need real defs skip when the
/// sources are absent.
pub(crate) fn env_paths() -> Option<crate::SourcePaths> {
    let var = |k: &str| std::env::var(k).ok().map(std::path::PathBuf::from);
    let paths = crate::SourcePaths {
        proto_defs_dir: var("PROTO_AUDIT_PROTO_DEFS_DIR"),
        kernel_src: var("PROTO_AUDIT_KERNEL_SRC"),
        dpdk_src: var("PROTO_AUDIT_DPDK_SRC"),
dpdk_header: None,
        ndpi_src: var("PROTO_AUDIT_NDPI_SRC"),
        pppd_src: var("PROTO_AUDIT_PPPD_SRC"),
        rdma_src: var("PROTO_AUDIT_RDMA_SRC"),
        scapy_helper: var("PROTO_AUDIT_SCAPY_HELPER"),
        specs_dir: var("PROTO_AUDIT_SPECS_DIR"),
        python: std::env::var("PROTO_AUDIT_PYTHON").unwrap_or_else(|_| "python3".into()),
        tshark_bin: std::env::var("PROTO_AUDIT_TSHARK_BIN").unwrap_or_else(|_| "tshark".into()),
        pcap: var("PROTO_AUDIT_PCAP"),
        etherparse_src: var("PROTO_AUDIT_ETHERPARSE_SRC"),
        libpcap_src: var("PROTO_AUDIT_LIBPCAP_SRC"),
        kaitai_dir: var("PROTO_AUDIT_KAITAI_DIR"),
        suricata_dir: var("PROTO_AUDIT_SURICATA_DIR"),
        omi_cstructs_dir: var("PROTO_AUDIT_OMI_CSTRUCTS_DIR"),
        omi_lua_dir: var("PROTO_AUDIT_OMI_LUA_DIR"),
        omi_pcaps_dir: var("PROTO_AUDIT_OMI_PCAPS_DIR"),
        xtcp2_src: var("PROTO_AUDIT_XTCP2_SRC"),
        xtcp2_pcaps: var("PROTO_AUDIT_XTCP2_PCAPS"),
        xdp2_headers_dir: var("PROTO_AUDIT_XDP2_HEADERS_DIR"),
    };
    (paths.kernel_src.is_some() || paths.proto_defs_dir.is_some()).then_some(paths)
}

/// An iSCSI record whose BHS is the whole payload: the opcode dispatch
/// must overlay the specific PDU def on the BHS bytes (the record carries
/// one 48-byte blob that is both the generic header and the Login Request
/// PDU — Wireshark dissects the BHS as the specific PDU's subtree).
#[test]
fn iscsi_login_req_overlays_bhs() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let data = std::fs::read("pcap_templates/iscsi_login_req.pcap").unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let layers = crate::packet_parser::parse_packet(&f.packets[0].data, f.link_types[0], &ctx);
    let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
    assert_eq!(names, vec!["Ethernet", "IPv4", "TCP", "iSCSI_Login_Req"]);
    let pdu = layers.last().unwrap();
    assert_eq!(pdu.len_bytes, 48);
    assert!(
        pdu.fields.len() >= 12,
        "specific PDU def: {:?}",
        pdu.fields
            .iter()
            .map(|f| f.name.clone())
            .collect::<Vec<_>>()
    );
}

/// An SCTP record (common header + one chunk): the chunk is an `_always`
/// child whose dispatch field lives in the chunk itself. Under the decode-as
/// target (the scan names SCTP_Data) the DATA chunk's PPID routes to the
/// target; a plain parse follows the chunk as wire framing only
/// (GENERIC_ALWAYS_CHILDREN, RFC 9260) and stops there — no payload layer
/// without a route.
#[test]
fn sctp_chunk_follows_under_target() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let data = std::fs::read("pcap_templates/sctp_data.pcap").unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let rec = &f.packets[0];
    let layers =
        crate::packet_parser::parse_packet_as(&rec.data, f.link_types[0], &ctx, Some("SCTP_Data"));
    let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
    assert_eq!(names, vec!["Ethernet", "IPv4", "SCTP", "SCTP_Data"]);
    // without the target the payload stays verbatim (no phantom layers)
    let plain = crate::packet_parser::parse_packet(&rec.data, f.link_types[0], &ctx);
    let plain_names: Vec<&str> = plain.iter().map(|l| l.protocol.as_str()).collect();
    assert_eq!(
        plain_names,
        vec!["Ethernet", "IPv4", "SCTP", "SCTP_Chunk"],
        "generic parse follows the chunk as framing and stops there"
    );
}

#[test]
fn nvme_tcp_pdu_overlays_common_header() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    // The NVMe/TCP common header (type/flags/hlen/pdo/plen) IS the first 8
    // bytes of every specific PDU: the parent template carries an unrouted
    // TERM type (0x2), each child overlays the common header at the same
    // offset and replaces it (Wireshark dissects the PDU as the specific
    // subtype's subtree, not common-header + subtype).
    let cases = [
        ("pcap_templates/nvme_tcp.pcap", "NVMe_TCP", 8usize, 5usize),
        (
            "pcap_templates/nvme_tcp_icreq.pcap",
            "NVMe_TCP_ICReq",
            16,
            9,
        ),
        (
            "pcap_templates/nvme_tcp_icresp.pcap",
            "NVMe_TCP_ICResp",
            16,
            9,
        ),
        ("pcap_templates/nvme_tcp_r2t.pcap", "NVMe_TCP_R2T", 24, 9),
        ("pcap_templates/nvme_tcp_rsp.pcap", "NVMe_TCP_Rsp", 24, 10),
        ("pcap_templates/nvme_tcp_data.pcap", "NVMe_TCP_Data", 24, 9),
    ];
    for (file, target, pdu_len, field_count) in cases {
        let data = std::fs::read(file).unwrap();
        let f = crate::pcapfile::read_pcap(&data).unwrap();
        let layers = crate::packet_parser::parse_packet_as(
            &f.packets[0].data,
            f.link_types[0],
            &ctx,
            Some(target),
        );
        let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
        assert_eq!(
            names,
            vec!["Ethernet", "IPv4", "TCP", target],
            "{file}: PDU layer must overlay the common header"
        );
        let pdu = layers.last().unwrap();
        assert_eq!(pdu.len_bytes, pdu_len, "{file}: PDU length");
        assert_eq!(pdu.fields.len(), field_count, "{file}: field count");
    }
}

/// Falcon switch-header chains: [UDP → version-OV → ptype-OV → message]
/// where each layer overlays the previous one's bytes. The walk must
/// follow the whole chain (not stop at the first overlay) and end with
/// the deepest message layer alone — both switch headers are replaced.
#[test]
fn falcon_switch_header_chain_overlays() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let _guard = crate::generator::pcap::test_util::NoTemplatesGuard::new();
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let protos = BTreeMap::new();
    for (name, want_len, want_fields) in [
        ("Falcon-Pull-Request", 32usize, 14usize),
        ("Falcon-Pull-Data", 24, 11),
        ("Falcon-Push-Data", 28, 13),
        ("Falcon-Resync", 32, 16),
        ("Falcon-Base-ACK", 32, 20),
        ("Falcon-Ext-ACK", 72, 23),
        // 26 fields = 9 base + 17 tail (falcon_nack_pkt BE branch:
        // the RUE word is rsvd8:1 + rue_info:23 — NO oo_wind_notify,
        // unlike Base-ACK's 21+2). The first non-vacuous run of this
        // test showed the 28 here was a miscount that no real parse
        // could ever satisfy.
        ("Falcon-NACK", 40, 26),
    ] {
        let target = crate::generator::pcap::embedded_proto(name).unwrap();
        let output = pcap::generate_pcap(&target, &protos).unwrap();
        let layers = crate::packet_parser::parse_packet_as(
            &output.packet_bytes,
            output.link_type,
            &ctx,
            Some(name),
        );
        let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
        assert_eq!(names, vec!["Ethernet", "IPv4", "UDP", name], "{name}");
        let msg = layers.last().unwrap();
        assert_eq!(msg.len_bytes, want_len, "{name}: message length");
        assert!(
            msg.fields.len() >= want_fields,
            "{name}: fields {:?}",
            msg.fields.iter().map(|f| f.name.clone()).collect::<Vec<_>>()
        );
    }
}

#[test]
fn overlay_def_match_semantics() {
    // The embedded defs are always available (no source paths needed).
    let nvme_tcp = crate::generator::pcap::embedded_proto("NVMe_TCP").unwrap();
    let icreq = crate::generator::pcap::embedded_proto("NVMe_TCP_ICReq").unwrap();
    let ethernet = crate::generator::pcap::embedded_proto("Ethernet").unwrap();
    let vlan = crate::generator::pcap::embedded_proto("VLAN").unwrap();

    // The ICReq PDU restates `type` at the common header's offset 0: an
    // overlay, despite the ICReq def's 16-byte minimum vs the header's 8
    // (min coverage is deliberately not a gate — see overlay_def_match).
    assert!(crate::packet_parser::overlay_def_match(
        &nvme_tcp, &icreq, "type"
    ));
    // A VLAN tag cannot overlay the Ethernet header it hangs from: its
    // ether_type field sits 16 bits in, not at Ethernet's offset 96 (double-
    // tagged QinQ frames must serialize both tags sequentially).
    assert!(!crate::packet_parser::overlay_def_match(
        &ethernet,
        &vlan,
        "ether_type"
    ));
    // IPv4 carries no ether_type field: plain encapsulation is never an overlay.
    let ipv4 = crate::generator::pcap::embedded_proto("IPv4").unwrap();
    assert!(!crate::packet_parser::overlay_def_match(
        &ethernet,
        &ipv4,
        "ether_type"
    ));
}

/// IEEE 802.3: an Ethernet ethertype value below 1500 is a LENGTH — the
/// payload is LLC (DSAP/SSAP/control), and BPDU-bearing templates ride the
/// dsap route. The whole chain must tile: LLC's 3-byte header (the tshark
/// def's 8-byte minimum carries the SNAP subtree; header_length caps the
/// layer by the control byte), then STP's 35 bytes.
#[test]
fn stp_llc_chain_parses() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let data = std::fs::read("pcap_templates/stp.pcap").unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let layers = crate::packet_parser::parse_packet_as(
        &f.packets[0].data,
        f.link_types[0],
        &ctx,
        Some("STP"),
    );
    let names: Vec<(String, usize, usize)> = layers
        .iter()
        .map(|l| (l.protocol.clone(), l.offset_bytes, l.len_bytes))
        .collect();
    // [Ethernet 0+14, LLC 14+3, STP 17+35] — the record is exactly 52 bytes
    assert_eq!(
        names,
        vec![
            ("Ethernet".into(), 0, 14),
            ("LLC".into(), 14, 3),
            ("STP".into(), 17, 35),
        ]
    );
    // Field count varies with the source mix (12 under the bare-minimum
    // env, 14+ once scapy/xdp2-header defs are present) — the invariant is
    // that STP's own header is described, not an exact count.
    assert!(
        layers[2].fields.len() >= 12,
        "STP should describe its header, got {} fields",
        layers[2].fields.len()
    );
}

/// CDP rides 802.3 → LLC (dsap 0xAA) → SNAP (Cisco OUI, PID 0x2000) → CDP:
/// a four-layer chain where every hop dispatches on a different field.
#[test]
fn cdp_snaps_through_llc() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let data = std::fs::read("pcap_templates/cdp.pcap").unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let layers = crate::packet_parser::parse_packet_as(
        &f.packets[0].data,
        f.link_types[0],
        &ctx,
        Some("CDP"),
    );
    let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
    assert_eq!(names, vec!["Ethernet", "LLC", "SNAP", "CDP"]);
    assert_eq!(layers[1].offset_bytes, 14);
    assert_eq!(layers[1].len_bytes, 3);
    assert_eq!(layers[2].offset_bytes, 17);
    assert_eq!(layers[2].len_bytes, 5);
}

/// ICMPv6 subtypes re-describe the ICMPv6 common header (the kernel def
/// buries type inside the opaque mld_hdr; the hand-flattened embedded defs
/// restate it at offset 0): MLD overlays the ICMPv6 layer, it does not
/// follow it.
#[test]
fn icmpv6_subtypes_overlay_common_header() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    for (template, target, layer_len, nfields) in [
        ("mld", "MLD", 24, 6),
        ("mldv2_query", "MLDv2_Query", 26, 9),
        ("mldv2_report", "MLDv2_Report", 8, 5),
        ("ipv6_nd", "IPv6_ND", 24, 5),
    ] {
        let data = std::fs::read(format!("pcap_templates/{}.pcap", template)).unwrap();
        let f = crate::pcapfile::read_pcap(&data).unwrap();
        let layers = crate::packet_parser::parse_packet_as(
            &f.packets[0].data,
            f.link_types[0],
            &ctx,
            Some(target),
        );
        let names: Vec<&str> = layers.iter().map(|l| l.protocol.as_str()).collect();
        assert_eq!(
            names,
            vec!["Ethernet", "IPv6", target],
            "{}: subtype replaces the generic ICMPv6 layer",
            template
        );
        assert_eq!(layers[2].offset_bytes, 54, "{}", template);
        assert_eq!(layers[2].len_bytes, layer_len, "{}", template);
        assert_eq!(layers[2].fields.len(), nfields, "{}", template);
    }
}

/// Decode-as preference: when the target protocol's own route fires on the
/// parsed field value, it must not be shadowed by an earlier generic route
/// that shares the value — GVRP and MVRP both route ether_type 0x88F5.
#[test]
fn decode_as_prefers_target_route() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let data = std::fs::read("pcap_templates/gvrp.pcap").unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let generic = crate::packet_parser::parse_packet(&f.packets[0].data, f.link_types[0], &ctx);
    assert_eq!(
        generic.iter().map(|l| l.protocol.as_str()).collect::<Vec<_>>(),
        vec!["Ethernet", "MVRP"],
        "generic parse keeps the first-matching route"
    );
    let hinted = crate::packet_parser::parse_packet_as(
        &f.packets[0].data,
        f.link_types[0],
        &ctx,
        Some("GVRP"),
    );
    assert_eq!(
        hinted.iter().map(|l| l.protocol.as_str()).collect::<Vec<_>>(),
        vec!["Ethernet", "GVRP"],
        "the decode-as target claims its own route"
    );
}

/// Decode-as payload fallback: when the walk stalls at a carrier with
/// no route to the target and an explicit target names a protocol whose
/// def fits the remaining payload bytes, the target must claim them —
/// Wireshark's "Decode As" semantics for market data on arbitrary
/// per-capture ports. Untargeted parses keep the payload verbatim.
#[test]
fn decode_as_payload_fallback_claims_carrier_payload() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    // ITCH AddOrder rides UDP on an arbitrary OMI capture port (the OMI
    // pcaps dir is optional — skip when the external source is absent).
    let Some(omi) = paths.omi_pcaps_dir.as_ref() else {
        eprintln!("skip: no PROTO_AUDIT_OMI_PCAPS_DIR");
        return;
    };
    let file = omi
        .join("Nasdaq/Bx.Equities.TotalView.Itch.v5.0/AddOrderNoMpidAttributionMessage.pcap");
    let data = std::fs::read(&file).unwrap();
    let f = crate::pcapfile::read_pcap(&data).unwrap();
    let generic = crate::packet_parser::parse_packet(
        &f.packets[0].data,
        f.link_types[0],
        &ctx,
    );
    assert!(
        !generic.iter().any(|l| l.protocol == "ITCH v5 AddOrder"),
        "generic parse must not fabricate a market-data layer"
    );
    let hinted = crate::packet_parser::parse_packet_as(
        &f.packets[0].data,
        f.link_types[0],
        &ctx,
        Some("ITCH v5 AddOrder"),
    );
    assert!(
        hinted.iter().any(|l| l.protocol == "ITCH v5 AddOrder"),
        "the decode-as target claims the carrier payload"
    );
}

/// Route children may use a dialect spelling ("ISIS" vs the canonical
/// "IS-IS"): an extraction miss under the route spelling must not poison
/// the route-key cache for the canonical spelling (and the retry must
/// find the etherparse def either way).
#[test]
fn def_candidates_survive_dialect_spellings() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    // The route spelling first — it must not poison the cache entry.
    let via_route = ctx.def_candidates("ISIS");
    assert!(
        via_route.iter().any(|d| !d.fields.is_empty()),
        "ISIS route spelling must resolve to the IS-IS def"
    );
    let via_canonical = ctx.def_candidates("IS-IS");
    assert_eq!(
        via_route.len(),
        via_canonical.len(),
        "dialect spellings share one cache entry"
    );
    assert!(via_canonical.iter().any(|d| d.fields.len() == 8));
}

/// A def whose every field carries a foreign dissector prefix is another
/// protocol's tree (tshark's SNAP def repeats the LLC subtree): such
/// hybrids are demoted in the ranking and never qualify as overlays.
#[test]
fn foreign_tree_defs_demoted() {
    let Some(paths) = env_paths() else {
        eprintln!("skip: no PROTO_AUDIT_* sources");
        return;
    };
    let ctx = crate::packet_parser::P2Context::new(&paths);
    let snap = ctx.def_candidates("SNAP");
    assert!(
        snap.first().is_some_and(|d| d.fields.len() == 2 && d.min_header_bits == 40),
        "the 5-byte own-named SNAP def ranks first, not the 8-byte LLC hybrid"
    );
    assert!(crate::commands::all_fields_foreign(&snap[snap.len() - 1]));
}

/// ── Phase 6.2: regression gate helpers ──
/// Pure comparisons against the checked-in roundtrip cache — no env, no
/// pcap sources (the derivation-level behavior is exercised by the
/// `proto-audit-pcap-roundtrip` nix build; these tests pin the ranking
/// and the report semantics).

use crate::commands::{regression_report, tier_rank, RoundtripCacheEntry};

fn cache_entry(tier: &str) -> RoundtripCacheEntry {
    RoundtripCacheEntry {
        tier: tier.to_string(),
        target_layer: true,
        template: "t.pcap".to_string(),
        records: 1,
        byte_exact: 1,
        field_exact: 0,
        fail: 0,
        field_values: 4,
        timestamp: String::new(),
    }
}

#[test]
fn tier_rank_orders_severity() {
    assert!(tier_rank("byte_exact") > tier_rank("field_exact"));
    assert!(tier_rank("field_exact") > tier_rank("passthrough"));
    assert!(tier_rank("passthrough") > tier_rank("fail"));
    assert_eq!(tier_rank("fail"), tier_rank("anything-unknown"));
}

#[test]
fn regression_report_detects_and_ranks_changes() {
    let mut baseline = BTreeMap::new();
    baseline.insert("A".to_string(), cache_entry("byte_exact"));
    baseline.insert("B".to_string(), cache_entry("byte_exact"));
    baseline.insert("C".to_string(), cache_entry("passthrough"));
    baseline.insert("D".to_string(), cache_entry("passthrough"));
    // E: baseline byte_exact but no pcap any more
    baseline.insert("E".to_string(), cache_entry("byte_exact"));

    use crate::commands::RoundtripTier as T;
    let measured = vec![
        ("A".to_string(), T::ByteExact),  // unchanged
        ("B".to_string(), T::Passthrough), // regression
        ("C".to_string(), T::ByteExact),   // improvement
        ("D".to_string(), T::Passthrough), // unchanged
        ("NEW".to_string(), T::Fail),      // not in baseline: never a regression
    ];

    let (regressions, improvements) = regression_report(&baseline, &measured);
    // B regressed; E lost its pcap source (unmeasured counts as a regression)
    let regs: Vec<_> = regressions.iter().map(|(n, w, m)| (*n, *w, *m)).collect();
    assert!(regs.contains(&("B", "byte_exact", "passthrough")));
    assert!(regs.contains(&("E", "byte_exact", "unmeasured")));
    assert_eq!(regs.len(), 2, "{:?}", regs);
    assert_eq!(
        improvements,
        vec![("C", "passthrough", "byte_exact")],
        "{:?}",
        improvements
    );
}

#[test]
fn committed_roundtrip_cache_parses_and_is_self_consistent() {
    // The checked-in baseline cache is what the nix gate reads via
    // PROTO_AUDIT_ROUNDTRIP_CACHE; it must deserialize into the entry
    // shape, and measuring exactly its tiers must produce an empty
    // regression report (the ratchet/gate semantics).
    let raw = std::fs::read_to_string("roundtrip_cache.json")
        .expect("roundtrip_cache.json sits next to Cargo.toml");
    let cache: BTreeMap<String, RoundtripCacheEntry> =
        serde_json::from_str(&raw).expect("cache deserializes");
    assert!(cache.len() > 300, "expected the full baseline, got {}", cache.len());
    assert!(
        cache.values().filter(|e| e.tier == "byte_exact").count() >= 338,
        "baseline must carry the current ratchet floor"
    );

    use crate::commands::RoundtripTier as T;
    let measured: Vec<(String, T)> = cache
        .iter()
        .map(|(n, e)| {
            (
                n.clone(),
                match e.tier.as_str() {
                    "byte_exact" => T::ByteExact,
                    "field_exact" => T::FieldExact,
                    "passthrough" => T::Passthrough,
                    _ => T::Fail,
                },
            )
        })
        .collect();
    let (regressions, improvements) = regression_report(&cache, &measured);
    assert!(regressions.is_empty() && improvements.is_empty());
}




