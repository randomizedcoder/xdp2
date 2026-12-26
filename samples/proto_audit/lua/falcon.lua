-- falcon.lua — Wireshark Lua dissectors for the Falcon Transport Protocol
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: OCP-NET Falcon Transport Protocol Specification Rev 0.9
-- (2024-March-04), cross-checked byte-for-byte against this repo's own
-- src/include/falcon/falcon.h (BSD-2, the header proto-audit extracts its
-- IR defs from) and the sample builder src/tools/packets/falcon/falcon.py
-- (verified against src/tools/packets/falcon/falcon.pcap). Curated field
-- reference: specs/falcon.md.
--
-- Wire format (MSB-first bit stream):
--   byte 0:     version(4) | rsvd(4)          (version in the TOP nibble)
--   bytes 1-3:  dest_cid (24)
--   bytes 4-6:  dest_function (24)
--   byte 7:     protocol_type(3) | packet_type(4) | ack_req(1)
--   bytes 8-11: ack_data_psn        (data packets: psn)
--   bytes 12-15: ack_req_psn        (data packets: req_seqno)
--   bytes 16-19: timestamp_t1       (ACK/NACK family) / psn
--   bytes 20-23: timestamp_t2       (ACK/NACK family) / req_seqno
--   ... per-packet-type tail
--
-- The falcon.h switch headers (falcon_version_switch_header,
-- falcon_packet_type_switch_header) overlay these same bytes — they are
-- parse-time views, not wire preamble — which is how proto-audit models
-- the dispatch stack ([UDP → version → packet-type → message], all
-- layers re-describing one header).
--
-- Registration: pattern 2 (port table, docs/dissectors.md) — proto-audit's
-- Falcon captures are real stack packets routed over UDP dst port 7777
-- (FALCON_UDP_PORT_NUM; STACK_ROUTES in src/generator/pcap/routing.rs).
-- Stock Wireshark 4.6 has no Falcon dissector. The Proto names
-- ("falcon.version", "falcon.packet_type", "falcon.pull_request", …)
-- are exactly the name-table .tshark() values for the Falcon-* protocols,
-- so validate's PDML layer lookup finds each one.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_falcon"] then return end
_G["_proto_audit_pack_falcon"] = true
local PKT_TYPES = {
    [0] = "Pull Request", [1] = "Reserved (base header)", [3] = "Pull Data", [5] = "Push Data",
    [6] = "Resync", [8] = "NACK", [9] = "Base ACK", [10] = "Extended ACK",
}
local PROTO_TYPES = { [2] = "RDMA", [3] = "NVMe" }
local RESYNC_CODES = {
    [1] = "Target ULP complete-in-error", [2] = "Local xLR flow",
    [3] = "Packet (exhausting) retransmission error", [4] = "Transaction timed out",
    [5] = "Remote xLR flow", [6] = "Target ULP non-recoverable error",
    [7] = "Target ULP invalid CID error",
}
local NACK_CODES = {
    [1] = "Insufficient resources", [2] = "ULP not ready", [4] = "xLR drop",
    [6] = "ULP complete in error", [7] = "ULP nonrecoverable error",
    [8] = "Invalid context ID",
}

-- ── Version switch header (falcon_version_switch_header, 1 byte) ──
local version_p = Proto("falcon.version", "Falcon Version Switch Header")
local vf = version_p.fields
vf.version = ProtoField.uint8("falcon.version.version", "Version", base.DEC, nil, 0xF0)
vf.rsvd = ProtoField.uint8("falcon.version.rsvd", "Reserved", base.HEX, nil, 0x0F)

-- ── Packet-type switch header (falcon_packet_type_switch_header, 8 bytes) ──
local ptype_p = Proto("falcon.packet_type", "Falcon Packet-Type Switch Header")
local pf = ptype_p.fields
pf.version = ProtoField.uint8("falcon.packet_type.version", "Version", base.DEC, nil, 0xF0)
pf.rsvd1 = ProtoField.uint32("falcon.packet_type.rsvd1", "Reserved 1", base.HEX)
pf.rsvd2 = ProtoField.uint24("falcon.packet_type.rsvd2", "Reserved 2 (dest_function position)", base.HEX)
pf.rsvd3 = ProtoField.uint8("falcon.packet_type.rsvd3", "Reserved 3 (protocol_type position)", base.HEX, nil, 0xE0)
pf.packet_type = ProtoField.uint8("falcon.packet_type.packet_type", "Packet type", base.DEC, PKT_TYPES, 0x1E)
pf.rsvd4 = ProtoField.uint8("falcon.packet_type.rsvd4", "Reserved 4 (ack_req position)", base.HEX, nil, 0x01)

function version_p.dissector(tvb, pinfo, tree)
    local t = tree:add(version_p, tvb(0, 1))
    t:add(vf.version, tvb(0, 1))
    t:add(vf.rsvd, tvb(0, 1))
end

function ptype_p.dissector(tvb, pinfo, tree)
    local t = tree:add(ptype_p, tvb(0, 8))
    t:add(pf.version, tvb(0, 1))
    t:add(pf.rsvd1, tvb(0, 4))
    t:add(pf.rsvd2, tvb(4, 3))
    t:add(pf.rsvd3, tvb(7, 1))
    t:add(pf.packet_type, tvb(7, 1))
    t:add(pf.rsvd4, tvb(7, 1))
end

-- ── Shared base-header field factory (bytes 0-23 of every message) ──
-- Bytes 16-23 differ by family: data-bearing packets carry psn +
-- req_seqno (falcon_base_hdr), the ACK/NACK family carries timestamp_t1
-- + timestamp_t2 instead (their structs restate the first 16 bytes
-- inline and replace the last two words).
local function msg_proto(name, desc)
    local p = Proto(name, desc)
    local f = p.fields
    f.version = ProtoField.uint8(name .. ".version", "Version", base.DEC, nil, 0xF0)
    f.rsvd = ProtoField.uint8(name .. ".rsvd", "Reserved", base.HEX, nil, 0x0F)
    f.dest_cid = ProtoField.uint32(name .. ".dest_cid", "Destination CID", base.DEC)
    f.dest_function = ProtoField.uint32(name .. ".dest_function", "Destination function", base.DEC)
    f.protocol_type = ProtoField.uint8(name .. ".protocol_type", "Protocol type", base.DEC, PROTO_TYPES, 0xE0)
    f.packet_type = ProtoField.uint8(name .. ".packet_type", "Packet type", base.DEC, PKT_TYPES, 0x1E)
    f.ack_req = ProtoField.bool(name .. ".ack_req", "Acknowledgment requested", 8, nil, 0x01)
    f.ack_data_psn = ProtoField.uint32(name .. ".ack_data_psn", "ACK data PSN", base.DEC)
    f.ack_req_psn = ProtoField.uint32(name .. ".ack_req_psn", "ACK request PSN", base.DEC)
    return p, f
end

-- Common tree population for bytes 0-23; name16/name20 select the
-- psn/req_seqno vs timestamp variants.
local function add_base(t, tvb, f, name16, name20)
    t:add(f.version, tvb(0, 1))
    t:add(f.rsvd, tvb(0, 1))
    t:add(f.dest_cid, tvb(1, 3))
    t:add(f.dest_function, tvb(4, 3))
    t:add(f.protocol_type, tvb(7, 1))
    t:add(f.packet_type, tvb(7, 1))
    t:add(f.ack_req, tvb(7, 1))
    t:add(f.ack_data_psn, tvb(8, 4))
    t:add(f.ack_req_psn, tvb(12, 4))
    t:add(f[name16], tvb(16, 4))
    t:add(f[name20], tvb(20, 4))
end

-- ── Pull Request (falcon_pull_req_pkt, 32 bytes) ──
local pull_req, prf = msg_proto("falcon.pull_request", "Falcon Pull Request")
prf.psn = ProtoField.uint32("falcon.pull_request.psn", "PSN", base.DEC)
prf.req_seqno = ProtoField.uint32("falcon.pull_request.req_seqno", "Request sequence number", base.DEC)
prf.rsvd1 = ProtoField.uint16("falcon.pull_request.rsvd1", "Reserved 1", base.HEX)
prf.req_length = ProtoField.uint16("falcon.pull_request.req_length", "Request length", base.DEC)
prf.rsvd2 = ProtoField.uint32("falcon.pull_request.rsvd2", "Reserved 2", base.HEX)

function pull_req.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Pull Request"
    local t = tree:add(pull_req, tvb())
    add_base(t, tvb, prf, "psn", "req_seqno")
    t:add(prf.rsvd1, tvb(24, 2))
    t:add(prf.req_length, tvb(26, 2))
    t:add(prf.rsvd2, tvb(28, 4))
end

-- ── Pull Data (falcon_pull_data_pkt, 24-byte base header + payload) ──
local pull_data, pdf = msg_proto("falcon.pull_data", "Falcon Pull Data")
pdf.psn = ProtoField.uint32("falcon.pull_data.psn", "PSN", base.DEC)
pdf.req_seqno = ProtoField.uint32("falcon.pull_data.req_seqno", "Request sequence number", base.DEC)
pdf.payload = ProtoField.bytes("falcon.pull_data.payload", "Payload")

function pull_data.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Pull Data"
    local t = tree:add(pull_data, tvb())
    add_base(t, tvb, pdf, "psn", "req_seqno")
    if tvb:len() > 24 then
        t:add(pdf.payload, tvb(24))
    end
end

-- ── Push Data (falcon_push_data_pkt, 28-byte fixed + payload) ──
local push_data, psf = msg_proto("falcon.push_data", "Falcon Push Data")
psf.psn = ProtoField.uint32("falcon.push_data.psn", "PSN", base.DEC)
psf.req_seqno = ProtoField.uint32("falcon.push_data.req_seqno", "Request sequence number", base.DEC)
-- NOTE: the abbrev is the same as the preamble rsvd (the IR model
-- names both reserved fields "rsvd"); the VARIABLE must differ or the
-- tail assignment clobbers the preamble field object and add_base
-- would display the tail uint16 over byte 0 (found by the Phase 2 C
-- port PDML comparison).
psf.tail_rsvd = ProtoField.uint16("falcon.push_data.rsvd", "Reserved", base.HEX)
psf.req_length = ProtoField.uint16("falcon.push_data.req_length", "Request length", base.DEC)
psf.payload = ProtoField.bytes("falcon.push_data.payload", "Payload")

function push_data.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Push Data"
    local t = tree:add(push_data, tvb())
    add_base(t, tvb, psf, "psn", "req_seqno")
    t:add(psf.tail_rsvd, tvb(24, 2))
    t:add(psf.req_length, tvb(26, 2))
    if tvb:len() > 28 then
        t:add(psf.payload, tvb(28))
    end
end

-- ── Resync (falcon_resync_pkt, 32 bytes) ──
local resync, rsf = msg_proto("falcon.resync", "Falcon Resync")
rsf.psn = ProtoField.uint32("falcon.resync.psn", "PSN", base.DEC)
rsf.req_seqno = ProtoField.uint32("falcon.resync.req_seqno", "Request sequence number", base.DEC)
rsf.resync_code = ProtoField.uint8("falcon.resync.resync_code", "Resync code", base.DEC, RESYNC_CODES)
rsf.resync_pkt_type = ProtoField.uint8("falcon.resync.resync_pkt_type", "Resync packet type", base.DEC, nil, 0xF0)
rsf.rsvd1 = ProtoField.uint8("falcon.resync.rsvd1", "Reserved 1", base.HEX, nil, 0x0F)
rsf.rsvd2 = ProtoField.uint16("falcon.resync.rsvd2", "Reserved 2", base.HEX)
rsf.vendor_defined = ProtoField.uint32("falcon.resync.vendor_defined", "Vendor defined", base.HEX)

function resync.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Resync"
    local t = tree:add(resync, tvb())
    add_base(t, tvb, rsf, "psn", "req_seqno")
    t:add(rsf.resync_code, tvb(24, 1))
    t:add(rsf.resync_pkt_type, tvb(25, 1))
    t:add(rsf.rsvd1, tvb(25, 1))
    t:add(rsf.rsvd2, tvb(26, 2))
    t:add(rsf.vendor_defined, tvb(28, 4))
end

-- ── Base ACK (falcon_base_ack_pkt, 32 bytes) ──
-- The ACK/NACK family replaces the base header's psn/req_seqno words with
-- timestamps and appends the hop-count/ECN/rue-info telemetry group
-- (contiguous MSB-first per the spec; falcon.h's little-endian branch
-- splits rue_info around the reserved bits — same wire positions).
local function ack_tail_fields(p, name)
    local f = p.fields
    f.timestamp_t1 = ProtoField.uint32(name .. ".timestamp_t1", "Timestamp T1", base.DEC)
    f.timestamp_t2 = ProtoField.uint32(name .. ".timestamp_t2", "Timestamp T2", base.DEC)
    f.hop_count = ProtoField.uint8(name .. ".hop_count", "Hop count", base.DEC, nil, 0xF0)
    f.rx_buffer_occ = ProtoField.uint16(name .. ".rx_buffer_occ", "RX buffer occupancy", base.DEC, nil, 0x0F80)
    f.ecn_rx_pkt_cnt = ProtoField.uint16(name .. ".ecn_rx_pkt_cnt", "ECN RX packet count", base.DEC, nil, 0x7FFE)
    f.rsvd5 = ProtoField.uint8(name .. ".rsvd5", "Reserved 5", base.HEX, nil, 0x01)
    f.rsvd6 = ProtoField.uint8(name .. ".rsvd6", "Reserved 6", base.HEX)
    f.rsvd7 = ProtoField.uint8(name .. ".rsvd7", "Reserved 7", base.HEX)
    f.rsvd8 = ProtoField.uint8(name .. ".rsvd8", "Reserved 8", base.HEX, nil, 0x80)
    return f
end

local base_ack, baf = msg_proto("falcon.base_ack", "Falcon Base ACK")
ack_tail_fields(base_ack, "falcon.base_ack")
baf.rue_info = ProtoField.uint32("falcon.base_ack.rue_info", "RUE info", base.HEX, nil, 0x7FFFFC)

function base_ack.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Base ACK"
    local t = tree:add(base_ack, tvb())
    add_base(t, tvb, baf, "timestamp_t1", "timestamp_t2")
    t:add(baf.hop_count, tvb(24, 1))
    t:add(baf.rx_buffer_occ, tvb(24, 2))
    t:add(baf.ecn_rx_pkt_cnt, tvb(25, 2))
    t:add(baf.rsvd5, tvb(26, 1))
    t:add(baf.rsvd6, tvb(27, 1))
    t:add(baf.rsvd7, tvb(28, 1))
    t:add(baf.rsvd8, tvb(29, 1))
    t:add(baf.rue_info, tvb(29, 3))
end

-- ── Extended ACK (falcon_ext_ack_pkt, 72 bytes) ──
local ext_ack, eaf = msg_proto("falcon.ext_ack", "Falcon Extended ACK")
ack_tail_fields(ext_ack, "falcon.ext_ack")
eaf.rue_info = ProtoField.uint32("falcon.ext_ack.rue_info", "RUE info", base.HEX, nil, 0x7FFFFC)
eaf.data_ack_bitmap = ProtoField.bytes("falcon.ext_ack.data_ack_bitmap", "Data ACK bitmap")
eaf.data_rx_bitmap = ProtoField.bytes("falcon.ext_ack.data_rx_bitmap", "Data RX bitmap")
eaf.req_ack_bitmap = ProtoField.bytes("falcon.ext_ack.req_ack_bitmap", "Request ACK bitmap")

function ext_ack.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Extended ACK"
    local t = tree:add(ext_ack, tvb())
    add_base(t, tvb, eaf, "timestamp_t1", "timestamp_t2")
    t:add(eaf.hop_count, tvb(24, 1))
    t:add(eaf.rx_buffer_occ, tvb(24, 2))
    t:add(eaf.ecn_rx_pkt_cnt, tvb(25, 2))
    t:add(eaf.rsvd5, tvb(26, 1))
    t:add(eaf.rsvd6, tvb(27, 1))
    t:add(eaf.rsvd7, tvb(28, 1))
    t:add(eaf.rsvd8, tvb(29, 1))
    t:add(eaf.rue_info, tvb(29, 3))
    t:add(eaf.data_ack_bitmap, tvb(32, 16))
    t:add(eaf.data_rx_bitmap, tvb(48, 16))
    t:add(eaf.req_ack_bitmap, tvb(64, 8))
end

-- ── NACK (falcon_nack_pkt, 40 bytes) ──
-- falcon.h's nack BE branch declares rsvd8:1 + rue_info:23 (no
-- oo_wind_notify) — rue_info spans bits 233-255 (mask 0x7FFFFF).
local nack, nkf = msg_proto("falcon.nack", "Falcon NACK")
ack_tail_fields(nack, "falcon.nack")
nkf.rue_info = ProtoField.uint32("falcon.nack.rue_info", "RUE info", base.HEX, nil, 0x7FFFFF)
nkf.nack_psn = ProtoField.uint32("falcon.nack.nack_psn", "NACK PSN", base.DEC)
nkf.nack_code = ProtoField.uint8("falcon.nack.nack_code", "NACK code", base.DEC, NACK_CODES)
nkf.rsvd10 = ProtoField.uint8("falcon.nack.rsvd10", "Reserved 10", base.HEX, nil, 0xE0)
nkf.rnr_nack_timeout = ProtoField.uint8("falcon.nack.rnr_nack_timeout", "RNR NACK timeout", base.DEC, nil, 0x1F)
nkf.window = ProtoField.bool("falcon.nack.window", "Window", 8, nil, 0x80)
nkf.rsvd11 = ProtoField.uint8("falcon.nack.rsvd11", "Reserved 11", base.HEX, nil, 0x7F)
nkf.ulp_nack_code = ProtoField.uint8("falcon.nack.ulp_nack_code", "ULP NACK code", base.DEC)

function nack.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon NACK"
    local t = tree:add(nack, tvb())
    add_base(t, tvb, nkf, "timestamp_t1", "timestamp_t2")
    t:add(nkf.hop_count, tvb(24, 1))
    t:add(nkf.rx_buffer_occ, tvb(24, 2))
    t:add(nkf.ecn_rx_pkt_cnt, tvb(25, 2))
    t:add(nkf.rsvd5, tvb(26, 1))
    t:add(nkf.rsvd6, tvb(27, 1))
    t:add(nkf.rsvd7, tvb(28, 1))
    t:add(nkf.rsvd8, tvb(29, 1))
    t:add(nkf.rue_info, tvb(29, 3))
    t:add(nkf.nack_psn, tvb(32, 4))
    t:add(nkf.nack_code, tvb(36, 1))
    t:add(nkf.rsvd10, tvb(37, 1))
    t:add(nkf.rnr_nack_timeout, tvb(37, 1))
    t:add(nkf.window, tvb(38, 1))
    t:add(nkf.rsvd11, tvb(38, 1))
    t:add(nkf.ulp_nack_code, tvb(39, 1))
end

-- ── Reserved / base header (falcon_base_hdr, 24 bytes: the bare base
-- header with no message payload — packet_type 1; the name-table
-- Falcon-Base-Hdr .tshark() maps to this Lua Proto) ──
local base_hdr_p, bhf = msg_proto("falcon.base_hdr", "Falcon Base Header")
bhf.reserved_word16 = ProtoField.uint32("falcon.base_hdr.reserved_word16", "Reserved (timestamp_t1 position)", base.HEX)
bhf.reserved_word20 = ProtoField.uint32("falcon.base_hdr.reserved_word20", "Reserved (timestamp_t2 position)", base.HEX)

function base_hdr_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "Falcon"
    pinfo.cols.info = "Falcon Base Header"
    local t = tree:add(base_hdr_p, tvb())
    add_base(t, tvb, bhf, "reserved_word16", "reserved_word20")
    if tvb:len() > 24 then
        t:add(bhf.reserved_word16, tvb(24, 4))
    end
end

-- ── Dispatcher: registered on udp.port 7777 (FALCON_UDP_PORT_NUM) ──
local MSG_BY_TYPE = {
    [0] = { proto = "falcon.pull_request", len = 32 },
    [1] = { proto = "falcon.base_hdr", len = 24 },
    [3] = { proto = "falcon.pull_data", len = 24 },
    [5] = { proto = "falcon.push_data", len = 28 },
    [6] = { proto = "falcon.resync", len = 32 },
    [8] = { proto = "falcon.nack", len = 40 },
    [9] = { proto = "falcon.base_ack", len = 32 },
    [10] = { proto = "falcon.ext_ack", len = 72 },
}

local falcon = Proto("falcon", "Falcon Transport Protocol")

function falcon.dissector(tvb, pinfo, tree)
    if tvb:len() < 1 then return 0 end
    pinfo.cols.protocol = "Falcon"
    local version = bit.rshift(bit.band(tvb(0, 1):uint(), 0xF0), 4)
    Dissector.get("falcon.version"):call(tvb, pinfo, tree)
    if version ~= 1 then
        tree:add_expert_info(PI_PROTOCOL, PI_WARN,
            "Unknown Falcon version " .. version)
        return tvb:len()
    end
    if tvb:len() >= 8 then
        Dissector.get("falcon.packet_type"):call(tvb, pinfo, tree)
        local pt = bit.rshift(bit.band(tvb(7, 1):uint(), 0x1E), 1)
        local msg = MSG_BY_TYPE[pt]
        if msg and tvb:len() >= msg.len then
            Dissector.get(msg.proto):call(tvb, pinfo, tree)
        elseif msg == nil then
            tree:add_expert_info(PI_PROTOCOL, PI_WARN,
                "Unknown Falcon packet type " .. pt)
        end
    end
    return tvb:len()
end

DissectorTable.get("udp.port"):add(7777, falcon)
