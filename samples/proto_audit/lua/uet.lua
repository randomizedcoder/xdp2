-- uet.lua — Wireshark Lua dissectors for the Ultra Ethernet Transport (UET)
-- protocol family: UET PDS/Ses semantic sublayer packets, SUE (Scale-Up
-- Ethernet) reliability headers, and SUNH (Scale-Up Network Header).
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: the embedded ue_spec specs in
-- src/extractors/ue_spec.rs (Tables 3-31..3-42 for PDS, Tables 3-8..3-13
-- for SES), cross-checked against src/test/uet/test_packets_tx.c stack
-- layouts and the pcap_templates/uet_*.pcap fixtures this repo's
-- proto-audit walks. All bitfields are MSB-first.
--
-- Stack (UDP 4793 = UET Well-Known Port, ue_spec Table 3-30):
--   [UET-Entropy 4B] [UET-PDS-Prologue 2B] → packet by 5-bit type
--   → SES chain (when next_hdr ≠ 0): [Base 3B] → message overlay
--   → optional atomic/rendezvous extensions.
--   ACK family: ACK next_hdr=4 → [Common Response 8B] → response overlay.
-- SUE: UDP 3333, [Version 1B] → reliability header 8B (op 0 = base).
-- SUNH: EtherType 0x885B, 8B, next_header 17 → UDP.
--
-- Registration: pattern 2 (port/ethertype tables, docs/dissectors.md).
-- Stock Wireshark 4.6 has no UET dissector. The Proto names
-- ("uet.entropy", "uet.pds_prologue", "ueses.base", "sue.version_ov",
-- "sunh", …) are exactly the name-table .tshark() values for the
-- UET-*/SUE-*/SUNH protocols, so validate's PDML layer lookup finds
-- each one. Overlay chains (packet→SES message, OV→ext) add the child
-- layer over the SAME origin — the child re-describes the parent's
-- bytes, matching how proto-audit models the dispatch stack.

-- Idempotence guard (see lua/falcon.lua): this file can be executed twice
-- in one Lua state (plugin-folder auto-load plus an explicit
-- -X lua_script: alongside an installed pack). A second Proto()
-- registration of the same name is fatal.
if _G["_proto_audit_pack_uet"] then return end
_G["_proto_audit_pack_uet"] = true

local PKT_TYPES = {
    [1] = "Reserved", [2] = "RUD/ROD Request", [3] = "RUD/ROD Request with CC",
    [4] = "ACK", [5] = "ACK with CC", [6] = "UUD Request", [7] = "ACK (alt)",
    [8] = "ACK with CC (alt)", [9] = "ACK CCX", [10] = "NACK",
    [11] = "Control Packet", [12] = "NACK CCX", [13] = "RUD/ROD Request with CC (alt)",
    [14] = "RUD/ROD Request with CC (alt)",
}
local SES_OPS = {
    [0] = "Common Header", [1] = "Medium Request", [2] = "Small Request",
    [3] = "Standard Request", [5] = "SOM-OV", [6] = "Rendezvous Send",
    [8] = "Deferrable Send", [12] = "Ready-To-Restart",
}

local function u16(tvb, off)
    return tvb(off, 2):uint()
end

-- ── UET-Entropy (ue_spec Table 3-31, 4 bytes) ──
local entropy_p = Proto("uet.entropy", "UET Entropy Header")
local ef = entropy_p.fields
ef.entropy = ProtoField.uint16("uet.entropy.entropy", "Entropy", base.HEX)
ef.reserved = ProtoField.uint16("uet.entropy.reserved", "Reserved", base.HEX)

function entropy_p.dissector(tvb, pinfo, tree)
    local t = tree:add(entropy_p, tvb())
    t:add(ef.entropy, tvb(0, 2))
    t:add(ef.reserved, tvb(2, 2))
end
local prologue_p = Proto("uet.pds_prologue", "UET-PDS Prologue")
local pf = prologue_p.fields
pf.type = ProtoField.uint8("uet.pds_prologue.type", "Packet type", base.DEC, PKT_TYPES, 0xF8)
pf.next_hdr_ctrl = ProtoField.uint16("uet.pds_prologue.next_hdr_ctrl", "Next header control", base.DEC, nil, 0x07C0)
pf.flags = ProtoField.uint16("uet.pds_prologue.flags", "Flags", base.HEX, nil, 0x003F)

function prologue_p.dissector(tvb, pinfo, tree)
    local t = tree:add(prologue_p, tvb())
    t:add(pf.type, tvb(0, 1))
    t:add(pf.next_hdr_ctrl, tvb(0, 2))
    t:add(pf.flags, tvb(0, 2))
end

local function prologue_type(tvb, off)
    -- 5-bit type: byte 0 bits 7..3
    return bit.rshift(bit.band(tvb(off, 1):uint(), 0xF8), 3)
end

-- ── Generic PDS packet layer builder (MSB-first header, 9-bit flags
-- word followed by per-type fields; the specs' shared prefix) ──
local function pkt_proto(name, desc)
    local p = Proto(name, desc)
    local f = p.fields
    f.type = ProtoField.uint8(name .. ".type", "Packet type", base.DEC, PKT_TYPES, 0xF8)
    f.next_hdr = ProtoField.uint16(name .. ".next_hdr", "Next header", base.DEC, nil, 0x07C0)
    f.rsvd1 = ProtoField.uint16(name .. ".rsvd1", "Reserved 1", base.HEX, nil, 0x0380)
    f.ecn_marked = ProtoField.uint8(name .. ".ecn_marked", "ECN marked", base.DEC, nil, 0x40)
    f.retrans = ProtoField.uint8(name .. ".retrans", "Retransmitted", base.DEC, nil, 0x20)
    f.ack_psn_offset = ProtoField.uint16(name .. ".ack_psn_offset", "ACK PSN offset", base.DEC)
    f.cack_psn = ProtoField.uint32(name .. ".cack_psn", "Cumulative ACK PSN", base.DEC)
    f.spdcid = ProtoField.uint16(name .. ".spdcid", "Source PDC ID", base.HEX)
    f.dpdcid = ProtoField.uint16(name .. ".dpdcid", "Destination PDC ID", base.HEX)
    return p, f
end

local function add_9bit_prefix(t, tvb, f, off)
    -- bytes 0-1: type:5 next_hdr:4 rsvd1:2|ecn:1|retrans:1 …
    t:add(f.type, tvb(off, 1))
    t:add(f.next_hdr, tvb(off, 2))
    t:add(f.ecn_marked, tvb(off, 1))
    t:add(f.retrans, tvb(off, 1))
    return off + 2
end

-- RUD/ROD Request (Table 3-33, 12 bytes)
local rud_p, rf = pkt_proto("uet.rud_rod_request", "UET-PDS RUD/ROD Request")
rf.ackreq = ProtoField.uint8("uet.rud_rod_request.ackreq", "ACK requested", base.DEC, nil, 0x10)
rf.syn = ProtoField.uint8("uet.rud_rod_request.syn", "SYN", base.DEC, nil, 0x08)
rf.clear_psn_offset = ProtoField.uint16("uet.rud_rod_request.clear_psn_offset", "Clear PSN offset", base.DEC)
rf.psn = ProtoField.uint32("uet.rud_rod_request.psn", "PSN", base.DEC)

function rud_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(rud_p, tvb())
    local off = add_9bit_prefix(t, tvb, rf, 0)
    t:add(rf.ackreq, tvb(0, 1))
    t:add(rf.syn, tvb(0, 1))
    t:add(rf.clear_psn_offset, tvb(off, 2))
    t:add(rf.psn, tvb(off + 2, 4))
    t:add(rf.spdcid, tvb(off + 6, 2))
    t:add(rf.dpdcid, tvb(off + 8, 2))
end

-- RUD/ROD Request with CC (Table 3-34, 16 bytes)
local rudcc_p, rcf = pkt_proto("uet.rud_rod_request_cc", "UET-PDS RUD/ROD Request with CC")
rcf.ackreq = ProtoField.uint8("uet.rud_rod_request_cc.ackreq", "ACK requested", base.DEC, nil, 0x10)
rcf.syn = ProtoField.uint8("uet.rud_rod_request_cc.syn", "SYN", base.DEC, nil, 0x08)
rcf.clear_psn_offset = ProtoField.uint16("uet.rud_rod_request_cc.clear_psn_offset", "Clear PSN offset", base.DEC)
rcf.psn = ProtoField.uint32("uet.rud_rod_request_cc.psn", "PSN", base.DEC)
rcf.cc_type = ProtoField.uint8("uet.rud_rod_request_cc.cc_type", "CC type", base.DEC, nil, 0xF0)
rcf.mpr = ProtoField.uint8("uet.rud_rod_request_cc.mpr", "MPR", base.DEC)

function rudcc_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(rudcc_p, tvb())
    local off = add_9bit_prefix(t, tvb, rcf, 0)
    t:add(rcf.ackreq, tvb(0, 1))
    t:add(rcf.syn, tvb(0, 1))
    t:add(rcf.clear_psn_offset, tvb(off, 2))
    t:add(rcf.psn, tvb(off + 2, 4))
    t:add(rcf.spdcid, tvb(off + 6, 2))
    t:add(rcf.dpdcid, tvb(off + 8, 2))
    t:add(rcf.cc_type, tvb(off + 10, 1))
    t:add(rcf.mpr, tvb(off + 11, 1))
end

-- ACK (Table 3-35, 12 bytes)
local ack_p, af = pkt_proto("uet.ack", "UET-PDS ACK")

function ack_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(ack_p, tvb())
    local off = add_9bit_prefix(t, tvb, af, 0)
    t:add(af.ack_psn_offset, tvb(off, 2))
    t:add(af.cack_psn, tvb(off + 2, 4))
    t:add(af.spdcid, tvb(off + 6, 2))
    t:add(af.dpdcid, tvb(off + 8, 2))
end

-- ACK with CC (Table 3-36, 32 bytes) — cc_type 0 = OV, 2 = NSCC
local function ack_cc_dissector(p, f)
    return function(tvb, pinfo, tree)
        pinfo.cols.protocol = "UET"
        local t = tree:add(p, tvb())
        local off = add_9bit_prefix(t, tvb, f, 0)
        t:add(f.ack_psn_offset, tvb(off, 2))
        t:add(f.cack_psn, tvb(off + 2, 4))
        t:add(f.spdcid, tvb(off + 6, 2))
        t:add(f.dpdcid, tvb(off + 8, 2))
        t:add(f.cc_type, tvb(off + 10, 1))
        t:add(f.mpr, tvb(off + 11, 1))
        t:add(f.sack_psn_offset, tvb(off + 12, 2))
        t:add(f.sack_bitmap, tvb(off + 14, 8))
        t:add(f.ack_cc_state, tvb(off + 22, 8))
    end
end

local ackcc_p, acf = pkt_proto("uet.ack_cc", "UET-PDS ACK with CC")
acf.cc_type = ProtoField.uint8("uet.ack_cc.cc_type", "CC type", base.DEC)
acf.mpr = ProtoField.uint8("uet.ack_cc.mpr", "MPR", base.DEC)
acf.sack_psn_offset = ProtoField.uint16("uet.ack_cc.sack_psn_offset", "SACK PSN offset", base.DEC)
acf.sack_bitmap = ProtoField.bytes("uet.ack_cc.sack_bitmap", "SACK bitmap")
acf.ack_cc_state = ProtoField.bytes("uet.ack_cc.ack_cc_state", "ACK CC state")
ackcc_p.dissector = ack_cc_dissector(ackcc_p, acf)

local acknscc_p, anf = pkt_proto("uet.ack_cc_nscc", "UET-PDS ACK with CC (NSCC)")
anf.cc_type = ProtoField.uint8("uet.ack_cc_nscc.cc_type", "CC type", base.DEC)
anf.mpr = ProtoField.uint8("uet.ack_cc_nscc.mpr", "MPR", base.DEC)
anf.sack_psn_offset = ProtoField.uint16("uet.ack_cc_nscc.sack_psn_offset", "SACK PSN offset", base.DEC)
anf.sack_bitmap = ProtoField.bytes("uet.ack_cc_nscc.sack_bitmap", "SACK bitmap")
anf.ack_cc_state = ProtoField.bytes("uet.ack_cc_nscc.ack_cc_state", "ACK CC state")
acknscc_p.dissector = ack_cc_dissector(acknscc_p, anf)

local ackcr_p, acrf = pkt_proto("uet.ack_cc_credit", "UET-PDS ACK with CC (Credit)")
acrf.cc_type = ProtoField.uint8("uet.ack_cc_credit.cc_type", "CC type", base.DEC)
acrf.mpr = ProtoField.uint8("uet.ack_cc_credit.mpr", "MPR", base.DEC)
acrf.sack_psn_offset = ProtoField.uint16("uet.ack_cc_credit.sack_psn_offset", "SACK PSN offset", base.DEC)
acrf.sack_bitmap = ProtoField.bytes("uet.ack_cc_credit.sack_bitmap", "SACK bitmap")
acrf.ack_cc_state = ProtoField.bytes("uet.ack_cc_credit.ack_cc_state", "ACK CC state")
ackcr_p.dissector = ack_cc_dissector(ackcr_p, acrf)

-- ACK CCX (Table 3-37, 32 bytes)
local ackccx_p, axf = pkt_proto("uet.ack_ccx", "UET-PDS ACK CCX")
axf.ccx_type = ProtoField.uint8("uet.ack_ccx.ccx_type", "CCX type", base.DEC, nil, 0xF0)
axf.mpr = ProtoField.uint8("uet.ack_ccx.mpr", "MPR", base.DEC)
axf.sack_psn_offset = ProtoField.uint16("uet.ack_ccx.sack_psn_offset", "SACK PSN offset", base.DEC)
axf.sack_bitmap = ProtoField.bytes("uet.ack_ccx.sack_bitmap", "SACK bitmap")
axf.ack_cc_state = ProtoField.bytes("uet.ack_ccx.ack_cc_state", "ACK CC state")

function ackccx_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(ackccx_p, tvb())
    local off = add_9bit_prefix(t, tvb, axf, 0)
    t:add(axf.ack_psn_offset, tvb(off, 2))
    t:add(axf.cack_psn, tvb(off + 2, 4))
    t:add(axf.spdcid, tvb(off + 6, 2))
    t:add(axf.dpdcid, tvb(off + 8, 2))
    t:add(axf.ccx_type, tvb(off + 10, 1))
    t:add(axf.mpr, tvb(off + 11, 1))
    t:add(axf.sack_psn_offset, tvb(off + 12, 2))
    t:add(axf.sack_bitmap, tvb(off + 14, 8))
    t:add(axf.ack_cc_state, tvb(off + 22, 8))
end

-- NACK (Table 3-40, 16 bytes)
local nack_p, nkf = pkt_proto("uet.nack", "UET-PDS NACK")
nkf.nack_type = ProtoField.uint8("uet.nack.nack_type", "NACK type", base.DEC, nil, 0x10)
nkf.nack_code = ProtoField.uint8("uet.nack.nack_code", "NACK code", base.DEC)
nkf.vendor_code = ProtoField.uint8("uet.nack.vendor_code", "Vendor code", base.HEX)
nkf.nack_psn = ProtoField.uint32("uet.nack.nack_psn", "NACK PSN", base.DEC)

function nack_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(nack_p, tvb())
    local off = add_9bit_prefix(t, tvb, nkf, 0)
    t:add(nkf.nack_type, tvb(0, 1))
    t:add(nkf.nack_code, tvb(off, 1))
    t:add(nkf.vendor_code, tvb(off + 1, 1))
    t:add(nkf.nack_psn, tvb(off + 2, 4))
    t:add(nkf.spdcid, tvb(off + 6, 2))
    t:add(nkf.dpdcid, tvb(off + 8, 2))
end

-- NACK CCX (Table 3-41, 24 bytes)
local nackccx_p, nxf = pkt_proto("uet.nack_ccx", "UET-PDS NACK CCX")
nxf.nack_type = ProtoField.uint8("uet.nack_ccx.nack_type", "NACK type", base.DEC, nil, 0x10)
nxf.nack_code = ProtoField.uint8("uet.nack_ccx.nack_code", "NACK code", base.DEC)
nxf.vendor_code = ProtoField.uint8("uet.nack_ccx.vendor_code", "Vendor code", base.HEX)
nxf.nack_psn = ProtoField.uint32("uet.nack_ccx.nack_psn", "NACK PSN", base.DEC)
nxf.nccx_type = ProtoField.uint8("uet.nack_ccx.nccx_type", "NCCX type", base.DEC, nil, 0xF0)
nxf.nack_ccx_state2 = ProtoField.bytes("uet.nack_ccx.nack_ccx_state2", "NACK CCX state 2")

function nackccx_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(nackccx_p, tvb())
    local off = add_9bit_prefix(t, tvb, nxf, 0)
    t:add(nxf.nack_type, tvb(0, 1))
    t:add(nxf.nack_code, tvb(off, 1))
    t:add(nxf.vendor_code, tvb(off + 1, 1))
    t:add(nxf.nack_psn, tvb(off + 2, 4))
    t:add(nxf.spdcid, tvb(off + 6, 2))
    t:add(nxf.dpdcid, tvb(off + 8, 2))
    t:add(nxf.nccx_type, tvb(off + 12, 1))
    t:add(nxf.nack_ccx_state2, tvb(off + 13, 7))
end

-- Control Packet (Table 3-38, 16 bytes)
local ctl_p, cf = pkt_proto("uet.control_packet", "UET-PDS Control Packet")
cf.ctl_type = ProtoField.uint16("uet.control_packet.ctl_type", "Control type", base.DEC, nil, 0x07C0)
cf.rsvd_isrod = ProtoField.uint8("uet.control_packet.rsvd_isrod", "isROD", base.DEC, nil, 0x20)
cf.ackreq = ProtoField.uint8("uet.control_packet.ackreq", "ACK requested", base.DEC, nil, 0x10)
cf.syn = ProtoField.uint8("uet.control_packet.syn", "SYN", base.DEC, nil, 0x08)
cf.probe_opaque = ProtoField.uint16("uet.control_packet.probe_opaque", "Probe opaque", base.HEX)
cf.psn = ProtoField.uint32("uet.control_packet.psn", "PSN", base.DEC)

function ctl_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(ctl_p, tvb())
    t:add(cf.type, tvb(0, 1))
    t:add(cf.ctl_type, tvb(0, 2))
    t:add(cf.rsvd_isrod, tvb(0, 1))
    t:add(cf.retrans, tvb(0, 1))
    t:add(cf.ackreq, tvb(0, 1))
    t:add(cf.syn, tvb(0, 1))
    t:add(cf.probe_opaque, tvb(2, 2))
    t:add(cf.psn, tvb(4, 4))
    t:add(cf.spdcid, tvb(8, 2))
    t:add(cf.dpdcid, tvb(10, 2))
end

-- RUDI Request/Response (Table 3-39, 8 bytes)
local rudi_p, dif = pkt_proto("uet.rudi_req_resp", "UET-PDS RUDI Request/Response")
dif.rsvd3 = ProtoField.uint16("uet.rudi_req_resp.rsvd3", "Reserved 3", base.HEX)
dif.pkt_id = ProtoField.uint32("uet.rudi_req_resp.pkt_id", "Packet ID", base.HEX)

function rudi_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(rudi_p, tvb())
    t:add(dif.type, tvb(0, 1))
    t:add(dif.next_hdr, tvb(0, 2))
    t:add(dif.ecn_marked, tvb(0, 1))
    t:add(dif.retrans, tvb(0, 1))
    t:add(dif.rsvd3, tvb(2, 2))
    t:add(dif.pkt_id, tvb(4, 4))
end

-- UUD Request (Table 3-42, 4 bytes)
local uud_p, uf = pkt_proto("uet.uud_req", "UET-PDS UUD Request")
uf.flags = ProtoField.uint8("uet.uud_req.flags", "Flags", base.HEX)
uf.rsvd = ProtoField.uint16("uet.uud_req.rsvd", "Reserved", base.HEX)

function uud_p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(uud_p, tvb())
    t:add(uf.type, tvb(0, 1))
    t:add(uf.next_hdr, tvb(0, 2))
    t:add(uf.flags, tvb(1, 1))
    t:add(uf.rsvd, tvb(2, 2))
end

-- ── SES layers (semantic sublayer; base header + message overlays) ──

local function ses_msg_proto(name, desc)
    local p = Proto(name, desc)
    local f = p.fields
    f.rsvd1 = ProtoField.uint8(name .. ".rsvd1", "Reserved 1", base.HEX, nil, 0xC0)
    f.opcode = ProtoField.uint8(name .. ".opcode", "Opcode", base.DEC, SES_OPS, 0x3F)
    f.version = ProtoField.uint8(name .. ".version", "Version", base.DEC, nil, 0xC0)
    f.message_id = ProtoField.uint16(name .. ".message_id", "Message ID", base.HEX)
    f.ri_generation = ProtoField.uint8(name .. ".ri_generation", "RI generation", base.DEC)
    f.job_id = ProtoField.uint24(name .. ".job_id", "Job ID", base.DEC)
    f.pid_on_fep = ProtoField.uint16(name .. ".pid_on_fep", "PID on FEP", base.DEC, nil, 0x0FFF)
    f.resource_index = ProtoField.uint16(name .. ".resource_index", "Resource index", base.DEC, nil, 0x0FFF)
    return p, f
end

-- SES Base Header (Table 3-8, 3 bytes)
local base_p = Proto("ueses.base", "UET-SES Base Header")
local bf = base_p.fields
bf.rsvd1 = ProtoField.uint8("ueses.base.rsvd1", "Reserved 1", base.HEX, nil, 0xC0)
bf.opcode = ProtoField.uint8("ueses.base.opcode", "Opcode", base.DEC, SES_OPS, 0x3F)
bf.version = ProtoField.uint8("ueses.base.version", "Version", base.DEC, nil, 0xC0)
bf.rsvd2 = ProtoField.uint8("ueses.base.rsvd2", "Reserved 2", base.HEX, nil, 0x3F)
bf.flags = ProtoField.uint8("ueses.base.flags", "Flags", base.HEX)

function base_p.dissector(tvb, pinfo, tree)
    local t = tree:add(base_p, tvb())
    t:add(bf.rsvd1, tvb(0, 1))
    t:add(bf.opcode, tvb(0, 1))
    t:add(bf.version, tvb(1, 1))
    t:add(bf.rsvd2, tvb(1, 1))
    t:add(bf.flags, tvb(2, 1))
end

-- Request messages: the common prefix (12 bytes) + a per-opcode tail.
-- Layer length is the full message size (opcode overlays the base).
local function ses_request(p, f, len, tailfn)
    p.dissector = function(tvb, pinfo, tree)
        pinfo.cols.protocol = "UET-SES"
        local t = tree:add(p, tvb(0, len))
        t:add(f.rsvd1, tvb(0, 1))
        t:add(f.opcode, tvb(0, 1))
        t:add(f.version, tvb(1, 1))
        t:add(f.message_id, tvb(2, 2))
        t:add(f.ri_generation, tvb(4, 1))
        t:add(f.job_id, tvb(5, 3))
        t:add(f.pid_on_fep, tvb(8, 2))
        t:add(f.resource_index, tvb(10, 2))
        if tailfn then tailfn(t, tvb, f) end
    end
end

local req_small_p, rsf = ses_msg_proto("ueses.request_small", "UET-SES Small Request")
rsf.rsvd2 = ProtoField.uint16("ueses.request_small.rsvd2", "Reserved 2", base.HEX)
ses_request(req_small_p, rsf, 20, function(t, tvb, f)
    t:add(f.rsvd2, tvb(12, 2))
end)

local req_medium_p, rmf = ses_msg_proto("ueses.request_medium", "UET-SES Medium Request")
ses_request(req_medium_p, rmf, 32, nil)

local req_std_p, sdf = ses_msg_proto("ueses.request_standard", "UET-SES Standard Request")
sdf.buffer_offset = ProtoField.uint64("ueses.request_standard.buffer_offset", "Buffer offset", base.DEC)
sdf.initiator = ProtoField.uint32("ueses.request_standard.initiator", "Initiator", base.HEX)
sdf.request_length = ProtoField.uint32("ueses.request_standard.request_length", "Request length", base.DEC)
ses_request(req_std_p, sdf, 44, function(t, tvb, f)
    t:add(f.buffer_offset, tvb(12, 8))
    t:add(f.initiator, tvb(20, 4))
    t:add(f.request_length, tvb(32, 4))
end)

local somov_p, sof = ses_msg_proto("ueses.std_som_ov", "UET-SES Standard SOM-OV")
sof.buffer_offset = ProtoField.uint64("ueses.std_som_ov.buffer_offset", "Buffer offset", base.DEC)
sof.initiator = ProtoField.uint32("ueses.std_som_ov.initiator", "Initiator", base.HEX)
ses_request(somov_p, sof, 44, function(t, tvb, f)
    t:add(f.buffer_offset, tvb(12, 8))
    t:add(f.initiator, tvb(20, 4))
end)

local defer_p, df = ses_msg_proto("ueses.defer_send", "UET-SES Deferrable Send")
df.buffer_offset = ProtoField.uint64("ueses.defer_send.buffer_offset", "Buffer offset", base.DEC)
ses_request(defer_p, df, 44, function(t, tvb, f)
    t:add(f.buffer_offset, tvb(12, 8))
end)

local rtr_p, rtf = ses_msg_proto("ueses.ready_to_restart", "UET-SES Ready-To-Restart")
rtf.buffer_offset = ProtoField.uint64("ueses.ready_to_restart.buffer_offset", "Buffer offset", base.DEC)
ses_request(rtr_p, rtf, 44, function(t, tvb, f)
    t:add(f.buffer_offset, tvb(12, 8))
end)

local rendez_p, rvf = ses_msg_proto("ueses.rendezvous_send", "UET-SES Rendezvous Send")
rvf.buffer_offset = ProtoField.uint64("ueses.rendezvous_send.buffer_offset", "Buffer offset", base.DEC)
rvf.initiator = ProtoField.uint32("ueses.rendezvous_send.initiator", "Initiator", base.HEX)
rvf.eager_length = ProtoField.uint32("ueses.rendezvous_send.eager_length", "Eager length", base.DEC)
ses_request(rendez_p, rvf, 40, function(t, tvb, f)
    t:add(f.buffer_offset, tvb(12, 8))
    t:add(f.initiator, tvb(20, 4))
    t:add(f.eager_length, tvb(32, 4))
end)

local common_p, cof = ses_msg_proto("ueses.common", "UET-SES Common Header")
ses_request(common_p, cof, 12, nil)

-- Rendezvous Extension (8 bytes, follows Rendezvous Send sequentially)
local rext_p = Proto("ueses.rendezvous_ext", "UET-SES Rendezvous Extension")
local ref = rext_p.fields
ref.eager_length = ProtoField.uint32("ueses.rendezvous_ext.eager_length", "Eager length", base.DEC)
ref.ri_generation = ProtoField.uint8("ueses.rendezvous_ext.ri_generation", "RI generation", base.DEC)
ref.pid_on_fep = ProtoField.uint16("ueses.rendezvous_ext.pid_on_fep", "PID on FEP", base.DEC, nil, 0x0FFF)
ref.resource_index = ProtoField.uint16("ueses.rendezvous_ext.resource_index", "Resource index", base.DEC, nil, 0x0FFF)

function rext_p.dissector(tvb, pinfo, tree)
    local t = tree:add(rext_p, tvb())
    t:add(ref.eager_length, tvb(0, 4))
    t:add(ref.ri_generation, tvb(4, 1))
    t:add(ref.pid_on_fep, tvb(5, 2))
    t:add(ref.resource_index, tvb(6, 2))
end

-- Atomic Op Overlay/Extension (4 bytes; code 4 = op ext, 13 = cmp-swap)
local ov_p = Proto("ueses.atomic_op_ov", "UET-SES Atomic Op Overlay")
local ovf = ov_p.fields
ovf.atomic_code = ProtoField.uint8("ueses.atomic_op_ov.atomic_code", "Atomic code", base.DEC)
ovf.atomic_datatype = ProtoField.uint8("ueses.atomic_op_ov.atomic_datatype", "Atomic data type", base.DEC)
ovf.semantic_control = ProtoField.uint8("ueses.atomic_op_ov.semantic_control", "Semantic control", base.HEX)
ovf.rsvd2 = ProtoField.uint8("ueses.atomic_op_ov.rsvd2", "Reserved 2", base.HEX)

function ov_p.dissector(tvb, pinfo, tree)
    local t = tree:add(ov_p, tvb())
    t:add(ovf.atomic_code, tvb(0, 1))
    t:add(ovf.atomic_datatype, tvb(1, 1))
    t:add(ovf.semantic_control, tvb(2, 1))
    t:add(ovf.rsvd2, tvb(3, 1))
end

local opext_p = Proto("ueses.atomic_op_ext", "UET-SES Atomic Op Extension")
local oef = opext_p.fields
oef.atomic_code = ProtoField.uint8("ueses.atomic_op_ext.atomic_code", "Atomic code", base.DEC)
oef.atomic_datatype = ProtoField.uint8("ueses.atomic_op_ext.atomic_datatype", "Atomic data type", base.DEC)
oef.semantic_control = ProtoField.uint8("ueses.atomic_op_ext.semantic_control", "Semantic control", base.HEX)
oef.rsvd2 = ProtoField.uint8("ueses.atomic_op_ext.rsvd2", "Reserved 2", base.HEX)

function opext_p.dissector(tvb, pinfo, tree)
    local t = tree:add(opext_p, tvb())
    t:add(oef.atomic_code, tvb(0, 1))
    t:add(oef.atomic_datatype, tvb(1, 1))
    t:add(oef.semantic_control, tvb(2, 1))
    t:add(oef.rsvd2, tvb(3, 1))
end

local cmpx_p = Proto("ueses.atomic_cmpswap_ext", "UET-SES Atomic Compare-and-Swap Extension")
local cxf = cmpx_p.fields
cxf.atomic_code = ProtoField.uint8("ueses.atomic_cmpswap_ext.atomic_code", "Atomic code", base.DEC)
cxf.atomic_datatype = ProtoField.uint8("ueses.atomic_cmpswap_ext.atomic_datatype", "Atomic data type", base.DEC)
cxf.semantic_control = ProtoField.uint8("ueses.atomic_cmpswap_ext.semantic_control", "Semantic control", base.HEX)
cxf.rsvd2 = ProtoField.uint8("ueses.atomic_cmpswap_ext.rsvd2", "Reserved 2", base.HEX)
cxf.compare_value = ProtoField.bytes("ueses.atomic_cmpswap_ext.compare_value", "Compare value")
cxf.swap_value = ProtoField.bytes("ueses.atomic_cmpswap_ext.swap_value", "Swap value")

function cmpx_p.dissector(tvb, pinfo, tree)
    local t = tree:add(cmpx_p, tvb())
    t:add(cxf.atomic_code, tvb(0, 1))
    t:add(cxf.atomic_datatype, tvb(1, 1))
    t:add(cxf.semantic_control, tvb(2, 1))
    t:add(cxf.rsvd2, tvb(3, 1))
    t:add(cxf.compare_value, tvb(4, 16))
    t:add(cxf.swap_value, tvb(20, 16))
end

-- Response family (Table 3-11..3-13). The common response is the 8-byte
-- prefix the other responses overlay.
local function resp_proto(name, desc)
    local p = Proto(name, desc)
    local f = p.fields
    f.list = ProtoField.uint8(name .. ".list", "List", base.DEC, nil, 0xC0)
    f.opcode = ProtoField.uint8(name .. ".opcode", "Opcode", base.DEC, nil, 0x3F)
    f.ver = ProtoField.uint8(name .. ".ver", "Version", base.DEC, nil, 0xC0)
    f.return_code = ProtoField.uint8(name .. ".return_code", "Return code", base.DEC, nil, 0x3F)
    f.message_id = ProtoField.uint16(name .. ".message_id", "Message ID", base.HEX)
    f.ri_generation = ProtoField.uint8(name .. ".ri_generation", "RI generation", base.DEC)
    f.job_id = ProtoField.uint24(name .. ".job_id", "Job ID", base.DEC)
    return p, f
end

local function add_resp_prefix(t, tvb, f)
    t:add(f.list, tvb(0, 1))
    t:add(f.opcode, tvb(0, 1))
    t:add(f.ver, tvb(1, 1))
    t:add(f.return_code, tvb(1, 1))
    t:add(f.message_id, tvb(2, 2))
    t:add(f.ri_generation, tvb(4, 1))
    t:add(f.job_id, tvb(5, 3))
end

local cres_p, crf = resp_proto("ueses.common_response", "UET-SES Common Response")
function cres_p.dissector(tvb, pinfo, tree)
    local t = tree:add(cres_p, tvb())
    add_resp_prefix(t, tvb, crf)
end

local ndata_p, ndf = resp_proto("ueses.nodata_response", "UET-SES No-Data Response")
ndf.modified_length = ProtoField.uint32("ueses.nodata_response.modified_length", "Modified length", base.DEC)
function ndata_p.dissector(tvb, pinfo, tree)
    local t = tree:add(ndata_p, tvb())
    add_resp_prefix(t, tvb, ndf)
    t:add(ndf.modified_length, tvb(8, 4))
end

local wdata_p, wdf = resp_proto("ueses.with_data_response", "UET-SES Response with Data")
wdf.read_request_message_id = ProtoField.uint16("ueses.with_data_response.read_request_message_id", "Read request message ID", base.HEX)
function wdata_p.dissector(tvb, pinfo, tree)
    local t = tree:add(wdata_p, tvb(0, 20))
    add_resp_prefix(t, tvb, wdf)
    t:add(wdf.read_request_message_id, tvb(8, 2))
end

local sdata_p, sdf2 = resp_proto("ueses.small_data_response", "UET-SES Response with Small Data")
sdf2.rsvd1 = ProtoField.uint16("ueses.small_data_response.rsvd1", "Reserved 1", base.HEX, nil, 0xC000)
sdf2.payload_length = ProtoField.uint16("ueses.small_data_response.payload_length", "Payload length", base.DEC, nil, 0x3FFF)
sdf2.rsvd2 = ProtoField.uint8("ueses.small_data_response.rsvd2", "Reserved 2", base.HEX)
function sdata_p.dissector(tvb, pinfo, tree)
    local t = tree:add(sdata_p, tvb(0, 12))
    t:add(sdf2.list, tvb(0, 1))
    t:add(sdf2.opcode, tvb(0, 1))
    t:add(sdf2.ver, tvb(1, 1))
    t:add(sdf2.return_code, tvb(1, 1))
    t:add(sdf2.rsvd1, tvb(2, 2))
    t:add(sdf2.payload_length, tvb(2, 2))
    t:add(sdf2.rsvd2, tvb(4, 1))
    t:add(sdf2.job_id, tvb(5, 3))
end

-- ── UET dispatcher (UDP 4793) ──
-- The PDS packet OVERLAYS the prologue (its first 2 bytes re-describe
-- the prologue's type/flags), so the packet starts at the prologue's
-- own offset; the SES chain follows sequentially at the packet's end.
local PKT_LAYER = {
    [2] = { proto = "uet.rud_rod_request", len = 12 },
    [3] = { proto = "uet.rud_rod_request", len = 12 },
    [4] = { proto = "uet.rudi_req_resp", len = 8 },
    [5] = { proto = "uet.rudi_req_resp", len = 8 },
    [6] = { proto = "uet.uud_req", len = 4 },
    [7] = { proto = "uet.ack", len = 12 },
    [8] = { proto = "uet.ack_cc", len = 32 },
    [9] = { proto = "uet.ack_ccx", len = 32 },
    [10] = { proto = "uet.nack", len = 16 },
    [11] = { proto = "uet.control_packet", len = 16 },
    [12] = { proto = "uet.nack_ccx", len = 24 },
    [13] = { proto = "uet.rud_rod_request_cc", len = 16 },
    [14] = { proto = "uet.rud_rod_request_cc", len = 16 },
}
local ACK_TYPES = { [7] = true, [8] = true, [9] = true }

-- SES message table: opcode → { layer, len, is_request }
local SES_LAYER = {
    [0] = { proto = "ueses.common", len = 12 },
    [1] = { proto = "ueses.request_medium", len = 32 },
    [2] = { proto = "ueses.request_small", len = 20 },
    [3] = { proto = "ueses.request_standard", len = 44 },
    [5] = { proto = "ueses.std_som_ov", len = 44 },
    [6] = { proto = "ueses.rendezvous_send", len = 40 },
    [8] = { proto = "ueses.defer_send", len = 44 },
    [12] = { proto = "ueses.ready_to_restart", len = 44 },
}

local uet = Proto("uet", "Ultra Ethernet Transport (UET)")

function uet.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "UET"
    local t = tree:add(uet, tvb())

    -- Entropy header (4 bytes; a truncated payload with only the entropy
    -- header still claims its layer — the entropy-only template)
    if tvb:len() < 4 then return 0 end
    Dissector.get("uet.entropy"):call(tvb(0, 4):tvb("UET"), pinfo, tree)
    if tvb:len() < 6 then return tvb:len() end

    -- Prologue (2 bytes)
    Dissector.get("uet.pds_prologue"):call(tvb(4, 2):tvb("UET"), pinfo, tree)
    local typ = prologue_type(tvb, 4)

    -- PDS packet layer (overlays the prologue: starts at offset 4)
    local pkt_start = 4
    local off = pkt_start
    local layer = PKT_LAYER[typ]
    local pkt_len = 0
    if layer and tvb:len() >= off + layer.len then
        Dissector.get(layer.proto):call(tvb(off, layer.len):tvb("UET"), pinfo, tree)
        pkt_len = layer.len
    end
    off = off + pkt_len

    -- ACK-CC sub-dispatch: cc_type 2 = NSCC, 1 = Credit (byte 14 of the
    -- ACK-CC layer restates cc_type at its own offset 96 bits + 8)
    if typ == 8 and pkt_len == 32 and tvb:len() >= pkt_start + 13 then
        local cc_type = bit.rshift(bit.band(tvb(pkt_start + 12, 1):uint(), 0xF0), 4)
        -- cc_type (Table 3-36): 0 = NSCC, 1 = Credit (2 = the bare
        -- ACK-CC overlay itself — no extra layer)
        if cc_type == 0 then
            Dissector.get("uet.ack_cc_nscc"):call(tvb(pkt_start, 32):tvb("UET"), pinfo, tree)
        elseif cc_type == 1 then
            Dissector.get("uet.ack_cc_credit"):call(tvb(pkt_start, 32):tvb("UET"), pinfo, tree)
        end
    end

    -- SES chain after the packet
    if off + 3 <= tvb:len() then
        Dissector.get("ueses.base"):call(tvb(off, 3):tvb("UET-SES"), pinfo, tree)
        local opcode = bit.band(tvb(off, 1):uint(), 0x3F)
        local msg = SES_LAYER[opcode]
        local ses_len = 0
        -- Request-side messages follow RUD/UUD/RUDI packets; opcode 0
        -- after an ACK-family packet is a RESPONSE (common response is
        -- the base the specific responses overlay)
        if (typ == 7 or typ == 8 or typ == 9 or typ == 10 or typ == 12) then
            msg = nil
        end
        if msg and tvb:len() >= off + msg.len then
            Dissector.get(msg.proto):call(tvb(off, msg.len):tvb("UET-SES"), pinfo, tree)
            ses_len = msg.len
        else
            -- Response family (follows ACK-family packets): common
            -- response 8B + the specific response overlay
            local resp_opcode = bit.band(tvb(off, 1):uint(), 0x3F)
            local resp_ok = (resp_opcode == 0 or resp_opcode == 1 or resp_opcode == 2 or resp_opcode == 3)
                and (ACK_TYPES[typ] or typ == 10 or typ == 12 or typ == 11)
            if resp_ok and tvb:len() >= off + 8 then
                Dissector.get("ueses.common_response"):call(tvb(off, 8):tvb("UET-SES"), pinfo, tree)
                ses_len = 8
                if tvb:len() >= off + 12 then
                    if resp_opcode == 0 then
                        Dissector.get("ueses.nodata_response"):call(tvb(off, 12):tvb("UET-SES"), pinfo, tree)
                        ses_len = 12
                    elseif resp_opcode == 2 then
                        Dissector.get("ueses.with_data_response"):call(tvb(off, 20):tvb("UET-SES"), pinfo, tree)
                        ses_len = 20
                    elseif resp_opcode == 3 then
                        Dissector.get("ueses.small_data_response"):call(tvb(off, 12):tvb("UET-SES"), pinfo, tree)
                        ses_len = 12
                    end
                end
            end
        end
        off = off + ses_len

        -- Atomic extensions after a standard request (OV → ext/cmp-swap)
        if opcode == 3 and off + 4 <= tvb:len() then
            Dissector.get("ueses.atomic_op_ov"):call(tvb(off, 4):tvb("UET-SES"), pinfo, tree)
            local code = tvb(off, 1):uint()
            if code == 4 then
                Dissector.get("ueses.atomic_op_ext"):call(tvb(off, 4):tvb("UET-SES"), pinfo, tree)
            elseif code == 13 then
                Dissector.get("ueses.atomic_cmpswap_ext"):call(tvb(off, 36):tvb("UET-SES"), pinfo, tree)
            end
        end

        -- Rendezvous extension after Rendezvous Send
        if opcode == 6 and ses_len == 40 and off + 8 <= tvb:len() then
            Dissector.get("ueses.rendezvous_ext"):call(tvb(off, 8):tvb("UET-SES"), pinfo, tree)
        end
    end

    return tvb:len()
end

-- ── SUE (Scale-Up Ethernet, UDP 3333) ──
local sue_v = Proto("sue.version_ov", "SUE Version Overlay")
local svf = sue_v.fields
svf.ver = ProtoField.uint8("sue.version_ov.ver", "Version", base.DEC, nil, 0xC0)
svf.rsvd = ProtoField.uint8("sue.version_ov.rsvd", "Reserved", base.HEX, nil, 0x3F)

local function sue_rh_proto(name, desc)
    local p = Proto(name, desc)
    local f = p.fields
    f.ver = ProtoField.uint8(name .. ".ver", "Version", base.DEC, nil, 0xC0)
    f.op = ProtoField.uint8(name .. ".op", "Opcode", base.DEC, nil, 0x30)
    f.rsvd1 = ProtoField.uint8(name .. ".rsvd1", "Reserved 1", base.HEX, nil, 0x0C)
    f.xpuid = ProtoField.uint16(name .. ".xpuid", "XPU ID", base.DEC, nil, 0x03FF)
    f.seq_num = ProtoField.uint16(name .. ".seq_num", "Sequence number", base.DEC)
    f.vc = ProtoField.uint16(name .. ".vc", "VC", base.DEC, nil, 0xC000)
    f.rsvd2 = ProtoField.uint16(name .. ".rsvd2", "Reserved 2", base.HEX, nil, 0x3C00)
    f.partition = ProtoField.uint16(name .. ".partition", "Partition", base.DEC, nil, 0x03FF)
    f.psn = ProtoField.uint16(name .. ".psn", "PSN", base.DEC)
    return p, f
end

local function sue_rh_dissect(p, f)
    return function(tvb, pinfo, tree)
        local t = tree:add(p, tvb())
        t:add(f.ver, tvb(0, 1))
        t:add(f.op, tvb(0, 1))
        t:add(f.rsvd1, tvb(0, 1))
        t:add(f.xpuid, tvb(0, 2))
        t:add(f.seq_num, tvb(2, 2))
        t:add(f.vc, tvb(4, 2))
        t:add(f.rsvd2, tvb(4, 2))
        t:add(f.partition, tvb(4, 2))
        t:add(f.psn, tvb(6, 2))
    end
end

local sue_op_p, sof2 = sue_rh_proto("sue.opcode_ov", "SUE Opcode Overlay")
sue_op_p.dissector = sue_rh_dissect(sue_op_p, sof2)
local sue_rh_p, srf = sue_rh_proto("sue.reliability", "SUE Reliability Header")
sue_rh_p.dissector = sue_rh_dissect(sue_rh_p, srf)

local sue = Proto("sue", "Scale-Up Ethernet (SUE)")

function sue.dissector(tvb, pinfo, tree)
    if tvb:len() < 1 then return 0 end
    pinfo.cols.protocol = "SUE"
    local t = tree:add(sue, tvb())
    local vt = tree:add(sue_v, tvb(0, 1))
    vt:add(svf.ver, tvb(0, 1))
    vt:add(svf.rsvd, tvb(0, 1))
    if tvb:len() >= 8 then
        local op = bit.rshift(bit.band(tvb(0, 1):uint(), 0x30), 4)
        if op ~= 0 then
            Dissector.get("sue.opcode_ov"):call(tvb(0, 8):tvb("SUE"), pinfo, tree)
        else
            Dissector.get("sue.reliability"):call(tvb(0, 8):tvb("SUE"), pinfo, tree)
        end
    end
    return tvb:len()
end

-- ── SUNH (Scale-Up Network Header, EtherType 0x885B) ──
local sunh = Proto("sunh", "Scale-Up Network Header (SUNH)")
local snf = sunh.fields
snf.diff_serv = ProtoField.uint8("sunh.diff_serv", "DiffServ", base.HEX, nil, 0xF8)
snf.ecn = ProtoField.uint8("sunh.ecn", "ECN", base.DEC, nil, 0x07)
snf.next_header = ProtoField.uint8("sunh.next_header", "Next header", base.DEC)
snf.hop_limit = ProtoField.uint16("sunh.hop_limit", "Hop limit", base.DEC, nil, 0xF000)
snf.flow_label = ProtoField.uint16("sunh.flow_label", "Flow label", base.HEX, nil, 0x0FFF)
snf.saddr = ProtoField.uint16("sunh.saddr", "Source address", base.HEX)
snf.daddr = ProtoField.uint16("sunh.daddr", "Destination address", base.HEX)

function sunh.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SUNH"
    local t = tree:add(sunh, tvb(0, 8))
    t:add(snf.diff_serv, tvb(0, 1))
    t:add(snf.ecn, tvb(0, 1))
    t:add(snf.next_header, tvb(1, 1))
    t:add(snf.hop_limit, tvb(2, 2))
    t:add(snf.flow_label, tvb(2, 2))
    t:add(snf.saddr, tvb(4, 2))
    t:add(snf.daddr, tvb(6, 2))
    if tvb:len() > 8 then
        local nh = tvb(1, 1):uint()
        if nh == 17 then
            Dissector.get("udp"):call(tvb(8):tvb("SUNH"), pinfo, tree)
        else
            local dt = tree:add(sunh, tvb(8))
            dt:set_text("Payload (next header " .. nh .. ")")
        end
    end
    return tvb:len()
end

-- ── Registrations ──
DissectorTable.get("udp.port"):add(4793, uet)
DissectorTable.get("udp.port"):add(3333, sue)
DissectorTable.get("ethertype"):add(0x885B, sunh)
