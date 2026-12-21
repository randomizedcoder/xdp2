-- rmon.lua — Wireshark Lua dissector for RMON
-- (Remote Network Monitoring, RFC 2819)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: RMON has no wire format of its own — probes are polled
-- via SNMP, and the event table's alarmNotification is raised as an
-- SNMPv1 trap (RFC 2819 §3.2.7). This dissector models that framing:
-- the 14-byte SNMPv1 message prefix — SEQUENCE (30), length, INTEGER
-- version 0, OCTET STRING community "public", Trap-PDU tag (A4).
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "rmon", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no "rmon" dissector.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_rmon"] then return end
_G["_proto_audit_pack_rmon"] = true
local p = Proto("rmon", "RMON (RFC 2819)")

local f_seq  = ProtoField.uint8("rmon.seq_tag", "SEQUENCE tag", base.HEX)
local f_seql = ProtoField.uint8("rmon.seq_len", "Message length", base.DEC)
local f_vtag = ProtoField.uint8("rmon.version_tag", "INTEGER tag", base.HEX)
local f_vlen = ProtoField.uint8("rmon.version_len", "Version length", base.DEC)
local f_ver  = ProtoField.uint8("rmon.version", "SNMP version", base.DEC)
local f_ctag = ProtoField.uint8("rmon.community_tag", "OCTET STRING tag", base.HEX)
local f_clen = ProtoField.uint8("rmon.community_len", "Community length", base.DEC)
local f_comm_hi = ProtoField.uint32("rmon.community_hi", "Community (hi)", base.ASCII)
local f_comm_lo = ProtoField.uint16("rmon.community_lo", "Community (lo)", base.ASCII)
local f_pdu  = ProtoField.uint8("rmon.pdu_tag", "PDU tag (A4 = Trap)", base.HEX)

p.fields = {
    f_seq, f_seql, f_vtag, f_vlen, f_ver, f_ctag, f_clen, f_comm_hi, f_comm_lo, f_pdu,
}

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 14 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 14), "RMON event notification (SNMPv1 trap)")

    t:add(f_seq, buffer(0, 1))
    t:add(f_seql, buffer(1, 1))
    t:add(f_vtag, buffer(2, 1))
    t:add(f_vlen, buffer(3, 1))
    t:add(f_ver, buffer(4, 1))
    t:add(f_ctag, buffer(5, 1))
    t:add(f_clen, buffer(6, 1))
    t:add(f_comm_hi, buffer(7, 4))
    t:add(f_comm_lo, buffer(11, 2))
    t:add(f_pdu, buffer(13, 1))
    return 14
end
