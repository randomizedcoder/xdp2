-- est.lua — Wireshark Lua dissector for EST
-- (Enrollment over Secure Transport, RFC 7030)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: the DER prefix of an EST /simpleenroll response — a
-- CMS ContentInfo of type signedData (RFC 5652 §3): SEQUENCE (30),
-- long-form length (82), length16, OID tag+length (06 09) and the
-- 1.2.840.113549.1.7.2 (signedData) object identifier — 15 bytes.
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "est", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no EST dissector.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_est"] then return end
_G["_proto_audit_pack_est"] = true
local p = Proto("est", "EST (RFC 7030)")

local f_seq  = ProtoField.uint8("est.seq_tag", "SEQUENCE tag", base.HEX)
local f_lenm = ProtoField.uint8("est.len_marker", "Length marker (long form)", base.HEX)
local f_len  = ProtoField.uint16("est.length", "Content length", base.DEC)
local f_oidt = ProtoField.uint8("est.oid_tag", "OID tag", base.HEX)
local f_oidl = ProtoField.uint8("est.oid_len", "OID length", base.DEC)
local f_oidh = ProtoField.uint24("est.oid_hi", "OID 1.2.840... (hi)", base.HEX)
local f_oidl2 = ProtoField.uint32("est.oid_lo_hi", "OID ...549.1.7.2 (hi)", base.HEX)
local f_oidl3 = ProtoField.uint16("est.oid_lo_lo", "OID ...549.1.7.2 (lo)", base.HEX)

p.fields = { f_seq, f_lenm, f_len, f_oidt, f_oidl, f_oidh, f_oidl2, f_oidl3 }

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 15 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 15), "EST response (CMS ContentInfo)")

    t:add(f_seq, buffer(0, 1))
    t:add(f_lenm, buffer(1, 1))
    t:add(f_len, buffer(2, 2))
    t:add(f_oidt, buffer(4, 1))
    t:add(f_oidl, buffer(5, 1))
    t:add(f_oidh, buffer(6, 3))
    t:add(f_oidl2, buffer(9, 4))
    t:add(f_oidl3, buffer(13, 2))
    return 15
end
