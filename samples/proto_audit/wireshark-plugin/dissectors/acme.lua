-- acme.lua — Wireshark Lua dissector for ACME
-- (Automatic Certificate Management Environment, RFC 8555)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: the fixed prefix of an ACME request POST body — the
-- flattened JSON serialization of a JWS (RFC 8555 §6.2), whose first
-- member is always "protected" (13 bytes: {"protected":). The JWS
-- payload/signature members are variable-length JSON that follows.
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "acme", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no ACME dissector.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_acme"] then return end
_G["_proto_audit_pack_acme"] = true
local p = Proto("acme", "ACME (RFC 8555)")

local f_preamble1 = ProtoField.uint64("acme.preamble1", "Protected member (prefix 1)", base.HEX)
local f_preamble2a = ProtoField.uint32("acme.preamble2a", "Protected member (prefix 2a)", base.HEX)
local f_preamble2b = ProtoField.uint8("acme.preamble2b", "Protected member (prefix 2b)", base.HEX)

p.fields = { f_preamble1, f_preamble2a, f_preamble2b }

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 13 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 13), "ACME request (JWS flattened JSON)")

    t:add(f_preamble1, buffer(0, 8))
    t:add(f_preamble2a, buffer(8, 4))
    t:add(f_preamble2b, buffer(12, 1))
    return 13
end
