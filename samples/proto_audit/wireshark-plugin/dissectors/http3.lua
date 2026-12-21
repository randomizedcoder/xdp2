-- http3.lua — Wireshark Lua dissector for HTTP/3 bare frame payloads
-- (namespaced "http3.frames")
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: RFC 9114 §7.2.4 SETTINGS frame + RFC 9000 §16 QUIC
-- varints. A bare h3 payload begins with frames; the first frame on a
-- control stream is SETTINGS (type 0x04). This models the 7-byte
-- prefix: type, length, setting id 6 (max header list size) and a
-- 4-byte-form varint value (0x80 marker + 30-bit payload).
--
-- Registration: name registration (pattern 1, exported_pdu) under the
-- NAMESPACED name "http3.frames" — a Lua Proto("http3") cannot
-- coexist with the stock HTTP/3 dissector ("there cannot be two
-- protocols with the same name"), and the stock dissector needs a
-- QUIC conversation to dissect, so the exported_pdu DISSECTOR_NAME
-- points here instead. The name-table .tshark() slot matches.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_http3"] then return end
_G["_proto_audit_pack_http3"] = true
local p = Proto("http3.frames", "HTTP/3 frames (RFC 9114)")

local FRAME_TYPES = {
    [0x00] = "DATA",
    [0x01] = "HEADERS",
    [0x04] = "SETTINGS",
    [0x05] = "DATA_BLOCKED",
    [0x06] = "QPACK_CAP",
    [0x0c] = "MAX_HEADER_LIST_SIZE",
}

local f_ftype = ProtoField.uint8("http3.frames.frame_type", "Frame type", base.HEX, FRAME_TYPES)
local f_flen  = ProtoField.uint8("http3.frames.frame_length", "Frame length", base.DEC)
local f_sid   = ProtoField.uint8("http3.frames.setting_id", "Setting ID", base.DEC)
local f_sval  = ProtoField.uint32("http3.frames.setting_value", "Setting value", base.HEX)

p.fields = { f_ftype, f_flen, f_sid, f_sval }

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 7 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 7), "HTTP/3 SETTINGS frame")

    t:add(f_ftype, buffer(0, 1))
    t:add(f_flen, buffer(1, 1))
    t:add(f_sid, buffer(2, 1))
    t:add(f_sval, buffer(3, 4))
    return 7
end
