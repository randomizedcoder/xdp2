-- opc_da.lua — Wireshark Lua dissector for OPC Data Access
-- (the DCE RPC transport preamble)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: DCE 1.1 RPC (The Open Group C706, §12.5.1) connection
-- request header — every OPC-DA session (OPC Foundation "OPC Data
-- Access" specification; license-blocked, see specs/opc_da.md) opens
-- with a version-5.0 RPC bind. All fields little-endian (data_rep
-- 0x1000 = little-endian, ASCII, IEEE float).
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "opc-da", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no OPC-DA dissector (its DCE-RPC dissector
-- registers only in the TCP 135 conversation, never by name).


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_opc_da"] then return end
_G["_proto_audit_pack_opc_da"] = true
local p = Proto("opc-da", "OPC Data Access (DCE RPC bind)")

local PACKET_TYPES = {
    [0x00] = "Request",
    [0x02] = "Response",
    [0x0B] = "Bind",
    [0x0C] = "Bind Ack",
    [0x0D] = "Bind Nak",
    [0x11] = "Alter Context",
    [0x12] = "Alter Context Resp",
}

local f_verm  = ProtoField.uint8("opc-da.version_major", "RPC version major", base.DEC)
local f_vermn = ProtoField.uint8("opc-da.version_minor", "RPC version minor", base.DEC)
local f_ptype = ProtoField.uint8("opc-da.packet_type", "Packet type", base.DEC, PACKET_TYPES)
local f_flags = ProtoField.uint8("opc-da.flags", "Flags", base.HEX)
local f_drep  = ProtoField.uint16("opc-da.data_rep", "Data representation", base.HEX)
local f_flen  = ProtoField.uint16("opc-da.frag_length", "Fragment length", base.DEC)
local f_alen  = ProtoField.uint16("opc-da.auth_length", "Auth length", base.DEC)
local f_callid = ProtoField.uint32("opc-da.call_id", "Call ID", base.DEC)

p.fields = {
    f_verm, f_vermn, f_ptype, f_flags, f_drep, f_flen, f_alen, f_callid,
}

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 14 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 14), "OPC DA (DCE RPC bind request)")

    t:add(f_verm, buffer(0, 1))
    t:add(f_vermn, buffer(1, 1))
    t:add(f_ptype, buffer(2, 1))
    t:add(f_flags, buffer(3, 1))
    -- DCE RPC integers are little-endian (data_rep 0x1000): ProtoField
    -- uint16/uint32 extract big-endian, so pass the le_uint() value
    -- drep itself is read big-endian (C706 §14): wire bytes 10 00 = 0x1000
    t:add(f_drep, buffer(4, 2))
    t:add(f_flen, buffer(6, 2), buffer(6, 2):le_uint())
    t:add(f_alen, buffer(8, 2), buffer(8, 2):le_uint())
    t:add(f_callid, buffer(10, 4), buffer(10, 4):le_uint())
    return 14
end
