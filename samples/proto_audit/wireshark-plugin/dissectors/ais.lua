-- ais.lua — Wireshark Lua dissector for AIS (Automatic Identification
-- System) broadcast messages
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: ITU-R M.1371-5, Annex 2 (Message 1: Position Report
-- Class A — 168 bits). The 16 IR fields (src/generator/pcap/
-- embedded.rs) tile the message exactly; this dissector splits them
-- byte-granularly (the audit's split-aware comparison covers the
-- different granularity, the GUE pattern).
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "ais", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no "ais" dissector.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_ais"] then return end
_G["_proto_audit_pack_ais"] = true
local p = Proto("ais", "AIS (Automatic Identification System)")

local f_msg_id  = ProtoField.uint8("ais.msg_id", "Message ID", base.DEC, nil, 0xFC)
local f_repeat = ProtoField.uint8("ais.repeat", "Repeat indicator", base.DEC, nil, 0x03)
local f_mmsi   = ProtoField.uint32("ais.mmsi", "User ID (MMSI)", base.DEC, nil, 0x3FFFFFFF)
local f_nav    = ProtoField.uint8("ais.nav_status", "Navigational status", base.DEC, nil, 0xC0)
local f_rot    = ProtoField.uint16("ais.rot", "Rate of turn", base.DEC, nil, 0x3FC0)
local f_sog    = ProtoField.uint16("ais.sog", "Speed over ground (x10 kn)", base.DEC, nil, 0x03FC)
local f_acc    = ProtoField.uint8("ais.pos_acc", "Position accuracy (1 = DGPS)", base.DEC, nil, 0x04)
local f_lon    = ProtoField.uint32("ais.longitude", "Longitude (1/10000 min)", base.DEC, nil, 0x03FFFFFF)
local f_lat    = ProtoField.uint32("ais.latitude", "Latitude (1/10000 min)", base.DEC, nil, 0x7FFFFFFF)
local f_cog    = ProtoField.uint16("ais.cog", "Course over ground (x10 deg)", base.DEC, nil, 0x0FFF)
local f_head   = ProtoField.uint16("ais.true_heading", "True heading", base.DEC, nil, 0xFE00)
local f_ts     = ProtoField.uint8("ais.timestamp", "Time stamp (sec)", base.DEC, nil, 0x7E)
local f_rnd    = ProtoField.uint16("ais.special_manoeuvre", "Special manoeuvre", base.DEC, nil, 0x8001)
local f_raim   = ProtoField.uint8("ais.raim", "RAIM flag", base.DEC, nil, 0x08)
local f_comm_hi = ProtoField.uint8("ais.comm_state_hi", "Communication state (SOTDMA, hi)", base.HEX, nil, 0x07)
local f_comm_lo = ProtoField.uint16("ais.comm_state_lo", "Communication state (SOTDMA, lo)", base.HEX)

p.fields = {
    f_msg_id, f_repeat, f_mmsi, f_nav, f_rot, f_sog, f_acc, f_lon,
    f_lat, f_cog, f_head, f_ts, f_rnd, f_raim, f_comm_hi, f_comm_lo,
}

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 21 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(0, 21), "AIS position report (Message 1)")

    t:add(f_msg_id, buffer(0, 1))
    t:add(f_repeat, buffer(0, 1))
    t:add(f_mmsi, buffer(1, 4))
    t:add(f_nav, buffer(4, 1))
    t:add(f_rot, buffer(5, 2))
    t:add(f_sog, buffer(6, 2))
    t:add(f_acc, buffer(7, 1))
    t:add(f_lon, buffer(7, 4))
    t:add(f_lat, buffer(11, 4))
    t:add(f_cog, buffer(14, 2))
    t:add(f_head, buffer(16, 2))
    t:add(f_ts, buffer(17, 1))
    t:add(f_rnd, buffer(17, 2))
    t:add(f_raim, buffer(18, 1))
    t:add(f_comm_hi, buffer(18, 1))
    t:add(f_comm_lo, buffer(19, 2))
    return 21
end
