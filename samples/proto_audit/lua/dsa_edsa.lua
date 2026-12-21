-- dsa_edsa.lua — Wireshark Lua dissectors for the Marvell DSA tag family
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: Linux net/dsa/tag_dsa.c (the wire formats proto-audit's
-- kernel-fallback IR defs are curated from; see specs/dsa.md and
-- src/generator/pcap/embedded.rs). Stock Wireshark 4.6 has no Marvell
-- DSA dissector (the only "dsa" handlers are WiMax mac_mgmt_msg_dsa_*, a
-- different protocol family entirely).
--
-- Wire formats (kernel tag_dsa.c header comment):
--
--   Regular DSA: | DA | SA | DSA tag (4) | inner ET | payload ...
--   (the tag occupies the frame's ethertype slot — a raw regular-DSA
--   frame has no ethertype a dissector table could match, so proto-audit
--   models the 4-byte tag as an UpperPDU payload instead)
--
--   EDSA:        | DA | SA | 0xDADA | 0x0000 | DSA tag (4) | inner ET | payload ...
--
-- The DSA tag's 4 bytes (per the kernel's dsa_xmit_ll/dsa_rcv_ll):
--   byte 0: cmd(2) | tagged(1) | dev(5)
--   byte 1: port(5) | trunk/code[2](1) | code[1]/rsvd(1) | cfi(1)
--   byte 2: rsvd(3) | code[0]/cfi(1) | vid[11:8](4)
--   byte 3: vid[7:0]
--
-- Registration:
--   "dsa"  — name registration only (pattern 1, exported_pdu): the UpperPDU
--            templates/synthesized captures carry DISSECTOR_NAME = "dsa",
--            resolved by find_dissector() in packet-exported_pdu.c.
--   "edsa" — EtherType table 0xDADA (pattern 3, the first ethertype-table
--            Lua registration in the audit).


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_dsa_edsa"] then return end
_G["_proto_audit_pack_dsa_edsa"] = true
local DSA_CMDS = {
    [0x00] = "To CPU",
    [0x01] = "From CPU",
    [0x02] = "To Sniffer",
    [0x03] = "Forward",
}

local DSA_CODES = {
    [0x00] = "Management trap",
    [0x01] = "Frame to register",
    [0x02] = "IGMP/MLD trap",
    [0x03] = "Policy trap",
    [0x04] = "ARP mirror",
    [0x05] = "Policy mirror",
}

-- ── DSA (4-byte tag, exported_pdu-routed) ──────────────────────────────────

local p_dsa = Proto("dsa", "Marvell DSA tag")

local f_cmd    = ProtoField.uint8("dsa.cmd", "Command", base.HEX, DSA_CMDS, 0xC0)
local f_tagged = ProtoField.bool("dsa.tagged", "Tagged (was 802.1Q)", 8, nil, 0x20)
local f_dev    = ProtoField.uint8("dsa.dev", "Device", base.DEC, nil, 0x1F)
local f_port   = ProtoField.uint16("dsa.port", "Port", base.DEC, nil, 0x00F8)
local f_trunk  = ProtoField.bool("dsa.trunk", "Trunk (TO_CPU: code[2])", 8, nil, 0x04)
local f_cfi    = ProtoField.bool("dsa.cfi", "CFI", 8, nil, 0x01)
local f_code   = ProtoField.uint8("dsa.code", "TO_CPU code", base.HEX, DSA_CODES, 0x06)
local f_vid    = ProtoField.uint16("dsa.vid", "VID", base.HEX, nil, 0x0FFF)

p_dsa.fields = { f_cmd, f_tagged, f_dev, f_port, f_trunk, f_cfi, f_code, f_vid }

function p_dsa.dissector(buffer, pinfo, tree)
    if buffer:len() < 4 then return 0 end

    pinfo.cols.protocol = p_dsa.name
    local t = tree:add(p_dsa, buffer(0, 4), "Marvell DSA tag")

    t:add(f_cmd, buffer(0, 1))
    t:add(f_tagged, buffer(0, 1))
    t:add(f_dev, buffer(0, 1))
    t:add(f_port, buffer(0, 2))
    t:add(f_trunk, buffer(1, 1))
    t:add(f_code, buffer(1, 1))
    t:add(f_cfi, buffer(1, 1))
    t:add(f_vid, buffer(2, 2))
    return 4
end

-- ── EDSA (EtherType 0xDADA) ────────────────────────────────────────────────

local p_edsa = Proto("edsa", "Marvell EDSA (Extended DSA tag)")

local f_e_rsvd  = ProtoField.uint16("edsa.rsvd", "Reserved (zero bytes)", base.HEX)
local f_e_cmd   = ProtoField.uint8("edsa.cmd", "Command", base.HEX, DSA_CMDS, 0xC0)
local f_e_tagged = ProtoField.bool("edsa.tagged", "Tagged (was 802.1Q)", 8, nil, 0x20)
local f_e_dev   = ProtoField.uint8("edsa.dev", "Device", base.DEC, nil, 0x1F)
local f_e_port  = ProtoField.uint16("edsa.port", "Port", base.DEC, nil, 0x00F8)
local f_e_trunk = ProtoField.bool("edsa.trunk", "Trunk (TO_CPU: code[2])", 8, nil, 0x04)
local f_e_cfi   = ProtoField.bool("edsa.cfi", "CFI", 8, nil, 0x01)
local f_e_code  = ProtoField.uint8("edsa.code", "TO_CPU code", base.HEX, DSA_CODES, 0x06)
local f_e_vid   = ProtoField.uint16("edsa.vid", "VID", base.HEX, nil, 0x0FFF)
local f_e_etype = ProtoField.uint16("edsa.ether_type", "Inner EtherType", base.HEX)

p_edsa.fields = {
    f_e_rsvd, f_e_cmd, f_e_tagged, f_e_dev, f_e_port,
    f_e_trunk, f_e_cfi, f_e_code, f_e_vid, f_e_etype,
}

function p_edsa.dissector(buffer, pinfo, tree)
    if buffer:len() < 8 then return 0 end

    pinfo.cols.protocol = p_edsa.name
    local t = tree:add(p_edsa, buffer(0, 8), "Marvell EDSA tag")

    t:add(f_e_rsvd, buffer(0, 2))
    t:add(f_e_cmd, buffer(2, 1))
    t:add(f_e_tagged, buffer(2, 1))
    t:add(f_e_dev, buffer(2, 1))
    t:add(f_e_port, buffer(2, 2))
    t:add(f_e_trunk, buffer(3, 1))
    t:add(f_e_code, buffer(3, 1))
    t:add(f_e_cfi, buffer(3, 1))
    t:add(f_e_vid, buffer(4, 2))
    t:add(f_e_etype, buffer(6, 2))

    -- Chainable: the inner ethertype dispatches the encapsulated protocol
    -- (kernel dsa_rcv: strip [0xDADA][0x0000][tag], the inner ethertype
    -- becomes the frame's ethertype).
    local etype = buffer(6, 2):uint()
    if buffer:len() > 8 then
        local inner = buffer(8):tvb("EDSA payload")
        DissectorTable.get("ethertype"):try(etype, inner, pinfo, tree)
    end
    return 8
end

DissectorTable.get("ethertype"):add(0xDADA, p_edsa)
