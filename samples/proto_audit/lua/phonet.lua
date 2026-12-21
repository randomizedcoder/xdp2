-- phonet.lua — Wireshark Lua dissector for Phonet (Nokia PaHo protocol)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: Linux include/uapi/linux/phonet.h (struct phonethdr),
-- cross-checked against Documentation/networking/phonet.rst (kernel 7.0
-- tree). Curated field reference: specs/phonet.md.
--
-- Registration: name registration only (pattern 1, exported_pdu): the
-- UpperPDU templates/synthesized captures carry DISSECTOR_NAME =
-- "phonet", resolved by find_dissector() in packet-exported_pdu.c.
-- Stock Wireshark 4.6 has no Phonet dissector ("phonet" resolves to
-- nothing in -G dissectors), even though proto-audit's name table has
-- carried the mapping since the kernel extraction found phonethdr.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_phonet"] then return end
_G["_proto_audit_pack_phonet"] = true
local p = Proto("phonet", "Phonet (Nokia PaHo)")

-- Resource identifiers worth naming (include/uapi/linux/phonet.h)
local RESOURCES = {
    [0x00] = "Data / unspecified",
    [0xD9] = "Software update service",
    [0xF0] = "Common message (PN_COMMGR)",
}

local f_rdev   = ProtoField.uint8("phonet.rdev", "Destination device", base.HEX)
local f_sdev   = ProtoField.uint8("phonet.sdev", "Source device", base.HEX)
local f_res    = ProtoField.uint8("phonet.res", "Resource", base.HEX, RESOURCES)
local f_length = ProtoField.uint16("phonet.length", "Message length (incl. header)", base.DEC)
local f_robj   = ProtoField.uint8("phonet.robj", "Destination object", base.HEX)
local f_sobj   = ProtoField.uint8("phonet.sobj", "Source object", base.HEX)
-- Common Phonet payload header (struct phonetmsg) — present only when
-- the message carries payload bytes past the 7-byte header
local f_trans  = ProtoField.uint8("phonet.trans_id", "Transaction ID", base.HEX)
local f_msgid  = ProtoField.uint8("phonet.msg_id", "Message ID", base.HEX)

p.fields = {
    f_rdev, f_sdev, f_res, f_length, f_robj, f_sobj, f_trans, f_msgid,
}

-- Resource identifiers worth naming (include/uapi/linux/phonet.h)
local RESOURCES = {
    [0x00] = "Data / unspecified",
    [0xD9] = "Software update service",
    [0xF0] = "Common message (PN_COMMGR)",
}

function p.dissector(buffer, pinfo, tree)
    if buffer:len() < 7 then return 0 end

    pinfo.cols.protocol = p.name
    local t = tree:add(p, buffer(), "Phonet")

    t:add(f_rdev, buffer(0, 1))
    t:add(f_sdev, buffer(1, 1))
    t:add(f_res, buffer(2, 1))
    t:add(f_length, buffer(3, 2))
    t:add(f_robj, buffer(5, 1))
    t:add(f_sobj, buffer(6, 1))

    if buffer:len() > 7 then
        -- struct phonetmsg common payload header
        local pm = t:add(p, buffer(7), "Common Phonet payload header")
        pm:add(f_trans, buffer(7, 1))
        pm:add(f_msgid, buffer(8, 1))
    end
    return buffer:len()
end
