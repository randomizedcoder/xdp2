-- gue.lua — Wireshark Lua dissector for GUE (Generic UDP Encapsulation)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: RFC 8926 (draft-ietf-intarea-gue), cross-checked
-- byte-for-byte against Linux include/net/gue.h (struct guehdr) and
-- net/ipv4/fou_core.c:
--   byte 0:  version(2) | C(1) | Hlen(5)   (version in the top bits)
--   byte 1:  proto/ctype — IP protocol for data messages, control
--            message type when C is set
--   bytes 2-3: standard flags (network order)
-- Hlen counts 32-bit words AFTER the first four header bytes
-- (fou_core.c: guehlen = sizeof(*guehdr) + (hlen << 2)), so Hlen 0 is
-- the bare 4-byte header.
--
-- Registration: pattern 2 (port table, docs/dissectors.md) — proto-audit's
-- GUE captures are real stack packets routed over UDP dst port 6080
-- (STACK_ROUTES in src/generator/pcap/routing.rs; RFC 8926 assigns the
-- GUE UDP port). Stock Wireshark 4.6 has no GUE dissector. The Proto name
-- is "gue" — the name the name-table .tshark("gue") entry maps this
-- protocol to, so validate's PDML layer lookup finds it.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_gue"] then return end
_G["_proto_audit_pack_gue"] = true
local p = Proto("gue", "Generic UDP Encapsulation")

-- IP protocol numbers that commonly ride inside GUE (for display);
-- control message types are RFC 8926 section 3.2.2.
local PROTO_NAMES = {
    [1] = "ICMP", [4] = "IPv4 (IPIP)", [6] = "TCP", [17] = "UDP",
    [41] = "IPv6", [47] = "GRE", [50] = "ESP", [51] = "AH",
    [58] = "ICMPv6", [89] = "OSPF", [132] = "SCTP",
}
local CTYPE_NAMES = {
    [1] = "Echo request", [2] = "Echo response", [3] = "Error report",
}

local f = p.fields
f.version = ProtoField.uint8("gue.version", "Version", base.DEC, nil, 0xC0)
f.c_bit = ProtoField.bool("gue.c_bit", "Control message", 8, nil, 0x20)
f.hlen = ProtoField.uint8("gue.hlen", "Header length (32-bit words after the base header)", base.DEC, nil, 0x1F)
f.proto_ctype = ProtoField.uint8("gue.proto_ctype", "Protocol / control type", base.DEC)
f.flags = ProtoField.uint16("gue.flags", "Standard flags", base.HEX)

function p.dissector(tvb, pinfo, tree)
    if tvb:len() < 4 then return 0 end
    pinfo.cols.protocol = "GUE"
    local t = tree:add(p, tvb(), "Generic UDP Encapsulation")
    local hdr0 = tvb(0, 1):uint()
    local version = bit.band(bit.rshift(hdr0, 6), 0x3)
    local c = bit.band(bit.rshift(hdr0, 5), 0x1)
    local hlen = bit.band(hdr0, 0x1F)
    t:add(f.version, tvb(0, 1))
    t:add(f.c_bit, tvb(0, 1))
    t:add(f.hlen, tvb(0, 1))
    t:add(f.proto_ctype, tvb(1, 1))
    t:add(f.flags, tvb(2, 2))
    if version ~= 0 then
        t:add_expert_info(PI_PROTOCOL, PI_WARN,
            "Unknown GUE version " .. version)
    end
    -- Inner packet / control message starts after the optional fields
    local off = 4 + hlen * 4
    if tvb:len() > off then
        if c == 1 then
            Dissector.get("data"):call(tvb(off):tvb(), pinfo, tree)
        else
            local inner = DissectorTable.get("ip.proto")
                :get_dissector(tvb(1, 1):uint())
            if inner ~= nil then
                inner:call(tvb(off):tvb(), pinfo, tree)
            else
                Dissector.get("data"):call(tvb(off):tvb(), pinfo, tree)
            end
        end
    end
end

DissectorTable.get("udp.port"):add(6080, p)
