-- nats.lua — Wireshark Lua dissector for the NATS wire protocol
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: the NATS protocol (nats.io reference "NATS Protocol")
-- is line-based text: "OP <arguments>\r\n". The IR definition models the
-- fixed prefix every message starts with — the 4-byte operation and the
-- separator space ("INFO " = 5 bytes); the remainder is variable
-- payload (the committed template pcap_templates/nats.pcap carries the
-- server INFO greeting with its JSON body).
--
-- Registration: pattern 2 (port table, docs/dissectors.md) — NATS rides
-- TCP dst port 4222 (STACK_ROUTES in src/generator/pcap/routing.rs).
-- Stock Wireshark 4.6 has no NATS dissector; port 4222 is claimed by
-- gsm_ipa (A-bis over IP), and this registration takes the port back.
-- The Proto name is "nats" — the name-table .tshark("nats") entry — so
-- validate's PDML layer lookup finds it.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_nats"] then return end
_G["_proto_audit_pack_nats"] = true
local p = Proto("nats", "NATS Message Protocol")

local OPS = {
    [0x494E464F] = "INFO", -- server greeting (connection init)
    [0x50494E47] = "PING", -- keepalive
    [0x504F4E47] = "PONG", -- keepalive reply
    [0x2D455252] = "-ERR", -- server error
    [0x48505542] = "HPUB", -- publish with headers
    [0x484D5347] = "HMSG", -- message delivery with headers
}

local f = p.fields
f.op = ProtoField.uint32("nats.op", "Operation", base.HEX, OPS)
f.sep = ProtoField.uint8("nats.sep", "Separator (space)")
-- Named ".payload" on purpose: tshark PDML extraction filters fields with
-- this suffix as variable payload, keeping the P1 def byte-comparable
-- with the fixed-prefix IR def.
f.payload = ProtoField.bytes("nats.payload", "Arguments / body")

function p.dissector(tvb, pinfo, tree)
    if tvb:len() < 4 then return 0 end
    pinfo.cols.protocol = "NATS"
    local t = tree:add(p, tvb(), "NATS Message Protocol")
    t:add(f.op, tvb(0, 4))
    pinfo.cols.info = OPS[tvb(0, 4):uint()] or "Unknown operation"
    if tvb:len() >= 5 then
        t:add(f.sep, tvb(4, 1))
    end
    if tvb:len() > 5 then
        t:add(f.payload, tvb(5))
    end
end

DissectorTable.get("tcp.port"):add(4222, p)
