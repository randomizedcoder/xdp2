-- netconf.lua — Wireshark Lua dissector for NETCONF over SSH (RFC 6242)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: a NETCONF-over-SSH session (RFC 6242 section 5) begins
-- with the SSH transport version banner "SSH-<proto>-<software>
-- <comments>\r\n" (RFC 4253 section 4.2); NETCONF's chunk-framed RPCs
-- (RFC 6242 section 4.1) start only after the full SSH exchange, so the
-- bytes a fresh capture shows ARE the banner. The IR definition models
-- the fixed banner prefix — the "SSH-" magic and the protocol version
-- ("SSH-2.0-" = 8 bytes); the software string is variable payload (the
-- committed template pcap_templates/netconf.pcap carries an OpenSSH
-- banner).
--
-- Registration: pattern 2 (port table, docs/dissectors.md) — NETCONF
-- rides TCP port 830 (STACK_ROUTES in src/generator/pcap/routing.rs;
-- RFC 6242 assigns it). Stock Wireshark 4.6 has no NETCONF dissector.
-- The Proto name is "netconf" — the name-table .tshark("netconf")
-- entry — so validate's PDML layer lookup finds it.


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_netconf"] then return end
_G["_proto_audit_pack_netconf"] = true
local p = Proto("netconf", "NETCONF over SSH")

local f = p.fields
f.ssh_magic = ProtoField.uint32("netconf.ssh_magic", "SSH banner magic (\"SSH-\")", base.HEX)
f.ssh_version = ProtoField.uint32("netconf.ssh_version", "SSH protocol version", base.HEX)
-- Named ".payload" on purpose: tshark PDML extraction filters fields with
-- this suffix as variable payload, keeping the P1 def byte-comparable
-- with the fixed-prefix IR def.
f.payload = ProtoField.bytes("netconf.payload", "Banner remainder")

function p.dissector(tvb, pinfo, tree)
    if tvb:len() < 4 then return 0 end
    pinfo.cols.protocol = "NETCONF"
    local t = tree:add(p, tvb(), "NETCONF over SSH")
    t:add(f.ssh_magic, tvb(0, 4))
    if tvb:len() >= 8 then
        t:add(f.ssh_version, tvb(4, 4))
    end
    if tvb:len() > 8 then
        t:add(f.payload, tvb(8))
    end
    pinfo.cols.info = "SSH transport banner"
end

DissectorTable.get("tcp.port"):add(830, p)
