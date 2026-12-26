-- init.lua — proto-audit Wireshark Lua plugin pack loader
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Loads every dissector in dissectors/. Two usage paths:
--
--   1. One-shot (no installation):
--        tshark -r capture.pcap -X lua_script:wireshark-plugin/init.lua
--      (also works from any working directory — the script locates its
--      own directory via debug.getinfo)
--
--   2. Drop-in: copy dissectors/*.lua into Wireshark's personal Lua
--      plugin directory (e.g. ~/.local/lib/wireshark/plugins/ or
--      %APPDATA%\Wireshark\plugins\ on Windows); every file is loaded
--      recursively at startup. init.lua is not needed on this path.
--
-- Idempotence: each family file carries its own re-execution guard, so
-- this loader running after (or before) a plugin-folder auto-load of the
-- same files is a no-op rather than the fatal
-- "there cannot be two protocols with the same name" error.

if _G["_proto_audit_pack_init"] then return end
_G["_proto_audit_pack_init"] = true

local FAMILIES = {
    "acme", "ais", "ata_fis", "dsa_edsa", "est", "falcon", "gue",
    "http3", "nats", "netconf", "opc_da", "phonet", "rmon",
    "sas_ssp", "scsi_srp", "uet",
}

local here = debug.getinfo(1, "S").source:sub(2):match("(.*)[/\\]") or "."
for _, family in ipairs(FAMILIES) do
    dofile(here .. "/dissectors/" .. family .. ".lua")
end
