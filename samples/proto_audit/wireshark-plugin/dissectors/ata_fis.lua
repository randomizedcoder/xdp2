-- ata_fis.lua — Wireshark Lua dissectors for ATA Register FIS structures
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: T13 Serial ATA 3.x (FIS register host-to-device /
-- device-to-host), cross-checked byte-for-byte against Linux
-- include/scsi/sas.h (struct host_to_dev_fis / dev_to_host_fis — the same
-- header proto-audit extracts its IR defs from; the FIS structs live
-- there because libsas uses them for STP/SATA bridging). Curated field
-- reference: specs/sas.md.
--
-- Registration: each FIS type is its own Proto, named exactly as the
-- corresponding UPPER_PDU_DISSECTORS entry / name-table .tshark() value,
-- so `find_dissector()` in packet-exported_pdu.c resolves to it when
-- tshark dissects proto-audit's UpperPDU-framed captures. Stock
-- Wireshark 4.6 has no standalone FIS dissector (packet-sata.c only
-- dissects SAT commands inside SCSI).

-- ── Register FIS Host-to-Device (20 bytes, struct host_to_dev_fis) ──

-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_ata_fis"] then return end
_G["_proto_audit_pack_ata_fis"] = true
local h2d = Proto("ata.h2d_fis", "ATA Host-to-Device FIS")
local hf = h2d.fields
hf.fis_type = ProtoField.uint8("ata.h2d_fis.fis_type", "FIS type", base.HEX, {
    [0x27] = "Register FIS Host-to-Device",
})
hf.flags = ProtoField.uint8("ata.h2d_fis.flags", "Flags", base.HEX)
hf.c_bit = ProtoField.bool("ata.h2d_fis.c_bit", "Command or device control", 8, nil, 0x80)
hf.command = ProtoField.uint8("ata.h2d_fis.command", "Command", base.HEX)
hf.features = ProtoField.uint8("ata.h2d_fis.features", "Features", base.HEX)
hf.lbal = ProtoField.uint8("ata.h2d_fis.lbal", "LBA low", base.HEX)
hf.lbam = ProtoField.uint8("ata.h2d_fis.lbam", "LBA mid", base.HEX)
hf.lbah = ProtoField.uint8("ata.h2d_fis.lbah", "LBA high", base.HEX)
hf.device = ProtoField.uint8("ata.h2d_fis.device", "Device", base.HEX)
hf.lbal_exp = ProtoField.uint8("ata.h2d_fis.lbal_exp", "LBA low (exp)", base.HEX)
hf.lbam_exp = ProtoField.uint8("ata.h2d_fis.lbam_exp", "LBA mid (exp)", base.HEX)
hf.lbah_exp = ProtoField.uint8("ata.h2d_fis.lbah_exp", "LBA high (exp)", base.HEX)
hf.features_exp = ProtoField.uint8("ata.h2d_fis.features_exp", "Features (exp)", base.HEX)
hf.sector_count = ProtoField.uint8("ata.h2d_fis.sector_count", "Sector count", base.DEC)
hf.sector_count_exp = ProtoField.uint8("ata.h2d_fis.sector_count_exp", "Sector count (exp)", base.DEC)
hf._r_a = ProtoField.bytes("ata.h2d_fis._r_a", "Reserved a")
hf.control = ProtoField.uint8("ata.h2d_fis.control", "Control", base.HEX)
hf._r_b = ProtoField.uint32("ata.h2d_fis._r_b", "Reserved b", base.HEX)

function h2d.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "ATA"
    local t = tree:add(h2d, tvb())
    t:add(hf.fis_type, tvb(0, 1))
    t:add(hf.c_bit, tvb(1, 1))
    t:add(hf.flags, tvb(1, 1))
    t:add(hf.command, tvb(2, 1))
    t:add(hf.features, tvb(3, 1))
    t:add(hf.lbal, tvb(4, 1))
    t:add(hf.lbam, tvb(5, 1))
    t:add(hf.lbah, tvb(6, 1))
    t:add(hf.device, tvb(7, 1))
    t:add(hf.lbal_exp, tvb(8, 1))
    t:add(hf.lbam_exp, tvb(9, 1))
    t:add(hf.lbah_exp, tvb(10, 1))
    t:add(hf.features_exp, tvb(11, 1))
    t:add(hf.sector_count, tvb(12, 1))
    t:add(hf.sector_count_exp, tvb(13, 1))
    t:add(hf._r_a, tvb(14, 1))
    t:add(hf.control, tvb(15, 1))
    t:add(hf._r_b, tvb(16, 4))
end

-- ── Register FIS Device-to-Host (20 bytes, struct dev_to_host_fis) ──
local d2h = Proto("ata.d2h_fis", "ATA Device-to-Host FIS")
local df = d2h.fields
df.fis_type = ProtoField.uint8("ata.d2h_fis.fis_type", "FIS type", base.HEX, {
    [0x34] = "Register FIS Device-to-Host",
})
df.flags = ProtoField.uint8("ata.d2h_fis.flags", "Flags", base.HEX)
df.status = ProtoField.uint8("ata.d2h_fis.status", "Status", base.HEX)
df.error = ProtoField.uint8("ata.d2h_fis.error", "Error", base.HEX)
df.lbal = ProtoField.uint8("ata.d2h_fis.lbal", "LBA low", base.HEX)
df.lbam = ProtoField.uint8("ata.d2h_fis.lbam", "LBA mid", base.HEX)
df.lbah = ProtoField.uint8("ata.d2h_fis.lbah", "LBA high", base.HEX)
df.device = ProtoField.uint8("ata.d2h_fis.device", "Device", base.HEX)
df.lbal_exp = ProtoField.uint8("ata.d2h_fis.lbal_exp", "LBA low (exp)", base.HEX)
df.lbam_exp = ProtoField.uint8("ata.d2h_fis.lbam_exp", "LBA mid (exp)", base.HEX)
df.lbah_exp = ProtoField.uint8("ata.d2h_fis.lbah_exp", "LBA high (exp)", base.HEX)
df._r_a = ProtoField.bytes("ata.d2h_fis._r_a", "Reserved a")
df.sector_count = ProtoField.uint8("ata.d2h_fis.sector_count", "Sector count", base.DEC)
df.sector_count_exp = ProtoField.uint8("ata.d2h_fis.sector_count_exp", "Sector count (exp)", base.DEC)
df._r_b = ProtoField.bytes("ata.d2h_fis._r_b", "Reserved b")
df._r_c = ProtoField.bytes("ata.d2h_fis._r_c", "Reserved c")
df._r_d = ProtoField.uint32("ata.d2h_fis._r_d", "Reserved d", base.HEX)

function d2h.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "ATA"
    local t = tree:add(d2h, tvb())
    t:add(df.fis_type, tvb(0, 1))
    t:add(df.flags, tvb(1, 1))
    t:add(df.status, tvb(2, 1))
    t:add(df.error, tvb(3, 1))
    t:add(df.lbal, tvb(4, 1))
    t:add(df.lbam, tvb(5, 1))
    t:add(df.lbah, tvb(6, 1))
    t:add(df.device, tvb(7, 1))
    t:add(df.lbal_exp, tvb(8, 1))
    t:add(df.lbam_exp, tvb(9, 1))
    t:add(df.lbah_exp, tvb(10, 1))
    t:add(df._r_a, tvb(11, 1))
    t:add(df.sector_count, tvb(12, 1))
    t:add(df.sector_count_exp, tvb(13, 1))
    t:add(df._r_b, tvb(14, 1))
    t:add(df._r_c, tvb(15, 1))
    t:add(df._r_d, tvb(16, 4))
end
