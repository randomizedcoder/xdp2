-- sas_ssp.lua — Wireshark Lua dissectors for the SAS SSP protocol family
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: T10 SAS-3 (SCSI Architectural Model + Serial Attached
-- SCSI 3), cross-checked byte-for-byte against Linux
-- include/scsi/sas.h — the same header proto-audit extracts its IR defs
-- from. Curated field reference: specs/sas.md.
--
-- Registration: each message type is its own Proto, named exactly as the
-- corresponding UPPER_PDU_DISSECTORS entry / name-table .tshark() value,
-- so `find_dissector()` in packet-exported_pdu.c resolves to it when
-- tshark dissects proto-audit's UpperPDU-framed captures. Stock
-- Wireshark 4.6 has no SAS/SSP dissector (packet-sas.c is for SAS
-- [media] metadata? — no, none exists at all).

-- ── SSP frame header (24 bytes, struct ssp_frame_hdr) ──

-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_sas_ssp"] then return end
_G["_proto_audit_pack_sas_ssp"] = true
local frame_hdr = Proto("ssp.frame_hdr", "SSP Frame Header")
local fh = frame_hdr.fields
fh.frame_type = ProtoField.uint8("ssp.frame_hdr.frame_type", "Frame type", base.HEX, {
    [0x05] = "XFER_RDY", [0x06] = "COMMAND", [0x07] = "RESPONSE", [0x16] = "TASK",
})
fh.hashed_dest_addr = ProtoField.bytes("ssp.frame_hdr.hashed_dest_addr", "Hashed destination address")
fh._r_a = ProtoField.bytes("ssp.frame_hdr._r_a", "Reserved a")
fh.hashed_src_addr = ProtoField.bytes("ssp.frame_hdr.hashed_src_addr", "Hashed source address")
fh._r_b = ProtoField.uint16("ssp.frame_hdr._r_b", "Reserved b", base.HEX)
fh.flags1 = ProtoField.uint8("ssp.frame_hdr.flags1", "Flags 1", base.HEX, nil, 0x07)
fh.changing_data_ptr = ProtoField.bool("ssp.frame_hdr.changing_data_ptr", "Changing data pointer", 8, nil, 0x80)
fh.retransmit = ProtoField.bool("ssp.frame_hdr.retransmit", "Retransmit", 8, nil, 0x40)
fh.retry_data_frames = ProtoField.bool("ssp.frame_hdr.retry_data_frames", "Retry data frames", 8, nil, 0x20)
fh.flags2 = ProtoField.uint8("ssp.frame_hdr.flags2", "Flags 2", base.HEX, nil, 0xC0)
fh.num_fill_bytes = ProtoField.uint8("ssp.frame_hdr.num_fill_bytes", "Number of fill bytes", base.DEC, nil, 0xC0)
fh._r_e = ProtoField.uint32("ssp.frame_hdr._r_e", "Reserved e", base.HEX)
fh.tag = ProtoField.uint16("ssp.frame_hdr.tag", "Tag", base.HEX)
fh.tptt = ProtoField.uint16("ssp.frame_hdr.tptt", "Target port transfer tag", base.HEX)
fh.data_offs = ProtoField.uint32("ssp.frame_hdr.data_offs", "Data offset", base.DEC)

function frame_hdr.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SSP"
    local t = tree:add(frame_hdr, tvb())
    t:add(fh.frame_type, tvb(0, 1))
    t:add(fh.hashed_dest_addr, tvb(1, 3))
    t:add(fh._r_a, tvb(4, 1))
    t:add(fh.hashed_src_addr, tvb(5, 3))
    t:add(fh._r_b, tvb(8, 2))
    t:add(fh.changing_data_ptr, tvb(10, 1))
    t:add(fh.retransmit, tvb(10, 1))
    t:add(fh.retry_data_frames, tvb(10, 1))
    t:add(fh.flags1, tvb(10, 1))
    t:add(fh.num_fill_bytes, tvb(11, 1))
    t:add(fh.flags2, tvb(11, 1))
    t:add(fh._r_e, tvb(12, 4))
    t:add(fh.tag, tvb(16, 2))
    t:add(fh.tptt, tvb(18, 2))
    t:add(fh.data_offs, tvb(20, 4))
end

-- ── SSP Command IU (28 bytes fixed, struct ssp_command_iu) ──
local command_iu = Proto("ssp.command_iu", "SSP Command IU")
local ci = command_iu.fields
ci.lun = ProtoField.bytes("ssp.command_iu.lun", "LUN")
ci._r_a = ProtoField.bytes("ssp.command_iu._r_a", "Reserved a")
ci.efb = ProtoField.bool("ssp.command_iu.efb", "Enable first burst", 8, nil, 0x80)
ci.prio = ProtoField.uint8("ssp.command_iu.prio", "Priority", base.DEC, nil, 0x78)
ci.attr = ProtoField.uint8("ssp.command_iu.attr", "Task attribute", base.HEX, {
    [0] = "Simple", [1] = "Head of queue", [2] = "Ordered", [4] = "ACA",
}, 0x07)
ci.efb_prio_attr = ProtoField.uint8("ssp.command_iu.efb_prio_attr", "EFB / priority / attribute", base.HEX)
ci._r_b = ProtoField.bytes("ssp.command_iu._r_b", "Reserved b")
ci.add_cdb_len = ProtoField.uint8("ssp.command_iu.add_cdb_len", "Additional CDB length", base.DEC, nil, 0xFC)
ci._r_c = ProtoField.uint8("ssp.command_iu._r_c", "Reserved c", base.HEX, nil, 0x03)
ci.add_cdb_len_flags = ProtoField.uint8("ssp.command_iu.add_cdb_len_flags", "Additional CDB length / flags", base.HEX)
ci.cdb = ProtoField.bytes("ssp.command_iu.cdb", "CDB")

function command_iu.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SSP"
    local t = tree:add(command_iu, tvb())
    t:add(ci.lun, tvb(0, 8))
    t:add(ci._r_a, tvb(8, 1))
    t:add(ci.efb, tvb(9, 1))
    t:add(ci.prio, tvb(9, 1))
    t:add(ci.attr, tvb(9, 1))
    t:add(ci.efb_prio_attr, tvb(9, 1))
    t:add(ci._r_b, tvb(10, 1))
    t:add(ci.add_cdb_len, tvb(11, 1))
    t:add(ci._r_c, tvb(11, 1))
    t:add(ci.add_cdb_len_flags, tvb(11, 1))
    t:add(ci.cdb, tvb(12, 16))
end

-- ── SSP Response IU (24 bytes fixed, struct ssp_response_iu) ──
local response_iu = Proto("ssp.response_iu", "SSP Response IU")
local ri = response_iu.fields
ri._r_a = ProtoField.bytes("ssp.response_iu._r_a", "Reserved a")
ri.datapres = ProtoField.uint8("ssp.response_iu.datapres", "Data present", base.HEX, {
    [0] = "No data", [1] = "Response data", [2] = "Sense data",
}, 0xC0)
ri._r_b = ProtoField.uint8("ssp.response_iu._r_b", "Reserved b", base.HEX, nil, 0x3F)
ri.datapres_flags = ProtoField.uint8("ssp.response_iu.datapres_flags", "Data present / flags", base.HEX)
ri.status = ProtoField.uint8("ssp.response_iu.status", "SCSI status", base.HEX)
ri._r_c = ProtoField.uint32("ssp.response_iu._r_c", "Reserved c", base.HEX)
ri.sense_data_len = ProtoField.uint32("ssp.response_iu.sense_data_len", "Sense data length", base.DEC)
ri.response_data_len = ProtoField.uint32("ssp.response_iu.response_data_len", "Response data length", base.DEC)

function response_iu.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SSP"
    local t = tree:add(response_iu, tvb())
    t:add(ri._r_a, tvb(0, 10))
    t:add(ri.datapres, tvb(10, 1))
    t:add(ri._r_b, tvb(10, 1))
    t:add(ri.datapres_flags, tvb(10, 1))
    t:add(ri.status, tvb(11, 1))
    t:add(ri._r_c, tvb(12, 4))
    t:add(ri.sense_data_len, tvb(16, 4))
    t:add(ri.response_data_len, tvb(20, 4))
end

-- ── XFER_RDY IU (12 bytes, struct xfer_rdy_iu) ──
local xfer_rdy = Proto("ssp.xfer_rdy_iu", "SSP XFER_RDY IU")
local xr = xfer_rdy.fields
xr.requested_offset = ProtoField.uint32("ssp.xfer_rdy_iu.requested_offset", "Requested offset", base.DEC)
xr.write_data_len = ProtoField.uint32("ssp.xfer_rdy_iu.write_data_len", "Write data length", base.DEC)
xr._r_a = ProtoField.uint32("ssp.xfer_rdy_iu._r_a", "Reserved a", base.HEX)

function xfer_rdy.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SSP"
    local t = tree:add(xfer_rdy, tvb())
    t:add(xr.requested_offset, tvb(0, 4))
    t:add(xr.write_data_len, tvb(4, 4))
    t:add(xr._r_a, tvb(8, 4))
end

-- ── SSP Task Management Function IU (28 bytes, struct ssp_tmf_iu) ──
local tmf_iu = Proto("ssp.tmf_iu", "SSP Task Management Function IU")
local ti = tmf_iu.fields
ti.lun = ProtoField.bytes("ssp.tmf_iu.lun", "LUN")
ti._r_a = ProtoField.uint16("ssp.tmf_iu._r_a", "Reserved a", base.HEX)
ti.tmf = ProtoField.uint8("ssp.tmf_iu.tmf", "Task management function", base.HEX, {
    [0x01] = "Abort Task", [0x02] = "Abort Task Set", [0x04] = "Logical Unit Reset",
    [0x08] = "Clear Task Set", [0x10] = "Clear ACA", [0x20] = "Query Task",
    [0x40] = "Query Task Set", [0x80] = "Query Asynchronous Event",
})
ti._r_b = ProtoField.bytes("ssp.tmf_iu._r_b", "Reserved b")
ti.tag = ProtoField.uint16("ssp.tmf_iu.tag", "Tag", base.HEX)
ti._r_c = ProtoField.bytes("ssp.tmf_iu._r_c", "Reserved c")

function tmf_iu.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SSP"
    local t = tree:add(tmf_iu, tvb())
    t:add(ti.lun, tvb(0, 8))
    t:add(ti._r_a, tvb(8, 2))
    t:add(ti.tmf, tvb(10, 1))
    t:add(ti._r_b, tvb(11, 1))
    t:add(ti.tag, tvb(12, 2))
    if tvb:len() >= 28 then
        t:add(ti._r_c, tvb(14, 14))
    end
end

-- ── SAS IDENTIFY address frame (32 bytes, struct sas_identify_frame) ──
local identify = Proto("sas.identify", "SAS Identify Frame")
local id = identify.fields
id.frame_type = ProtoField.uint8("sas.identify.frame_type", "Frame type", base.HEX, {
    [0x1] = "IDENTIFY",
}, 0xF0)
id.dev_type = ProtoField.uint8("sas.identify.dev_type", "Device type", base.HEX, {
    [0] = "No device", [1] = "SAS end device", [2] = "Edge expander",
    [3] = "Fanout expander", [5] = "SATA (behind STP bridge)",
}, 0x0E)
id._un0 = ProtoField.uint8("sas.identify._un0", "Reserved", base.HEX, nil, 0x01)
id.frame_type_dev_type = ProtoField.uint8("sas.identify.frame_type_dev_type", "Frame type / device type", base.HEX)
id._un1 = ProtoField.bytes("sas.identify._un1", "Reserved 1")
id.ssp_iport = ProtoField.bool("sas.identify.ssp_iport", "SSP initiator port", 8, nil, 0x08)
id.stp_iport = ProtoField.bool("sas.identify.stp_iport", "STP initiator port", 8, nil, 0x04)
id.smp_iport = ProtoField.bool("sas.identify.smp_iport", "SMP initiator port", 8, nil, 0x02)
id.initiator_bits = ProtoField.uint8("sas.identify.initiator_bits", "Initiator port protocols", base.HEX)
id.ssp_tport = ProtoField.bool("sas.identify.ssp_tport", "SSP target port", 8, nil, 0x08)
id.stp_tport = ProtoField.bool("sas.identify.stp_tport", "STP target port", 8, nil, 0x04)
id.smp_tport = ProtoField.bool("sas.identify.smp_tport", "SMP target port", 8, nil, 0x02)
id.target_bits = ProtoField.uint8("sas.identify.target_bits", "Target port protocols", base.HEX)
id._un4_11 = ProtoField.bytes("sas.identify._un4_11", "Reserved 4-11")
id.sas_addr = ProtoField.bytes("sas.identify.sas_addr", "SAS address")
id.phy_id = ProtoField.uint8("sas.identify.phy_id", "Phy identifier", base.DEC)
id._un21_27 = ProtoField.bytes("sas.identify._un21_27", "Reserved 21-27")
id.crc = ProtoField.uint32("sas.identify.crc", "CRC", base.HEX)

function identify.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SAS"
    local t = tree:add(identify, tvb())
    t:add(id.frame_type, tvb(0, 1))
    t:add(id.dev_type, tvb(0, 1))
    t:add(id._un0, tvb(0, 1))
    t:add(id.frame_type_dev_type, tvb(0, 1))
    t:add(id._un1, tvb(1, 1))
    t:add(id.ssp_iport, tvb(2, 1))
    t:add(id.stp_iport, tvb(2, 1))
    t:add(id.smp_iport, tvb(2, 1))
    t:add(id.initiator_bits, tvb(2, 1))
    t:add(id.ssp_tport, tvb(3, 1))
    t:add(id.stp_tport, tvb(3, 1))
    t:add(id.smp_tport, tvb(3, 1))
    t:add(id.target_bits, tvb(3, 1))
    t:add(id._un4_11, tvb(4, 8))
    t:add(id.sas_addr, tvb(12, 8))
    t:add(id.phy_id, tvb(20, 1))
    if tvb:len() >= 21 then
        t:add(id._un21_27, tvb(21, 7))
    end
    if tvb:len() >= 28 then
        t:add(id.crc, tvb(24, 4))
    end
end
