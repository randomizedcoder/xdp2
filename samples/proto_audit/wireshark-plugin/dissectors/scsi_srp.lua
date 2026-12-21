-- scsi_srp.lua — Wireshark Lua dissector for the SCSI RDMA Protocol (SRP)
--
-- SPDX-License-Identifier: BSD-2-Clause
--
-- Field layout: T10 SRP r16a, cross-checked byte-for-byte against Linux
-- include/scsi/srp.h (the same header proto-audit extracts its IR defs
-- from). Curated field reference: specs/srp.md; T10 draft:
-- https://www.t10.org/cgi-bin/ac.pl?t=f&f=srp-r16a.pdf
--
-- Registration: this dissector is registered under the name "scsi.srp" —
-- exactly the name proto-audit writes into the exported_pdu
-- DISSECTOR_NAME tag (0x000C) of its UpperPDU-framed SRP templates and
-- synthesized captures, so `find_dissector("scsi.srp")` in
-- packet-exported_pdu.c resolves here and tshark dissects the SRP layer.
-- Stock Wireshark 4.6 has no SRP dissector (packet-srp.c is H.324 SRP).


-- Idempotence guard: this file can be executed twice in one Lua
-- state (plugin-folder auto-load plus wireshark-plugin/init.lua
-- dofile, or an explicit -X lua_script: alongside an installed
-- pack). A second Proto() registration of the same name is fatal
-- ("there cannot be two protocols with the same name"), so
-- re-execution must be a no-op.
if _G["_proto_audit_pack_scsi_srp"] then return end
_G["_proto_audit_pack_scsi_srp"] = true
local p = Proto("scsi.srp", "SCSI RDMA Protocol")

local OPCODES = {
    [0x00] = "Login Request",
    [0x01] = "Task Management",
    [0x02] = "SCSI Command",
    [0x03] = "Initiator Logout",
    [0x80] = "Target Logout",
    [0x81] = "Credit Request",
    [0x82] = "AER Request",
    [0x41] = "AER Response",
    [0x42] = "Credit Response",
    [0xc0] = "Login Response",
    [0xc1] = "SCSI Response",
    [0xc2] = "Login Reject",
}

local TSK_FUNCS = {
    [0x01] = "Abort Task",
    [0x02] = "Abort Task Set",
    [0x04] = "Logical Unit Reset",
    [0x08] = "Clear Task Set",
    [0x10] = "Clear ACA",
    [0x20] = "Query Task",
    [0x40] = "Query Task Set",
    [0x80] = "Query Asynchronous Event",
}

local f = p.fields
f.opcode = ProtoField.uint8("srp.opcode", "Opcode", base.HEX, OPCODES)
f.sol_not = ProtoField.bool("srp.sol_not", "Solicit Notification")
f.tag = ProtoField.uint64("srp.tag", "Tag", base.HEX)
f.req_it_iu_len = ProtoField.uint32("srp.login_req.req_it_iu_len", "Requester to responder IU length", base.DEC)
f.req_buf_fmt = ProtoField.uint16("srp.login_req.req_buf_fmt", "Required buffer format", base.HEX)
f.req_flags = ProtoField.uint8("srp.login_req.req_flags", "Request flags", base.HEX)
f.imm_data_offset = ProtoField.uint16("srp.login_req.imm_data_offset", "Immediate data offset (SRP2)", base.DEC)
f.initiator_port_id = ProtoField.bytes("srp.login_req.initiator_port_id", "Initiator port ID")
f.target_port_id = ProtoField.bytes("srp.login_req.target_port_id", "Target port ID")
f.req_lim_delta = ProtoField.uint32("srp.req_lim_delta", "Request limit delta", base.DEC)
f.max_it_iu_len = ProtoField.uint32("srp.login_rsp.max_it_iu_len", "Maximum initiator to responder IU length", base.DEC)
f.max_ti_iu_len = ProtoField.uint32("srp.login_rsp.max_ti_iu_len", "Maximum responder to initiator IU length", base.DEC)
f.buf_fmt = ProtoField.uint16("srp.buf_fmt", "Buffer format", base.HEX)
f.rsp_flags = ProtoField.uint8("srp.login_rsp.rsp_flags", "Response flags", base.HEX)
f.reason = ProtoField.uint32("srp.reason", "Reason", base.HEX)
f.lun = ProtoField.bytes("srp.lun", "LUN")
f.tsk_mgmt_func = ProtoField.uint8("srp.tsk_mgmt.func", "Task management function", base.HEX, TSK_FUNCS)
f.task_tag = ProtoField.uint64("srp.tsk_mgmt.task_tag", "Task tag", base.HEX)
f.cmd_buf_fmt = ProtoField.uint8("srp.cmd.buf_fmt", "Buffer format", base.HEX)
f.data_out_desc_cnt = ProtoField.uint8("srp.cmd.data_out_desc_cnt", "Data-out descriptor count", base.DEC)
f.data_in_desc_cnt = ProtoField.uint8("srp.cmd.data_in_desc_cnt", "Data-in descriptor count", base.DEC)
f.task_attr = ProtoField.uint8("srp.cmd.task_attr", "Task attribute", base.HEX)
f.add_cdb_len = ProtoField.uint8("srp.cmd.add_cdb_len", "Additional CDB length", base.DEC)
f.cdb = ProtoField.bytes("srp.cmd.cdb", "CDB")
f.flags = ProtoField.uint8("srp.rsp.flags", "Flags", base.HEX)
f.status = ProtoField.uint8("srp.rsp.status", "SCSI status", base.HEX)
f.data_out_res_cnt = ProtoField.uint32("srp.rsp.data_out_res_cnt", "Data-out residual count", base.DEC)
f.data_in_res_cnt = ProtoField.uint32("srp.rsp.data_in_res_cnt", "Data-in residual count", base.DEC)
f.sense_data_len = ProtoField.uint32("srp.rsp.sense_data_len", "Sense data length", base.DEC)
f.resp_data_len = ProtoField.uint32("srp.rsp.resp_data_len", "Response data length", base.DEC)
f.reserved1 = ProtoField.bytes("srp.reserved1", "Reserved1")
f.reserved2 = ProtoField.bytes("srp.reserved2", "Reserved2")
f.reserved3 = ProtoField.bytes("srp.reserved3", "Reserved3")
f.reserved4 = ProtoField.bytes("srp.reserved4", "Reserved4")
f.reserved5 = ProtoField.bytes("srp.reserved5", "Reserved5")

-- struct srp_login_req (64 bytes)
local function login_req(t, tvb)
    t:add(f.reserved1, tvb(1, 7))
    t:add(f.req_it_iu_len, tvb(16, 4))
    t:add(f.reserved2, tvb(20, 4))
    t:add(f.req_buf_fmt, tvb(24, 2))
    t:add(f.req_flags, tvb(26, 1))
    t:add(f.reserved3, tvb(27, 1))
    t:add(f.imm_data_offset, tvb(28, 2))
    t:add(f.reserved4, tvb(30, 2))
    t:add(f.initiator_port_id, tvb(32, 16))
    t:add(f.target_port_id, tvb(48, 16))
end

-- struct srp_login_rsp (52 bytes)
local function login_rsp(t, tvb)
    t:add(f.reserved1, tvb(1, 3))
    t:add(f.req_lim_delta, tvb(4, 4))
    t:add(f.max_it_iu_len, tvb(16, 4))
    t:add(f.max_ti_iu_len, tvb(20, 4))
    t:add(f.buf_fmt, tvb(24, 2))
    t:add(f.rsp_flags, tvb(26, 1))
    t:add(f.reserved2, tvb(27, 25))
end

-- struct srp_login_rej (32 bytes)
local function login_rej(t, tvb)
    t:add(f.reserved1, tvb(1, 3))
    t:add(f.reason, tvb(4, 4))
    t:add(f.reserved2, tvb(16, 8))
    t:add(f.buf_fmt, tvb(24, 2))
    t:add(f.reserved3, tvb(26, 6))
end

-- struct srp_t_logout (16 bytes)
local function t_logout(t, tvb)
    t:add(f.sol_not, tvb(1, 1))
    t:add(f.reserved1, tvb(2, 2))
    t:add(f.reason, tvb(4, 4))
end

-- struct srp_tsk_mgmt (48 bytes)
local function tsk_mgmt(t, tvb)
    t:add(f.sol_not, tvb(1, 1))
    t:add(f.reserved1, tvb(2, 6))
    t:add(f.reserved2, tvb(16, 4))
    t:add(f.lun, tvb(20, 8))
    t:add(f.reserved3, tvb(28, 2))
    t:add(f.tsk_mgmt_func, tvb(30, 1))
    t:add(f.reserved4, tvb(31, 1))
    t:add(f.task_tag, tvb(32, 8))
    t:add(f.reserved5, tvb(40, 8))
end

-- struct srp_cmd (48 bytes fixed part)
local function cmd(t, tvb)
    t:add(f.sol_not, tvb(1, 1))
    t:add(f.reserved1, tvb(2, 3))
    t:add(f.cmd_buf_fmt, tvb(5, 1))
    t:add(f.data_out_desc_cnt, tvb(6, 1))
    t:add(f.data_in_desc_cnt, tvb(7, 1))
    t:add(f.reserved2, tvb(16, 4))
    t:add(f.lun, tvb(20, 8))
    t:add(f.reserved3, tvb(28, 1))
    t:add(f.task_attr, tvb(29, 1))
    t:add(f.reserved4, tvb(30, 1))
    t:add(f.add_cdb_len, tvb(31, 1))
    t:add(f.cdb, tvb(32, 16))
end

-- struct srp_rsp (36 bytes fixed part)
local function rsp(t, tvb)
    t:add(f.sol_not, tvb(1, 1))
    t:add(f.reserved1, tvb(2, 2))
    t:add(f.req_lim_delta, tvb(4, 4))
    t:add(f.reserved2, tvb(16, 2))
    t:add(f.flags, tvb(18, 1))
    t:add(f.status, tvb(19, 1))
    t:add(f.data_out_res_cnt, tvb(20, 4))
    t:add(f.data_in_res_cnt, tvb(24, 4))
    t:add(f.sense_data_len, tvb(28, 4))
    t:add(f.resp_data_len, tvb(32, 4))
end

-- struct srp_cred_req (16 bytes)
local function cred_req(t, tvb)
    t:add(f.sol_not, tvb(1, 1))
    t:add(f.reserved1, tvb(2, 2))
    t:add(f.req_lim_delta, tvb(4, 4))
end
function p.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "SRP"
    local opcode = tvb(0, 1):uint()
    local name = OPCODES[opcode] or "Unknown opcode"
    local t = tree:add(p, tvb(), "SCSI RDMA Protocol (" .. name .. ")")
    t:add(f.opcode, tvb(0, 1))
    t:add(f.tag, tvb(8, 8))
    if opcode == 0x00 then
        login_req(t, tvb)
    elseif opcode == 0x01 then
        tsk_mgmt(t, tvb)
    elseif opcode == 0x02 then
        cmd(t, tvb)
    elseif opcode == 0x03 or opcode == 0x42 then
        -- struct srp_i_logout / srp_cred_rsp: opcode + reserved[7] + tag
        t:add(f.reserved1, tvb(1, 7))
    elseif opcode == 0x80 then
        t_logout(t, tvb)
    elseif opcode == 0x81 then
        cred_req(t, tvb)
    elseif opcode == 0xc0 then
        login_rsp(t, tvb)
    elseif opcode == 0xc1 then
        rsp(t, tvb)
    elseif opcode == 0xc2 then
        login_rej(t, tvb)
    end
end
