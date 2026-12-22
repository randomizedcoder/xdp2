/* packet-srp.c
 * Routines for the SCSI RDMA Protocol (SRP)
 *
 * SRP is the T10 SCSI RDMA Protocol: an RDMA transport for SCSI IUs
 * used by InfiniBand SRP targets and initiators (the Linux SRP target
 * and initiator, ib_srp, speak exactly this wire format).
 *
 * Ported from the proto-audit Lua dissector (lua/scsi_srp.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/srp.md),
 * both cross-checked byte-for-byte against T10 SRP r16a and against
 * Linux include/scsi/srp.h (the header proto-audit extracts its IR
 * definitions from). The Lua registers under the dissector name
 * "scsi.srp" so that packet-exported_pdu's DISSECTOR_NAME tag resolves
 * here; the C port keeps the same name for the same reason.
 *
 * Note: stock Wireshark 4.6 has no SCSI RDMA Protocol dissector
 * (packet-srp.c there is the H.324 Segmentation-and-Reassembly
 * Protocol) — hence the scsi.srp name is free.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>

void proto_register_srp(void);
void proto_handoff_srp(void);

/* ── Wire format ───────────────────────────────────────────────────
 * Every information unit starts with a one-byte opcode and an 8-byte
 * tag at offset 8. The opcode selects the IU layout:
 *
 *   0x00 srp_login_req  64B   0x80 srp_t_logout  16B
 *   0x01 srp_tsk_mgmt   48B   0x81 srp_cred_req  16B
 *   0x02 srp_cmd        48B   0x82 srp_aer_req   40B
 *   0x03 srp_i_logout   16B   0x41 srp_aer_rsp   32B
 *   0xc0 srp_login_rsp  52B   0x42 srp_cred_rsp  16B
 *   0xc1 srp_rsp        36B
 *   0xc2 srp_login_rej  32B
 *
 * All multi-byte integers are big endian (T10 conventions).
 *
 * IUs may arrive truncated (e.g. an RDMA Read error delivers a short
 * IU, and the audit's synthesized templates exercise exactly that).
 * The Lua dissector adds each field only when it is fully present —
 * out-of-range adds drop silently — so the C port guards every add the
 * same way (srp_add_item) instead of throwing, keeping field-by-field
 * output identical on short frames while still bounds-checking every
 * offset (hf fuzzing requirement).
 */

static int proto_srp = -1;

static int hf_srp_opcode = -1;
static int hf_srp_sol_not = -1;
static int hf_srp_tag = -1;
static int hf_srp_login_req_req_it_iu_len = -1;
static int hf_srp_login_req_req_buf_fmt = -1;
static int hf_srp_login_req_req_flags = -1;
static int hf_srp_login_req_imm_data_offset = -1;
static int hf_srp_login_req_initiator_port_id = -1;
static int hf_srp_login_req_target_port_id = -1;
static int hf_srp_req_lim_delta = -1;
static int hf_srp_login_rsp_max_it_iu_len = -1;
static int hf_srp_login_rsp_max_ti_iu_len = -1;
static int hf_srp_buf_fmt = -1;
static int hf_srp_login_rsp_rsp_flags = -1;
static int hf_srp_reason = -1;
static int hf_srp_lun = -1;
static int hf_srp_tsk_mgmt_func = -1;
static int hf_srp_tsk_mgmt_task_tag = -1;
static int hf_srp_cmd_buf_fmt = -1;
static int hf_srp_cmd_data_out_desc_cnt = -1;
static int hf_srp_cmd_data_in_desc_cnt = -1;
static int hf_srp_cmd_task_attr = -1;
static int hf_srp_cmd_add_cdb_len = -1;
static int hf_srp_cmd_cdb = -1;
static int hf_srp_rsp_flags = -1;
static int hf_srp_rsp_status = -1;
static int hf_srp_rsp_data_out_res_cnt = -1;
static int hf_srp_rsp_data_in_res_cnt = -1;
static int hf_srp_rsp_sense_data_len = -1;
static int hf_srp_rsp_resp_data_len = -1;
static int hf_srp_reserved1 = -1;
static int hf_srp_reserved2 = -1;
static int hf_srp_reserved3 = -1;
static int hf_srp_reserved4 = -1;
static int hf_srp_reserved5 = -1;

static gint ett_srp = -1;

static expert_module_t *expert_srp;
static expert_field ei_srp_unknown_opcode;
/* ── Value strings ─────────────────────────────────────────────── */

static const value_string srp_opcodes[] = {
    { 0x00, "Login Request" },
    { 0x01, "Task Management" },
    { 0x02, "SCSI Command" },
    { 0x03, "Initiator Logout" },
    { 0x80, "Target Logout" },
    { 0x81, "Credit Request" },
    { 0x82, "AER Request" },
    { 0x41, "AER Response" },
    { 0x42, "Credit Response" },
    { 0xc0, "Login Response" },
    { 0xc1, "SCSI Response" },
    { 0xc2, "Login Reject" },
    { 0, NULL }
};

static const value_string srp_tsk_funcs[] = {
    { 0x01, "Abort Task" },
    { 0x02, "Abort Task Set" },
    { 0x04, "Logical Unit Reset" },
    { 0x08, "Clear Task Set" },
    { 0x10, "Clear ACA" },
    { 0x20, "Query Task" },
    { 0x40, "Query Task Set" },
    { 0x80, "Query Asynchronous Event" },
    { 0, NULL }
};

/* Add a field only when its full range is present in the IU: the Lua
 * reference dissector drops out-of-range adds silently, so a truncated
 * IU shows exactly the fields that fit, in layout order. The guard is
 * the bounds check for every offset (also what the fuzzers want).
 */
static void
srp_add_item(proto_tree *tree, int hfindex, tvbuff_t *tvb,
             const gint offset, const gint length)
{
    if (offset >= 0 && offset + length <= tvb_reported_length(tvb))
        proto_tree_add_item(tree, hfindex, tvb, offset, length, ENC_NA);
}

/* ── IU dissectors ─────────────────────────────────────────────── */

/* struct srp_login_req (64 bytes) */
static void
dissect_srp_login_req(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_reserved1, tvb, 1, 7);
    srp_add_item(t, hf_srp_login_req_req_it_iu_len, tvb, 16, 4);
    srp_add_item(t, hf_srp_reserved2, tvb, 20, 4);
    srp_add_item(t, hf_srp_login_req_req_buf_fmt, tvb, 24, 2);
    srp_add_item(t, hf_srp_login_req_req_flags, tvb, 26, 1);
    srp_add_item(t, hf_srp_reserved3, tvb, 27, 1);
    srp_add_item(t, hf_srp_login_req_imm_data_offset, tvb, 28, 2);
    srp_add_item(t, hf_srp_reserved4, tvb, 30, 2);
    srp_add_item(t, hf_srp_login_req_initiator_port_id, tvb, 32, 16);
    srp_add_item(t, hf_srp_login_req_target_port_id, tvb, 48, 16);
}

/* struct srp_login_rsp (52 bytes) */
static void
dissect_srp_login_rsp(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_reserved1, tvb, 1, 3);
    srp_add_item(t, hf_srp_req_lim_delta, tvb, 4, 4);
    srp_add_item(t, hf_srp_login_rsp_max_it_iu_len, tvb, 16, 4);
    srp_add_item(t, hf_srp_login_rsp_max_ti_iu_len, tvb, 20, 4);
    srp_add_item(t, hf_srp_buf_fmt, tvb, 24, 2);
    srp_add_item(t, hf_srp_login_rsp_rsp_flags, tvb, 26, 1);
    srp_add_item(t, hf_srp_reserved2, tvb, 27, 25);
}

/* struct srp_login_rej (32 bytes) */
static void
dissect_srp_login_rej(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_reserved1, tvb, 1, 3);
    srp_add_item(t, hf_srp_reason, tvb, 4, 4);
    srp_add_item(t, hf_srp_reserved2, tvb, 16, 8);
    srp_add_item(t, hf_srp_buf_fmt, tvb, 24, 2);
    srp_add_item(t, hf_srp_reserved3, tvb, 26, 6);
}

/* struct srp_t_logout (16 bytes) */
static void
dissect_srp_t_logout(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_sol_not, tvb, 1, 1);
    srp_add_item(t, hf_srp_reserved1, tvb, 2, 2);
    srp_add_item(t, hf_srp_reason, tvb, 4, 4);
}

/* struct srp_tsk_mgmt (48 bytes) */
static void
dissect_srp_tsk_mgmt(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_sol_not, tvb, 1, 1);
    srp_add_item(t, hf_srp_reserved1, tvb, 2, 6);
    srp_add_item(t, hf_srp_reserved2, tvb, 16, 4);
    srp_add_item(t, hf_srp_lun, tvb, 20, 8);
    srp_add_item(t, hf_srp_reserved3, tvb, 28, 2);
    srp_add_item(t, hf_srp_tsk_mgmt_func, tvb, 30, 1);
    srp_add_item(t, hf_srp_reserved4, tvb, 31, 1);
    srp_add_item(t, hf_srp_tsk_mgmt_task_tag, tvb, 32, 8);
    srp_add_item(t, hf_srp_reserved5, tvb, 40, 8);
}

/* struct srp_cmd (48-byte fixed part) */
static void
dissect_srp_cmd(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_sol_not, tvb, 1, 1);
    srp_add_item(t, hf_srp_reserved1, tvb, 2, 3);
    srp_add_item(t, hf_srp_cmd_buf_fmt, tvb, 5, 1);
    srp_add_item(t, hf_srp_cmd_data_out_desc_cnt, tvb, 6, 1);
    srp_add_item(t, hf_srp_cmd_data_in_desc_cnt, tvb, 7, 1);
    srp_add_item(t, hf_srp_reserved2, tvb, 16, 4);
    srp_add_item(t, hf_srp_lun, tvb, 20, 8);
    srp_add_item(t, hf_srp_reserved3, tvb, 28, 1);
    srp_add_item(t, hf_srp_cmd_task_attr, tvb, 29, 1);
    srp_add_item(t, hf_srp_reserved4, tvb, 30, 1);
    srp_add_item(t, hf_srp_cmd_add_cdb_len, tvb, 31, 1);
    srp_add_item(t, hf_srp_cmd_cdb, tvb, 32, 16);
}

/* struct srp_rsp (36-byte fixed part) */
static void
dissect_srp_rsp(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_sol_not, tvb, 1, 1);
    srp_add_item(t, hf_srp_reserved1, tvb, 2, 2);
    srp_add_item(t, hf_srp_req_lim_delta, tvb, 4, 4);
    srp_add_item(t, hf_srp_reserved2, tvb, 16, 2);
    srp_add_item(t, hf_srp_rsp_flags, tvb, 18, 1);
    srp_add_item(t, hf_srp_rsp_status, tvb, 19, 1);
    srp_add_item(t, hf_srp_rsp_data_out_res_cnt, tvb, 20, 4);
    srp_add_item(t, hf_srp_rsp_data_in_res_cnt, tvb, 24, 4);
    srp_add_item(t, hf_srp_rsp_sense_data_len, tvb, 28, 4);
    srp_add_item(t, hf_srp_rsp_resp_data_len, tvb, 32, 4);
}

/* struct srp_cred_req (16 bytes) */
static void
dissect_srp_cred_req(proto_tree *t, tvbuff_t *tvb)
{
    srp_add_item(t, hf_srp_sol_not, tvb, 1, 1);
    srp_add_item(t, hf_srp_reserved1, tvb, 2, 2);
    srp_add_item(t, hf_srp_req_lim_delta, tvb, 4, 4);
}

/* ── Main dissector ────────────────────────────────────────────── */

static int
dissect_srpd(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SRP");

    guint8 opcode = tvb_get_uint8(tvb, 0);
    const gchar *name = try_val_to_str(opcode, srp_opcodes);

    proto_item *ti = proto_tree_add_item(tree, proto_srp, tvb, 0, -1, ENC_NA);
    if (ti != NULL) {
        proto_item_set_text(ti, "SCSI RDMA Protocol (%s)",
                           name != NULL ? name : "Unknown opcode");
    }
    proto_tree *t = proto_item_add_subtree(ti, ett_srp);

    srp_add_item(t, hf_srp_opcode, tvb, 0, 1);
    srp_add_item(t, hf_srp_tag, tvb, 8, 8);

    switch (opcode) {
    case 0x00: dissect_srp_login_req(t, tvb); break;
    case 0x01: dissect_srp_tsk_mgmt(t, tvb); break;
    case 0x02: dissect_srp_cmd(t, tvb); break;
    case 0x03:
    case 0x42:
        /* struct srp_i_logout / srp_cred_rsp: opcode + reserved[7] + tag */
        srp_add_item(t, hf_srp_reserved1, tvb, 1, 7);
        break;
    case 0x80: dissect_srp_t_logout(t, tvb); break;
    case 0x81: dissect_srp_cred_req(t, tvb); break;
    case 0xc0: dissect_srp_login_rsp(t, tvb); break;
    case 0xc1: dissect_srp_rsp(t, tvb); break;
    case 0xc2: dissect_srp_login_rej(t, tvb); break;
    default:
        if (tree != NULL)
            expert_add_info_format(pinfo, ti, &ei_srp_unknown_opcode,
                                   "Unknown SRP opcode: 0x%02x", opcode);
        break;
    }
    return tvb_captured_length(tvb);
}

void
proto_register_srp(void)
{
    static hf_register_info hf[] = {
        { &hf_srp_opcode,
            { "Opcode", "srp.opcode", FT_UINT8, BASE_HEX,
              VALS(srp_opcodes), 0, NULL, HFILL }},
        { &hf_srp_sol_not,
            { "Solicit Notification", "srp.sol_not", FT_BOOLEAN, 8,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_tag,
            { "Tag", "srp.tag", FT_UINT64, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_req_it_iu_len,
            { "Requester to responder IU length", "srp.login_req.req_it_iu_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_req_buf_fmt,
            { "Required buffer format", "srp.login_req.req_buf_fmt", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_req_flags,
            { "Request flags", "srp.login_req.req_flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_imm_data_offset,
            { "Immediate data offset (SRP2)", "srp.login_req.imm_data_offset", FT_UINT16, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_initiator_port_id,
            { "Initiator port ID", "srp.login_req.initiator_port_id", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_req_target_port_id,
            { "Target port ID", "srp.login_req.target_port_id", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_req_lim_delta,
            { "Request limit delta", "srp.req_lim_delta", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_rsp_max_it_iu_len,
            { "Maximum initiator to responder IU length", "srp.login_rsp.max_it_iu_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_rsp_max_ti_iu_len,
            { "Maximum responder to initiator IU length", "srp.login_rsp.max_ti_iu_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_buf_fmt,
            { "Buffer format", "srp.buf_fmt", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_login_rsp_rsp_flags,
            { "Response flags", "srp.login_rsp.rsp_flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reason,
            { "Reason", "srp.reason", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_lun,
            { "LUN", "srp.lun", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_tsk_mgmt_func,
            { "Task management function", "srp.tsk_mgmt.func", FT_UINT8, BASE_HEX,
              VALS(srp_tsk_funcs), 0, NULL, HFILL }},
        { &hf_srp_tsk_mgmt_task_tag,
            { "Task tag", "srp.tsk_mgmt.task_tag", FT_UINT64, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_buf_fmt,
            { "Buffer format", "srp.cmd.buf_fmt", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_data_out_desc_cnt,
            { "Data-out descriptor count", "srp.cmd.data_out_desc_cnt", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_data_in_desc_cnt,
            { "Data-in descriptor count", "srp.cmd.data_in_desc_cnt", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_task_attr,
            { "Task attribute", "srp.cmd.task_attr", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_add_cdb_len,
            { "Additional CDB length", "srp.cmd.add_cdb_len", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_cmd_cdb,
            { "CDB", "srp.cmd.cdb", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_flags,
            { "Flags", "srp.rsp.flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_status,
            { "SCSI status", "srp.rsp.status", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_data_out_res_cnt,
            { "Data-out residual count", "srp.rsp.data_out_res_cnt", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_data_in_res_cnt,
            { "Data-in residual count", "srp.rsp.data_in_res_cnt", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_sense_data_len,
            { "Sense data length", "srp.rsp.sense_data_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_rsp_resp_data_len,
            { "Response data length", "srp.rsp.resp_data_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reserved1,
            { "Reserved1", "srp.reserved1", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reserved2,
            { "Reserved2", "srp.reserved2", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reserved3,
            { "Reserved3", "srp.reserved3", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reserved4,
            { "Reserved4", "srp.reserved4", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_srp_reserved5,
            { "Reserved5", "srp.reserved5", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_srp
    };

    static ei_register_info ei[] = {
        { &ei_srp_unknown_opcode,
            { "srp.unknown_opcode", PI_UNDECODED, PI_WARN,
              "Unknown SRP opcode" }},
    };

    proto_srp = proto_register_protocol(
        "SCSI RDMA Protocol", /* name */
        "SCSI RDMA",          /* short name — "SRP" is taken by the
                              * H.324 SRP dissector (packet-srp.c) */
        "scsi.srp"           /* filter_name — the exported_pdu name */
    );

    proto_register_field_array(proto_srp, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_srp = expert_register_protocol(proto_srp);
    expert_register_field_array(expert_srp, ei, array_length(ei));

    /* Registered by name only ("scsi.srp") — see proto_handoff_srp. */
    register_dissector("scsi.srp", dissect_srpd, proto_srp);
}

void
proto_handoff_srp(void)
{
    /* Registered by name only: SRP IUs are carried by an RDMA
     * transport (InfiniBand, iWARP, RoCE), and there is no port or
     * ethertype to key on. The name matches what
     * packet-exported_pdu's DISSECTOR_NAME tag (0x000C) writes, so
     * exported-PDU captures dissect out of the box; for live traffic
     * use Decode-As on the RDMA transport.
     */
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 filetype=c:
 * :tabSize=8:
 */
