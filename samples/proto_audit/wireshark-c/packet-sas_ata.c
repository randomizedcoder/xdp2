/* packet-sas_ata.c
 * Routines for the SAS SSP IUs, the SAS IDENTIFY address frame, and
 * the ATA register FIS structures
 *
 * Serial Attached SCSI (T10 SAS-3) SSP frames, the SAS IDENTIFY
 * address frame, and the T13 Serial ATA register FIS host-to-device /
 * device-to-host structures used for STP/SATA bridging (the FIS
 * structs live in Linux's include/scsi/sas.h precisely because libsas
 * needs them there).
 *
 * Ported from the proto-audit Lua dissectors (lua/sas_ssp.lua,
 * lua/ata_fis.lua) and the audit's curated field reference
 * (samples/proto_audit/specs/sas.md), cross-checked byte-for-byte
 * against Linux include/scsi/sas.h — the header proto-audit extracts
 * its IR definitions from.
 *
 * Registration: each message type is its own protocol, registered by
 * the exact name proto-audit writes into the exported_pdu
 * DISSECTOR_NAME tag (0x000C) of its UpperPDU-framed templates
 * (ssp.frame_hdr, ssp.command_iu, ssp.response_iu, ssp.xfer_rdy_iu,
 * ssp.tmf_iu, sas.identify, ata.h2d_fis, ata.d2h_fis), so
 * find_dissector() in packet-exported_pdu.c resolves here. None of
 * these are dissected by stock Wireshark 4.6 (packet-sata.c only
 * covers SAT commands inside SCSI; the old packet-ata.c is long gone).
 * Note the short names must avoid stock "SSP" (the Scripting Service
 * Protocol already claims it).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>

void proto_register_sas_ata(void);
void proto_handoff_sas_ata(void);

/* ── Wire format ───────────────────────────────────────────────────
 * SSP frame header (struct ssp_frame_hdr, 24 bytes):
 *   byte 0        frame_type (0x05 XFER_RDY, 0x06 COMMAND,
 *                 0x07 RESPONSE, 0x16 TASK)
 *   bytes 1-3     hashed destination SAS address
 *   byte 4        reserved
 *   bytes 5-7     hashed source SAS address
 *   bytes 8-9     reserved
 *   byte 10       changing_data_ptr | retransmit | retry_data_frames
 *   byte 11       num_fill_bytes (top 2 bits)
 *   bytes 12-15   reserved
 *   bytes 16-17   tag
 *   bytes 18-19   target port transfer tag
 *   bytes 20-23   data offset
 *
 * The other IUs are flat as documented in include/scsi/sas.h. IUs may
 * arrive truncated; the Lua reference drops out-of-range adds
 * silently, so the C port guards every add (sas_add_item) and keeps
 * the Lua's explicit length-conditional adds (tmf_iu._r_c,
 * identify._un21_27, identify.crc) as explicit checks — identical
 * field output on short frames, every offset bounds-checked.
 */

static int proto_ssp_frame_hdr = -1;
static int proto_ssp_command_iu = -1;
static int proto_ssp_response_iu = -1;
static int proto_ssp_xfer_rdy = -1;
static int proto_ssp_tmf_iu = -1;
static int proto_sas_identify = -1;
static int proto_ata_h2d_fis = -1;
static int proto_ata_d2h_fis = -1;

static gint ett_ssp_frame_hdr = -1;
static gint ett_ssp_command_iu = -1;
static gint ett_ssp_response_iu = -1;
static gint ett_ssp_xfer_rdy = -1;
static gint ett_ssp_tmf_iu = -1;
static gint ett_sas_identify = -1;
static gint ett_ata_h2d_fis = -1;
static gint ett_ata_d2h_fis = -1;

/* ── SSP frame header fields ────────────────────────────────────── */
static int hf_ssp_frame_hdr_frame_type = -1;
static int hf_ssp_frame_hdr_hashed_dest_addr = -1;
static int hf_ssp_frame_hdr__r_a = -1;
static int hf_ssp_frame_hdr_hashed_src_addr = -1;
static int hf_ssp_frame_hdr__r_b = -1;
static int hf_ssp_frame_hdr_flags1 = -1;
static int hf_ssp_frame_hdr_changing_data_ptr = -1;
static int hf_ssp_frame_hdr_retransmit = -1;
static int hf_ssp_frame_hdr_retry_data_frames = -1;
static int hf_ssp_frame_hdr_flags2 = -1;
static int hf_ssp_frame_hdr_num_fill_bytes = -1;
static int hf_ssp_frame_hdr__r_e = -1;
static int hf_ssp_frame_hdr_tag = -1;
static int hf_ssp_frame_hdr_tptt = -1;
static int hf_ssp_frame_hdr_data_offs = -1;

/* ── SSP Command IU fields ──────────────────────────────────────── */
static int hf_ssp_command_iu_lun = -1;
static int hf_ssp_command_iu__r_a = -1;
static int hf_ssp_command_iu_efb = -1;
static int hf_ssp_command_iu_prio = -1;
static int hf_ssp_command_iu_attr = -1;
static int hf_ssp_command_iu_efb_prio_attr = -1;
static int hf_ssp_command_iu__r_b = -1;
static int hf_ssp_command_iu_add_cdb_len = -1;
static int hf_ssp_command_iu__r_c = -1;
static int hf_ssp_command_iu_add_cdb_len_flags = -1;
static int hf_ssp_command_iu_cdb = -1;

/* ── SSP Response IU fields ─────────────────────────────────────── */
static int hf_ssp_response_iu__r_a = -1;
static int hf_ssp_response_iu_datapres = -1;
static int hf_ssp_response_iu__r_b = -1;
static int hf_ssp_response_iu_datapres_flags = -1;
static int hf_ssp_response_iu_status = -1;
static int hf_ssp_response_iu__r_c = -1;
static int hf_ssp_response_iu_sense_data_len = -1;
static int hf_ssp_response_iu_response_data_len = -1;

/* ── XFER_RDY IU fields ─────────────────────────────────────────── */
static int hf_ssp_xfer_rdy_requested_offset = -1;
static int hf_ssp_xfer_rdy_write_data_len = -1;
static int hf_ssp_xfer_rdy__r_a = -1;

/* ── SSP Task Management Function IU fields ─────────────────────── */
static int hf_ssp_tmf_iu_lun = -1;
static int hf_ssp_tmf_iu__r_a = -1;
static int hf_ssp_tmf_iu_tmf = -1;
static int hf_ssp_tmf_iu__r_b = -1;
static int hf_ssp_tmf_iu_tag = -1;
static int hf_ssp_tmf_iu__r_c = -1;

/* ── SAS IDENTIFY address frame fields ──────────────────────────── */
static int hf_sas_identify_frame_type = -1;
static int hf_sas_identify_dev_type = -1;
static int hf_sas_identify__un0 = -1;
static int hf_sas_identify_frame_type_dev_type = -1;
static int hf_sas_identify__un1 = -1;
static int hf_sas_identify_ssp_iport = -1;
static int hf_sas_identify_stp_iport = -1;
static int hf_sas_identify_smp_iport = -1;
static int hf_sas_identify_initiator_bits = -1;
static int hf_sas_identify_ssp_tport = -1;
static int hf_sas_identify_stp_tport = -1;
static int hf_sas_identify_smp_tport = -1;
static int hf_sas_identify_target_bits = -1;
static int hf_sas_identify__un4_11 = -1;
static int hf_sas_identify_sas_addr = -1;
static int hf_sas_identify_phy_id = -1;
static int hf_sas_identify__un21_27 = -1;
static int hf_sas_identify_crc = -1;

/* ── ATA Register FIS Host-to-Device fields ─────────────────────── */
static int hf_ata_h2d_fis_fis_type = -1;
static int hf_ata_h2d_fis_flags = -1;
static int hf_ata_h2d_fis_c_bit = -1;
static int hf_ata_h2d_fis_command = -1;
static int hf_ata_h2d_fis_features = -1;
static int hf_ata_h2d_fis_lbal = -1;
static int hf_ata_h2d_fis_lbam = -1;
static int hf_ata_h2d_fis_lbah = -1;
static int hf_ata_h2d_fis_device = -1;
static int hf_ata_h2d_fis_lbal_exp = -1;
static int hf_ata_h2d_fis_lbam_exp = -1;
static int hf_ata_h2d_fis_lbah_exp = -1;
static int hf_ata_h2d_fis_features_exp = -1;
static int hf_ata_h2d_fis_sector_count = -1;
static int hf_ata_h2d_fis_sector_count_exp = -1;
static int hf_ata_h2d_fis__r_a = -1;
static int hf_ata_h2d_fis_control = -1;
static int hf_ata_h2d_fis__r_b = -1;

/* ── ATA Register FIS Device-to-Host fields ─────────────────────── */
static int hf_ata_d2h_fis_fis_type = -1;
static int hf_ata_d2h_fis_flags = -1;
static int hf_ata_d2h_fis_status = -1;
static int hf_ata_d2h_fis_error = -1;
static int hf_ata_d2h_fis_lbal = -1;
static int hf_ata_d2h_fis_lbam = -1;
static int hf_ata_d2h_fis_lbah = -1;
static int hf_ata_d2h_fis_device = -1;
static int hf_ata_d2h_fis_lbal_exp = -1;
static int hf_ata_d2h_fis_lbam_exp = -1;
static int hf_ata_d2h_fis_lbah_exp = -1;
static int hf_ata_d2h_fis__r_a = -1;
static int hf_ata_d2h_fis_sector_count = -1;
static int hf_ata_d2h_fis_sector_count_exp = -1;
static int hf_ata_d2h_fis__r_b = -1;
static int hf_ata_d2h_fis__r_c = -1;
static int hf_ata_d2h_fis__r_d = -1;

/* ── Value strings ─────────────────────────────────────────────── */

static const value_string ssp_frame_types[] = {
    { 0x05, "XFER_RDY" },
    { 0x06, "COMMAND" },
    { 0x07, "RESPONSE" },
    { 0x16, "TASK" },
    { 0, NULL }
};

static const value_string ssp_task_attrs[] = {
    { 0x0, "Simple" },
    { 0x1, "Head of queue" },
    { 0x2, "Ordered" },
    { 0x4, "ACA" },
    { 0, NULL }
};

static const value_string ssp_datapres[] = {
    { 0x0, "No data" },
    { 0x1, "Response data" },
    { 0x2, "Sense data" },
    { 0, NULL }
};

static const value_string ssp_tmf_funcs[] = {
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

static const value_string sas_frame_types[] = {
    { 0x1, "IDENTIFY" },
    { 0, NULL }
};

static const value_string sas_dev_types[] = {
    { 0x0, "No device" },
    { 0x1, "SAS end device" },
    { 0x2, "Edge expander" },
    { 0x3, "Fanout expander" },
    { 0x5, "SATA (behind STP bridge)" },
    { 0, NULL }
};

static const value_string ata_h2d_fis_types[] = {
    { 0x27, "Register FIS Host-to-Device" },
    { 0, NULL }
};

static const value_string ata_d2h_fis_types[] = {
    { 0x34, "Register FIS Device-to-Host" },
    { 0, NULL }
};

/* Add a field only when its full range is present: the Lua reference
 * drops out-of-range adds silently, so a truncated frame shows exactly
 * the fields that fit. The guard is the bounds check for every offset
 * (also what the fuzzers want).
 */
static void
sas_add_item(proto_tree *tree, int hfindex, tvbuff_t *tvb,
             const gint offset, const gint length)
{
    if (offset >= 0 && offset + length <= tvb_reported_length(tvb))
        proto_tree_add_item(tree, hfindex, tvb, offset, length, ENC_NA);
}

/* ── SSP frame header (struct ssp_frame_hdr, 24 bytes) ──────────── */

static int
dissect_ssp_frame_hdr(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SSP");
    proto_item *ti = proto_tree_add_item(tree, proto_ssp_frame_hdr, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ssp_frame_hdr);

    sas_add_item(t, hf_ssp_frame_hdr_frame_type, tvb, 0, 1);
    sas_add_item(t, hf_ssp_frame_hdr_hashed_dest_addr, tvb, 1, 3);
    sas_add_item(t, hf_ssp_frame_hdr__r_a, tvb, 4, 1);
    sas_add_item(t, hf_ssp_frame_hdr_hashed_src_addr, tvb, 5, 3);
    sas_add_item(t, hf_ssp_frame_hdr__r_b, tvb, 8, 2);
    sas_add_item(t, hf_ssp_frame_hdr_changing_data_ptr, tvb, 10, 1);
    sas_add_item(t, hf_ssp_frame_hdr_retransmit, tvb, 10, 1);
    sas_add_item(t, hf_ssp_frame_hdr_retry_data_frames, tvb, 10, 1);
    sas_add_item(t, hf_ssp_frame_hdr_flags1, tvb, 10, 1);
    sas_add_item(t, hf_ssp_frame_hdr_num_fill_bytes, tvb, 11, 1);
    sas_add_item(t, hf_ssp_frame_hdr_flags2, tvb, 11, 1);
    sas_add_item(t, hf_ssp_frame_hdr__r_e, tvb, 12, 4);
    sas_add_item(t, hf_ssp_frame_hdr_tag, tvb, 16, 2);
    sas_add_item(t, hf_ssp_frame_hdr_tptt, tvb, 18, 2);
    sas_add_item(t, hf_ssp_frame_hdr_data_offs, tvb, 20, 4);
    return tvb_captured_length(tvb);
}

/* ── SSP Command IU (struct ssp_command_iu, 28 bytes fixed) ─────── */

static int
dissect_ssp_command_iu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SSP");
    proto_item *ti = proto_tree_add_item(tree, proto_ssp_command_iu, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ssp_command_iu);

    sas_add_item(t, hf_ssp_command_iu_lun, tvb, 0, 8);
    sas_add_item(t, hf_ssp_command_iu__r_a, tvb, 8, 1);
    sas_add_item(t, hf_ssp_command_iu_efb, tvb, 9, 1);
    sas_add_item(t, hf_ssp_command_iu_prio, tvb, 9, 1);
    sas_add_item(t, hf_ssp_command_iu_attr, tvb, 9, 1);
    sas_add_item(t, hf_ssp_command_iu_efb_prio_attr, tvb, 9, 1);
    sas_add_item(t, hf_ssp_command_iu__r_b, tvb, 10, 1);
    sas_add_item(t, hf_ssp_command_iu_add_cdb_len, tvb, 11, 1);
    sas_add_item(t, hf_ssp_command_iu__r_c, tvb, 11, 1);
    sas_add_item(t, hf_ssp_command_iu_add_cdb_len_flags, tvb, 11, 1);
    sas_add_item(t, hf_ssp_command_iu_cdb, tvb, 12, 16);
    return tvb_captured_length(tvb);
}

/* ── SSP Response IU (struct ssp_response_iu, 24 bytes) ─────────── */

static int
dissect_ssp_response_iu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SSP");
    proto_item *ti = proto_tree_add_item(tree, proto_ssp_response_iu, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ssp_response_iu);

    sas_add_item(t, hf_ssp_response_iu__r_a, tvb, 0, 10);
    sas_add_item(t, hf_ssp_response_iu_datapres, tvb, 10, 1);
    sas_add_item(t, hf_ssp_response_iu__r_b, tvb, 10, 1);
    sas_add_item(t, hf_ssp_response_iu_datapres_flags, tvb, 10, 1);
    sas_add_item(t, hf_ssp_response_iu_status, tvb, 11, 1);
    sas_add_item(t, hf_ssp_response_iu__r_c, tvb, 12, 4);
    sas_add_item(t, hf_ssp_response_iu_sense_data_len, tvb, 16, 4);
    sas_add_item(t, hf_ssp_response_iu_response_data_len, tvb, 20, 4);
    return tvb_captured_length(tvb);
}

/* ── XFER_RDY IU (struct xfer_rdy_iu, 12 bytes) ─────────────────── */

static int
dissect_ssp_xfer_rdy(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SSP");
    proto_item *ti = proto_tree_add_item(tree, proto_ssp_xfer_rdy, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ssp_xfer_rdy);

    sas_add_item(t, hf_ssp_xfer_rdy_requested_offset, tvb, 0, 4);
    sas_add_item(t, hf_ssp_xfer_rdy_write_data_len, tvb, 4, 4);
    sas_add_item(t, hf_ssp_xfer_rdy__r_a, tvb, 8, 4);
    return tvb_captured_length(tvb);
}

/* ── SSP Task Management Function IU (struct ssp_tmf_iu, 28 bytes) ── */

static int
dissect_ssp_tmf_iu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SSP");
    proto_item *ti = proto_tree_add_item(tree, proto_ssp_tmf_iu, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ssp_tmf_iu);

    sas_add_item(t, hf_ssp_tmf_iu_lun, tvb, 0, 8);
    sas_add_item(t, hf_ssp_tmf_iu__r_a, tvb, 8, 2);
    sas_add_item(t, hf_ssp_tmf_iu_tmf, tvb, 10, 1);
    sas_add_item(t, hf_ssp_tmf_iu__r_b, tvb, 11, 1);
    sas_add_item(t, hf_ssp_tmf_iu_tag, tvb, 12, 2);
    if (tvb_reported_length(tvb) >= 28)
        sas_add_item(t, hf_ssp_tmf_iu__r_c, tvb, 14, 14);
    return tvb_captured_length(tvb);
}

/* ── SAS IDENTIFY address frame (struct sas_identify_frame, 32 B) ── */

static int
dissect_sas_identify(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "SAS");
    proto_item *ti = proto_tree_add_item(tree, proto_sas_identify, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_sas_identify);

    sas_add_item(t, hf_sas_identify_frame_type, tvb, 0, 1);
    sas_add_item(t, hf_sas_identify_dev_type, tvb, 0, 1);
    sas_add_item(t, hf_sas_identify__un0, tvb, 0, 1);
    sas_add_item(t, hf_sas_identify_frame_type_dev_type, tvb, 0, 1);
    sas_add_item(t, hf_sas_identify__un1, tvb, 1, 1);
    sas_add_item(t, hf_sas_identify_ssp_iport, tvb, 2, 1);
    sas_add_item(t, hf_sas_identify_stp_iport, tvb, 2, 1);
    sas_add_item(t, hf_sas_identify_smp_iport, tvb, 2, 1);
    sas_add_item(t, hf_sas_identify_initiator_bits, tvb, 2, 1);
    sas_add_item(t, hf_sas_identify_ssp_tport, tvb, 3, 1);
    sas_add_item(t, hf_sas_identify_stp_tport, tvb, 3, 1);
    sas_add_item(t, hf_sas_identify_smp_tport, tvb, 3, 1);
    sas_add_item(t, hf_sas_identify_target_bits, tvb, 3, 1);
    sas_add_item(t, hf_sas_identify__un4_11, tvb, 4, 8);
    sas_add_item(t, hf_sas_identify_sas_addr, tvb, 12, 8);
    sas_add_item(t, hf_sas_identify_phy_id, tvb, 20, 1);
    if (tvb_reported_length(tvb) >= 21)
        sas_add_item(t, hf_sas_identify__un21_27, tvb, 21, 7);
    if (tvb_reported_length(tvb) >= 28)
        sas_add_item(t, hf_sas_identify_crc, tvb, 24, 4);
    return tvb_captured_length(tvb);
}

/* ── ATA Register FIS Host-to-Device (struct host_to_dev_fis) ──── */

static int
dissect_ata_h2d_fis(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "ATA");
    proto_item *ti = proto_tree_add_item(tree, proto_ata_h2d_fis, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ata_h2d_fis);

    sas_add_item(t, hf_ata_h2d_fis_fis_type, tvb, 0, 1);
    sas_add_item(t, hf_ata_h2d_fis_c_bit, tvb, 1, 1);
    sas_add_item(t, hf_ata_h2d_fis_flags, tvb, 1, 1);
    sas_add_item(t, hf_ata_h2d_fis_command, tvb, 2, 1);
    sas_add_item(t, hf_ata_h2d_fis_features, tvb, 3, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbal, tvb, 4, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbam, tvb, 5, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbah, tvb, 6, 1);
    sas_add_item(t, hf_ata_h2d_fis_device, tvb, 7, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbal_exp, tvb, 8, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbam_exp, tvb, 9, 1);
    sas_add_item(t, hf_ata_h2d_fis_lbah_exp, tvb, 10, 1);
    sas_add_item(t, hf_ata_h2d_fis_features_exp, tvb, 11, 1);
    sas_add_item(t, hf_ata_h2d_fis_sector_count, tvb, 12, 1);
    sas_add_item(t, hf_ata_h2d_fis_sector_count_exp, tvb, 13, 1);
    sas_add_item(t, hf_ata_h2d_fis__r_a, tvb, 14, 1);
    sas_add_item(t, hf_ata_h2d_fis_control, tvb, 15, 1);
    sas_add_item(t, hf_ata_h2d_fis__r_b, tvb, 16, 4);
    return tvb_captured_length(tvb);
}

/* ── ATA Register FIS Device-to-Host (struct dev_to_host_fis) ──── */

static int
dissect_ata_d2h_fis(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "ATA");
    proto_item *ti = proto_tree_add_item(tree, proto_ata_d2h_fis, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_ata_d2h_fis);

    sas_add_item(t, hf_ata_d2h_fis_fis_type, tvb, 0, 1);
    sas_add_item(t, hf_ata_d2h_fis_flags, tvb, 1, 1);
    sas_add_item(t, hf_ata_d2h_fis_status, tvb, 2, 1);
    sas_add_item(t, hf_ata_d2h_fis_error, tvb, 3, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbal, tvb, 4, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbam, tvb, 5, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbah, tvb, 6, 1);
    sas_add_item(t, hf_ata_d2h_fis_device, tvb, 7, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbal_exp, tvb, 8, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbam_exp, tvb, 9, 1);
    sas_add_item(t, hf_ata_d2h_fis_lbah_exp, tvb, 10, 1);
    sas_add_item(t, hf_ata_d2h_fis__r_a, tvb, 11, 1);
    sas_add_item(t, hf_ata_d2h_fis_sector_count, tvb, 12, 1);
    sas_add_item(t, hf_ata_d2h_fis_sector_count_exp, tvb, 13, 1);
    sas_add_item(t, hf_ata_d2h_fis__r_b, tvb, 14, 1);
    sas_add_item(t, hf_ata_d2h_fis__r_c, tvb, 15, 1);
    sas_add_item(t, hf_ata_d2h_fis__r_d, tvb, 16, 4);
    return tvb_captured_length(tvb);
}

void
proto_register_sas_ata(void)
{
    static hf_register_info hf[] = {
        /* SSP frame header */
        { &hf_ssp_frame_hdr_frame_type,
            { "Frame type", "ssp.frame_hdr.frame_type", FT_UINT8, BASE_HEX,
              VALS(ssp_frame_types), 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_hashed_dest_addr,
            { "Hashed destination address", "ssp.frame_hdr.hashed_dest_addr", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr__r_a,
            { "Reserved a", "ssp.frame_hdr._r_a", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_hashed_src_addr,
            { "Hashed source address", "ssp.frame_hdr.hashed_src_addr", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr__r_b,
            { "Reserved b", "ssp.frame_hdr._r_b", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_flags1,
            { "Flags 1", "ssp.frame_hdr.flags1", FT_UINT8, BASE_HEX,
              NULL, 0x07, NULL, HFILL }},
        { &hf_ssp_frame_hdr_changing_data_ptr,
            { "Changing data pointer", "ssp.frame_hdr.changing_data_ptr", FT_BOOLEAN, 8,
              NULL, 0x80, NULL, HFILL }},
        { &hf_ssp_frame_hdr_retransmit,
            { "Retransmit", "ssp.frame_hdr.retransmit", FT_BOOLEAN, 8,
              NULL, 0x40, NULL, HFILL }},
        { &hf_ssp_frame_hdr_retry_data_frames,
            { "Retry data frames", "ssp.frame_hdr.retry_data_frames", FT_BOOLEAN, 8,
              NULL, 0x20, NULL, HFILL }},
        { &hf_ssp_frame_hdr_flags2,
            { "Flags 2", "ssp.frame_hdr.flags2", FT_UINT8, BASE_HEX,
              NULL, 0xC0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_num_fill_bytes,
            { "Number of fill bytes", "ssp.frame_hdr.num_fill_bytes", FT_UINT8, BASE_DEC,
              NULL, 0xC0, NULL, HFILL }},
        { &hf_ssp_frame_hdr__r_e,
            { "Reserved e", "ssp.frame_hdr._r_e", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_tag,
            { "Tag", "ssp.frame_hdr.tag", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_tptt,
            { "Target port transfer tag", "ssp.frame_hdr.tptt", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_frame_hdr_data_offs,
            { "Data offset", "ssp.frame_hdr.data_offs", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        /* SSP Command IU */
        { &hf_ssp_command_iu_lun,
            { "LUN", "ssp.command_iu.lun", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_command_iu__r_a,
            { "Reserved a", "ssp.command_iu._r_a", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_command_iu_efb,
            { "Enable first burst", "ssp.command_iu.efb", FT_BOOLEAN, 8,
              NULL, 0x80, NULL, HFILL }},
        { &hf_ssp_command_iu_prio,
            { "Priority", "ssp.command_iu.prio", FT_UINT8, BASE_DEC,
              NULL, 0x78, NULL, HFILL }},
        { &hf_ssp_command_iu_attr,
            { "Task attribute", "ssp.command_iu.attr", FT_UINT8, BASE_HEX,
              VALS(ssp_task_attrs), 0x07, NULL, HFILL }},
        { &hf_ssp_command_iu_efb_prio_attr,
            { "EFB / priority / attribute", "ssp.command_iu.efb_prio_attr", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_command_iu__r_b,
            { "Reserved b", "ssp.command_iu._r_b", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_command_iu_add_cdb_len,
            { "Additional CDB length", "ssp.command_iu.add_cdb_len", FT_UINT8, BASE_DEC,
              NULL, 0xFC, NULL, HFILL }},
        { &hf_ssp_command_iu__r_c,
            { "Reserved c", "ssp.command_iu._r_c", FT_UINT8, BASE_HEX,
              NULL, 0x03, NULL, HFILL }},
        { &hf_ssp_command_iu_add_cdb_len_flags,
            { "Additional CDB length / flags", "ssp.command_iu.add_cdb_len_flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_command_iu_cdb,
            { "CDB", "ssp.command_iu.cdb", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        /* SSP Response IU */
        { &hf_ssp_response_iu__r_a,
            { "Reserved a", "ssp.response_iu._r_a", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_response_iu_datapres,
            { "Data present", "ssp.response_iu.datapres", FT_UINT8, BASE_HEX,
              VALS(ssp_datapres), 0xC0, NULL, HFILL }},
        { &hf_ssp_response_iu__r_b,
            { "Reserved b", "ssp.response_iu._r_b", FT_UINT8, BASE_HEX,
              NULL, 0x3F, NULL, HFILL }},
        { &hf_ssp_response_iu_datapres_flags,
            { "Data present / flags", "ssp.response_iu.datapres_flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_response_iu_status,
            { "SCSI status", "ssp.response_iu.status", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_response_iu__r_c,
            { "Reserved c", "ssp.response_iu._r_c", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_response_iu_sense_data_len,
            { "Sense data length", "ssp.response_iu.sense_data_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_response_iu_response_data_len,
            { "Response data length", "ssp.response_iu.response_data_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        /* XFER_RDY IU */
        { &hf_ssp_xfer_rdy_requested_offset,
            { "Requested offset", "ssp.xfer_rdy_iu.requested_offset", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_xfer_rdy_write_data_len,
            { "Write data length", "ssp.xfer_rdy_iu.write_data_len", FT_UINT32, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_xfer_rdy__r_a,
            { "Reserved a", "ssp.xfer_rdy_iu._r_a", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        /* SSP Task Management Function IU */
        { &hf_ssp_tmf_iu_lun,
            { "LUN", "ssp.tmf_iu.lun", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_tmf_iu__r_a,
            { "Reserved a", "ssp.tmf_iu._r_a", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_tmf_iu_tmf,
            { "Task management function", "ssp.tmf_iu.tmf", FT_UINT8, BASE_HEX,
              VALS(ssp_tmf_funcs), 0, NULL, HFILL }},
        { &hf_ssp_tmf_iu__r_b,
            { "Reserved b", "ssp.tmf_iu._r_b", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_tmf_iu_tag,
            { "Tag", "ssp.tmf_iu.tag", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ssp_tmf_iu__r_c,
            { "Reserved c", "ssp.tmf_iu._r_c", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        /* SAS IDENTIFY address frame */
        { &hf_sas_identify_frame_type,
            { "Frame type", "sas.identify.frame_type", FT_UINT8, BASE_HEX,
              VALS(sas_frame_types), 0xF0, NULL, HFILL }},
        { &hf_sas_identify_dev_type,
            { "Device type", "sas.identify.dev_type", FT_UINT8, BASE_HEX,
              VALS(sas_dev_types), 0x0E, NULL, HFILL }},
        { &hf_sas_identify__un0,
            { "Reserved", "sas.identify._un0", FT_UINT8, BASE_HEX,
              NULL, 0x01, NULL, HFILL }},
        { &hf_sas_identify_frame_type_dev_type,
            { "Frame type / device type", "sas.identify.frame_type_dev_type", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify__un1,
            { "Reserved 1", "sas.identify._un1", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify_ssp_iport,
            { "SSP initiator port", "sas.identify.ssp_iport", FT_BOOLEAN, 8,
              NULL, 0x08, NULL, HFILL }},
        { &hf_sas_identify_stp_iport,
            { "STP initiator port", "sas.identify.stp_iport", FT_BOOLEAN, 8,
              NULL, 0x04, NULL, HFILL }},
        { &hf_sas_identify_smp_iport,
            { "SMP initiator port", "sas.identify.smp_iport", FT_BOOLEAN, 8,
              NULL, 0x02, NULL, HFILL }},
        { &hf_sas_identify_initiator_bits,
            { "Initiator port protocols", "sas.identify.initiator_bits", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify_ssp_tport,
            { "SSP target port", "sas.identify.ssp_tport", FT_BOOLEAN, 8,
              NULL, 0x08, NULL, HFILL }},
        { &hf_sas_identify_stp_tport,
            { "STP target port", "sas.identify.stp_tport", FT_BOOLEAN, 8,
              NULL, 0x04, NULL, HFILL }},
        { &hf_sas_identify_smp_tport,
            { "SMP target port", "sas.identify.smp_tport", FT_BOOLEAN, 8,
              NULL, 0x02, NULL, HFILL }},
        { &hf_sas_identify_target_bits,
            { "Target port protocols", "sas.identify.target_bits", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify__un4_11,
            { "Reserved 4-11", "sas.identify._un4_11", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify_sas_addr,
            { "SAS address", "sas.identify.sas_addr", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify_phy_id,
            { "Phy identifier", "sas.identify.phy_id", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify__un21_27,
            { "Reserved 21-27", "sas.identify._un21_27", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_sas_identify_crc,
            { "CRC", "sas.identify.crc", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        /* ATA Register FIS Host-to-Device */
        { &hf_ata_h2d_fis_fis_type,
            { "FIS type", "ata.h2d_fis.fis_type", FT_UINT8, BASE_HEX,
              VALS(ata_h2d_fis_types), 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_flags,
            { "Flags", "ata.h2d_fis.flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_c_bit,
            { "Command or device control", "ata.h2d_fis.c_bit", FT_BOOLEAN, 8,
              NULL, 0x80, NULL, HFILL }},
        { &hf_ata_h2d_fis_command,
            { "Command", "ata.h2d_fis.command", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_features,
            { "Features", "ata.h2d_fis.features", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbal,
            { "LBA low", "ata.h2d_fis.lbal", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbam,
            { "LBA mid", "ata.h2d_fis.lbam", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbah,
            { "LBA high", "ata.h2d_fis.lbah", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_device,
            { "Device", "ata.h2d_fis.device", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbal_exp,
            { "LBA low (exp)", "ata.h2d_fis.lbal_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbam_exp,
            { "LBA mid (exp)", "ata.h2d_fis.lbam_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_lbah_exp,
            { "LBA high (exp)", "ata.h2d_fis.lbah_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_features_exp,
            { "Features (exp)", "ata.h2d_fis.features_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_sector_count,
            { "Sector count", "ata.h2d_fis.sector_count", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_sector_count_exp,
            { "Sector count (exp)", "ata.h2d_fis.sector_count_exp", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis__r_a,
            { "Reserved a", "ata.h2d_fis._r_a", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis_control,
            { "Control", "ata.h2d_fis.control", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_h2d_fis__r_b,
            { "Reserved b", "ata.h2d_fis._r_b", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        /* ATA Register FIS Device-to-Host */
        { &hf_ata_d2h_fis_fis_type,
            { "FIS type", "ata.d2h_fis.fis_type", FT_UINT8, BASE_HEX,
              VALS(ata_d2h_fis_types), 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_flags,
            { "Flags", "ata.d2h_fis.flags", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_status,
            { "Status", "ata.d2h_fis.status", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_error,
            { "Error", "ata.d2h_fis.error", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbal,
            { "LBA low", "ata.d2h_fis.lbal", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbam,
            { "LBA mid", "ata.d2h_fis.lbam", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbah,
            { "LBA high", "ata.d2h_fis.lbah", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_device,
            { "Device", "ata.d2h_fis.device", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbal_exp,
            { "LBA low (exp)", "ata.d2h_fis.lbal_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbam_exp,
            { "LBA mid (exp)", "ata.d2h_fis.lbam_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_lbah_exp,
            { "LBA high (exp)", "ata.d2h_fis.lbah_exp", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis__r_a,
            { "Reserved a", "ata.d2h_fis._r_a", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_sector_count,
            { "Sector count", "ata.d2h_fis.sector_count", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis_sector_count_exp,
            { "Sector count (exp)", "ata.d2h_fis.sector_count_exp", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis__r_b,
            { "Reserved b", "ata.d2h_fis._r_b", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis__r_c,
            { "Reserved c", "ata.d2h_fis._r_c", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
        { &hf_ata_d2h_fis__r_d,
            { "Reserved d", "ata.d2h_fis._r_d", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_ssp_frame_hdr,
        &ett_ssp_command_iu,
        &ett_ssp_response_iu,
        &ett_ssp_xfer_rdy,
        &ett_ssp_tmf_iu,
        &ett_sas_identify,
        &ett_ata_h2d_fis,
        &ett_ata_d2h_fis
    };

    proto_ssp_frame_hdr = proto_register_protocol(
        "SSP Frame Header", "SSP Frame", "ssp.frame_hdr");
    proto_ssp_command_iu = proto_register_protocol(
        "SSP Command IU", "SSP Command", "ssp.command_iu");
    proto_ssp_response_iu = proto_register_protocol(
        "SSP Response IU", "SSP Response", "ssp.response_iu");
    proto_ssp_xfer_rdy = proto_register_protocol(
        "SSP XFER_RDY IU", "SSP XFER_RDY", "ssp.xfer_rdy_iu");
    proto_ssp_tmf_iu = proto_register_protocol(
        "SSP Task Management Function IU", "SSP TMF", "ssp.tmf_iu");
    proto_sas_identify = proto_register_protocol(
        "SAS Identify Frame", "SAS Identify", "sas.identify");
    proto_ata_h2d_fis = proto_register_protocol(
        "ATA Host-to-Device FIS", "ATA H2D FIS", "ata.h2d_fis");
    proto_ata_d2h_fis = proto_register_protocol(
        "ATA Device-to-Host FIS", "ATA D2H FIS", "ata.d2h_fis");

    proto_register_field_array(proto_ssp_frame_hdr, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    /* Registered by name only (see proto_handoff_sas_ata). */
    register_dissector("ssp.frame_hdr", dissect_ssp_frame_hdr, proto_ssp_frame_hdr);
    register_dissector("ssp.command_iu", dissect_ssp_command_iu, proto_ssp_command_iu);
    register_dissector("ssp.response_iu", dissect_ssp_response_iu, proto_ssp_response_iu);
    register_dissector("ssp.xfer_rdy_iu", dissect_ssp_xfer_rdy, proto_ssp_xfer_rdy);
    register_dissector("ssp.tmf_iu", dissect_ssp_tmf_iu, proto_ssp_tmf_iu);
    register_dissector("sas.identify", dissect_sas_identify, proto_sas_identify);
    register_dissector("ata.h2d_fis", dissect_ata_h2d_fis, proto_ata_h2d_fis);
    register_dissector("ata.d2h_fis", dissect_ata_d2h_fis, proto_ata_d2h_fis);
}

void
proto_handoff_sas_ata(void)
{
    /* Registered by name only: the UpperPDU/exported_pdu DISSECTOR_NAME
     * tag resolves these; live traffic would use decode-as on the SAS
     * transport (none is dissected by stock Wireshark).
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
