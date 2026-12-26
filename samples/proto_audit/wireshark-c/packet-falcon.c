/* packet-falcon.c
 * Routines for the Falcon Transport Protocol (OCP-NET)
 *
 * Falcon is the credit-based transport of the Open Compute Project's
 * OCP-NET specification, used by hardware-offload NICs; its messages
 * carry RDMA or NVMe ULP traffic.
 *
 * Ported from the proto-audit Lua dissector (lua/falcon.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/falcon.md),
 * both cross-checked byte-for-byte against the public OCP-NET
 * "Falcon Transport Protocol Specification" Rev 0.9 (2024-March-04)
 * and against the BSD-2 reference header
 * src/include/falcon/falcon.h of the xdp2 project.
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

/* UDP port used by the OCP-NET reference implementation
 * (FALCON_UDP_PORT_NUM). Not in the IANA registry; the default is
 * therefore registered as a changeable preference rather than a hard
 * claim on the port (Wireshark policy for unassigned ports).
 */
#define FALCON_DEFAULT_UDP_PORT 7777

void proto_register_falcon(void);
void proto_handoff_falcon(void);

/* ── Wire format ───────────────────────────────────────────────────
 * Every message shares a 24-byte preamble:
 *
 *   byte 0:      version(4) | rsvd(4)         (version in the TOP nibble)
 *   bytes 1-3:   dest_cid (24)
 *   bytes 4-6:   dest_function (24)
 *   byte 7:      protocol_type(3) | packet_type(4) | ack_req(1)
 *   bytes 8-11:  ack_data_psn       (data packets: psn)
 *   bytes 12-15: ack_req_psn        (data packets: req_seqno)
 *   bytes 16-23: data packets       psn + req_seqno
 *                ACK/NACK family    timestamp_t1 + timestamp_t2
 *
 * The spec's switch headers (version switch header, packet-type
 * switch header) overlay these same bytes: they are parse-time views,
 * not wire headers, so they are shown as sibling layers re-describing
 * the same bytes, chained by the UDP-port dispatcher — mirroring the
 * dispatch stack [UDP → version → packet-type → message] of the
 * reference implementation.
 *
 * Bit numbering is MSB-first (the spec describes an MSB-first bit
 * stream); bitmasks below follow Wireshark's big-endian-byte mask
 * convention, which matches.
 */

static const value_string falcon_pkt_type_vals[] = {
    { 0,  "Pull Request" },
    { 1,  "Reserved (base header)" },
    { 3,  "Pull Data" },
    { 5,  "Push Data" },
    { 6,  "Resync" },
    { 8,  "NACK" },
    { 9,  "Base ACK" },
    { 10, "Extended ACK" },
    { 0, NULL }
};

static const value_string falcon_proto_type_vals[] = {
    { 2, "RDMA" },
    { 3, "NVMe" },
    { 0, NULL }
};

static const value_string falcon_resync_code_vals[] = {
    { 1, "Target ULP complete-in-error" },
    { 2, "Local xLR flow" },
    { 3, "Packet (exhausting) retransmission error" },
    { 4, "Transaction timed out" },
    { 5, "Remote xLR flow" },
    { 6, "Target ULP non-recoverable error" },
    { 7, "Target ULP invalid CID error" },
    { 0, NULL }
};

static const value_string falcon_nack_code_vals[] = {
    { 1, "Insufficient resources" },
    { 2, "ULP not ready" },
    { 4, "xLR drop" },
    { 6, "ULP complete in error" },
    { 7, "ULP nonrecoverable error" },
    { 8, "Invalid context ID" },
    { 0, NULL }
};

/* Fixed minimum lengths in bytes (shared preamble + per-type tail;
 * payload-bearing messages accept anything beyond). */
#define FALCON_MIN_VERSION      1
#define FALCON_MIN_PACKET_TYPE  8
#define FALCON_MIN_BASE        24
#define FALCON_LEN_PULL_REQ    32
#define FALCON_LEN_BASE_HDR    24
#define FALCON_LEN_PULL_DATA   24
#define FALCON_LEN_PUSH_DATA   28
#define FALCON_LEN_RESYNC      32
#define FALCON_LEN_BASE_ACK    32
#define FALCON_LEN_EXT_ACK     72
#define FALCON_LEN_NACK        40

static int proto_falcon;
static int proto_falcon_version;
static int proto_falcon_packet_type;
static int proto_falcon_pull_request;
static int proto_falcon_pull_data;
static int proto_falcon_push_data;
static int proto_falcon_resync;
static int proto_falcon_nack;
static int proto_falcon_base_ack;
static int proto_falcon_ext_ack;
static int proto_falcon_base_hdr;

static int ett_falcon_version;
static int ett_falcon_packet_type;
static int ett_falcon_pull_request;
static int ett_falcon_pull_data;
static int ett_falcon_push_data;
static int ett_falcon_resync;
static int ett_falcon_nack;
static int ett_falcon_base_ack;
static int ett_falcon_ext_ack;
static int ett_falcon_base_hdr;

static expert_module_t *expert_falcon;
static expert_field ei_falcon_unknown_version;
static expert_field ei_falcon_unknown_packet_type;
static expert_field ei_falcon_msg_too_short;

static dissector_handle_t falcon_handle;
static dissector_handle_t falcon_version_handle;
static dissector_handle_t falcon_packet_type_handle;
static dissector_handle_t falcon_pull_request_handle;
static dissector_handle_t falcon_pull_data_handle;
static dissector_handle_t falcon_push_data_handle;
static dissector_handle_t falcon_resync_handle;
static dissector_handle_t falcon_nack_handle;
static dissector_handle_t falcon_base_ack_handle;
static dissector_handle_t falcon_ext_ack_handle;
static dissector_handle_t falcon_base_hdr_handle;

/* ── Version switch header (1 byte) ── */
static int hf_falcon_version_version;
static int hf_falcon_version_rsvd;

/* ── Packet-type switch header (8 bytes) ── */
static int hf_falcon_ptype_version;
static int hf_falcon_ptype_rsvd1;
static int hf_falcon_ptype_rsvd2;
static int hf_falcon_ptype_rsvd3;
static int hf_falcon_ptype_packet_type;
static int hf_falcon_ptype_rsvd4;

/* Per-message preamble fields. Data-bearing messages (pull request,
 * pull data, push data, resync) carry psn + req_seqno in bytes 16-23;
 * the ACK/NACK family carries timestamp_t1 + timestamp_t2 instead. */

/* Pull Request */
static int hf_falcon_pull_request_version;
static int hf_falcon_pull_request_rsvd;
static int hf_falcon_pull_request_dest_cid;
static int hf_falcon_pull_request_dest_function;
static int hf_falcon_pull_request_protocol_type;
static int hf_falcon_pull_request_packet_type;
static int hf_falcon_pull_request_ack_req;
static int hf_falcon_pull_request_ack_data_psn;
static int hf_falcon_pull_request_ack_req_psn;
static int hf_falcon_pull_request_psn;
static int hf_falcon_pull_request_req_seqno;
static int hf_falcon_pull_request_tail_rsvd1;
static int hf_falcon_pull_request_req_length;
static int hf_falcon_pull_request_tail_rsvd2;

/* Pull Data */
static int hf_falcon_pull_data_version;
static int hf_falcon_pull_data_rsvd;
static int hf_falcon_pull_data_dest_cid;
static int hf_falcon_pull_data_dest_function;
static int hf_falcon_pull_data_protocol_type;
static int hf_falcon_pull_data_packet_type;
static int hf_falcon_pull_data_ack_req;
static int hf_falcon_pull_data_ack_data_psn;
static int hf_falcon_pull_data_ack_req_psn;
static int hf_falcon_pull_data_psn;
static int hf_falcon_pull_data_req_seqno;
static int hf_falcon_pull_data_payload;

/* Push Data */
static int hf_falcon_push_data_version;
static int hf_falcon_push_data_rsvd;
static int hf_falcon_push_data_dest_cid;
static int hf_falcon_push_data_dest_function;
static int hf_falcon_push_data_protocol_type;
static int hf_falcon_push_data_packet_type;
static int hf_falcon_push_data_ack_req;
static int hf_falcon_push_data_ack_data_psn;
static int hf_falcon_push_data_ack_req_psn;
static int hf_falcon_push_data_psn;
static int hf_falcon_push_data_req_seqno;
static int hf_falcon_push_data_tail_rsvd;
static int hf_falcon_push_data_req_length;
static int hf_falcon_push_data_payload;

/* Resync */
static int hf_falcon_resync_version;
static int hf_falcon_resync_rsvd;
static int hf_falcon_resync_dest_cid;
static int hf_falcon_resync_dest_function;
static int hf_falcon_resync_protocol_type;
static int hf_falcon_resync_packet_type;
static int hf_falcon_resync_ack_req;
static int hf_falcon_resync_ack_data_psn;
static int hf_falcon_resync_ack_req_psn;
static int hf_falcon_resync_psn;
static int hf_falcon_resync_req_seqno;
static int hf_falcon_resync_resync_code;
static int hf_falcon_resync_resync_pkt_type;
static int hf_falcon_resync_tail_rsvd1;
static int hf_falcon_resync_tail_rsvd2;
static int hf_falcon_resync_vendor_defined;

/* Base ACK */
static int hf_falcon_base_ack_version;
static int hf_falcon_base_ack_rsvd;
static int hf_falcon_base_ack_dest_cid;
static int hf_falcon_base_ack_dest_function;
static int hf_falcon_base_ack_protocol_type;
static int hf_falcon_base_ack_packet_type;
static int hf_falcon_base_ack_ack_req;
static int hf_falcon_base_ack_ack_data_psn;
static int hf_falcon_base_ack_ack_req_psn;
static int hf_falcon_base_ack_timestamp_t1;
static int hf_falcon_base_ack_timestamp_t2;
static int hf_falcon_base_ack_hop_count;
static int hf_falcon_base_ack_rx_buffer_occ;
static int hf_falcon_base_ack_ecn_rx_pkt_cnt;
static int hf_falcon_base_ack_tail_rsvd5;
static int hf_falcon_base_ack_tail_rsvd6;
static int hf_falcon_base_ack_tail_rsvd7;
static int hf_falcon_base_ack_tail_rsvd8;
static int hf_falcon_base_ack_rue_info;

/* Base header (packet_type 1: the reserved bare preamble, 24 bytes —
 * the ACK/NACK word-16/20 positions carry no message semantics) */
static int hf_falcon_base_hdr_version;
static int hf_falcon_base_hdr_rsvd;
static int hf_falcon_base_hdr_dest_cid;
static int hf_falcon_base_hdr_dest_function;
static int hf_falcon_base_hdr_protocol_type;
static int hf_falcon_base_hdr_packet_type;
static int hf_falcon_base_hdr_ack_req;
static int hf_falcon_base_hdr_ack_data_psn;
static int hf_falcon_base_hdr_ack_req_psn;
static int hf_falcon_base_hdr_rsvd_word16;
static int hf_falcon_base_hdr_rsvd_word20;

/* Extended ACK */
static int hf_falcon_ext_ack_version;
static int hf_falcon_ext_ack_rsvd;
static int hf_falcon_ext_ack_dest_cid;
static int hf_falcon_ext_ack_dest_function;
static int hf_falcon_ext_ack_protocol_type;
static int hf_falcon_ext_ack_packet_type;
static int hf_falcon_ext_ack_ack_req;
static int hf_falcon_ext_ack_ack_data_psn;
static int hf_falcon_ext_ack_ack_req_psn;
static int hf_falcon_ext_ack_timestamp_t1;
static int hf_falcon_ext_ack_timestamp_t2;
static int hf_falcon_ext_ack_hop_count;
static int hf_falcon_ext_ack_rx_buffer_occ;
static int hf_falcon_ext_ack_ecn_rx_pkt_cnt;
static int hf_falcon_ext_ack_tail_rsvd5;
static int hf_falcon_ext_ack_tail_rsvd6;
static int hf_falcon_ext_ack_tail_rsvd7;
static int hf_falcon_ext_ack_tail_rsvd8;
static int hf_falcon_ext_ack_rue_info;
static int hf_falcon_ext_ack_data_ack_bitmap;
static int hf_falcon_ext_ack_data_rx_bitmap;
static int hf_falcon_ext_ack_req_ack_bitmap;

/* NACK */
static int hf_falcon_nack_version;
static int hf_falcon_nack_rsvd;
static int hf_falcon_nack_dest_cid;
static int hf_falcon_nack_dest_function;
static int hf_falcon_nack_protocol_type;
static int hf_falcon_nack_packet_type;
static int hf_falcon_nack_ack_req;
static int hf_falcon_nack_ack_data_psn;
static int hf_falcon_nack_ack_req_psn;
static int hf_falcon_nack_timestamp_t1;
static int hf_falcon_nack_timestamp_t2;
static int hf_falcon_nack_hop_count;
static int hf_falcon_nack_rx_buffer_occ;
static int hf_falcon_nack_ecn_rx_pkt_cnt;
static int hf_falcon_nack_tail_rsvd5;
static int hf_falcon_nack_tail_rsvd6;
static int hf_falcon_nack_tail_rsvd7;
static int hf_falcon_nack_tail_rsvd8;
static int hf_falcon_nack_rue_info;
static int hf_falcon_nack_nack_psn;
static int hf_falcon_nack_nack_code;
static int hf_falcon_nack_tail_rsvd10;
static int hf_falcon_nack_rnr_nack_timeout;
static int hf_falcon_nack_window;
static int hf_falcon_nack_tail_rsvd11;
static int hf_falcon_nack_ulp_nack_code;

/* ── Dissection helpers ─────────────────────────────────────── */

/* Bytes 0-23 of every message. name16/name20 select the
 * psn/req_seqno vs timestamp variants for bytes 16-23. */
static void
dissect_falcon_preamble(proto_tree *tree, tvbuff_t *tvb, int hf_version,
    int hf_rsvd, int hf_dest_cid, int hf_dest_function,
    int hf_protocol_type, int hf_packet_type, int hf_ack_req,
    int hf_ack_data_psn, int hf_ack_req_psn, int hf_name16, int hf_name20)
{
    proto_tree_add_item(tree, hf_version, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rsvd, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_dest_cid, tvb, 1, 3, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_dest_function, tvb, 4, 3, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_protocol_type, tvb, 7, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_packet_type, tvb, 7, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_ack_req, tvb, 7, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_ack_data_psn, tvb, 8, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_ack_req_psn, tvb, 12, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_name16, tvb, 16, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_name20, tvb, 20, 4, ENC_BIG_ENDIAN);
}

/* The ACK/NACK telemetry tail (bytes 24-31): hop count, RX buffer
 * occupancy, ECN packet count, and the RUE info word, which spans the
 * last byte of the telemetry group and the two following bytes
 * (contiguous MSB-first per the spec). */
static void
dissect_falcon_ack_tail(proto_tree *tree, tvbuff_t *tvb, int hf_hop_count,
    int hf_rx_buffer_occ, int hf_ecn_rx_pkt_cnt, int hf_rsvd5,
    int hf_rsvd6, int hf_rsvd7, int hf_rsvd8, int hf_rue_info)
{
    proto_tree_add_item(tree, hf_hop_count, tvb, 24, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rx_buffer_occ, tvb, 24, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_ecn_rx_pkt_cnt, tvb, 25, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rsvd5, tvb, 26, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rsvd6, tvb, 27, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rsvd7, tvb, 28, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rsvd8, tvb, 29, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(tree, hf_rue_info, tvb, 29, 3, ENC_BIG_ENDIAN);
}

/* ── Layer dissectors ───────────────────────────────────────── */

/* Version switch header view of byte 0. */
static int
dissect_falcon_version(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *subtree;

    ti = proto_tree_add_item(tree, proto_falcon_version, tvb, 0,
                             FALCON_MIN_VERSION, ENC_NA);
    subtree = proto_item_add_subtree(ti, ett_falcon_version);
    proto_tree_add_item(subtree, hf_falcon_version_version, tvb, 0, 1,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_version_rsvd, tvb, 0, 1,
                        ENC_BIG_ENDIAN);
    return tvb_captured_length(tvb);
}

/* Packet-type switch header view of bytes 0-7. */
static int
dissect_falcon_packet_type(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *subtree;

    ti = proto_tree_add_item(tree, proto_falcon_packet_type, tvb, 0,
                             FALCON_MIN_PACKET_TYPE, ENC_NA);
    subtree = proto_item_add_subtree(ti, ett_falcon_packet_type);
    proto_tree_add_item(subtree, hf_falcon_ptype_version, tvb, 0, 1,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_ptype_rsvd1, tvb, 0, 4,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_ptype_rsvd2, tvb, 4, 3,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_ptype_rsvd3, tvb, 7, 1,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_ptype_packet_type, tvb, 7, 1,
                        ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_ptype_rsvd4, tvb, 7, 1,
                        ENC_BIG_ENDIAN);
    return tvb_captured_length(tvb);
}

/* Common prologue of the message-layer dissectors: column setup, the
 * protocol item covering the whole message, and a too-short guard
 * (Falcon has no length field of its own; a truncated message is a
 * capture artifact or a malformed frame). Returns NULL when the
 * message is too short to hold its fixed header. */
static proto_tree *
falcon_msg_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                 int proto, int ett, unsigned min_len, const char *info)
{
    proto_item *ti;
    proto_tree *subtree;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Falcon");
    col_set_str(pinfo->cinfo, COL_INFO, info);

    if (tvb_captured_length(tvb) < min_len) {
        proto_tree_add_expert_format(tree, pinfo, &ei_falcon_msg_too_short,
            tvb, 0, tvb_captured_length(tvb),
            "Falcon message too short: %u bytes, need %u",
            tvb_captured_length(tvb), min_len);
        return NULL;
    }

    ti = proto_tree_add_item(tree, proto, tvb, 0, -1, ENC_NA);
    subtree = proto_item_add_subtree(ti, ett);
    return subtree;
}

/* Pull Request (32 bytes): preamble with psn/req_seqno, then a
 * reserved word pair carrying the request length. */
static int
dissect_falcon_pull_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_pull_request,
                               ett_falcon_pull_request, FALCON_LEN_PULL_REQ,
                               "Falcon Pull Request");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_pull_request_version,
        hf_falcon_pull_request_rsvd, hf_falcon_pull_request_dest_cid,
        hf_falcon_pull_request_dest_function,
        hf_falcon_pull_request_protocol_type,
        hf_falcon_pull_request_packet_type, hf_falcon_pull_request_ack_req,
        hf_falcon_pull_request_ack_data_psn,
        hf_falcon_pull_request_ack_req_psn,
        hf_falcon_pull_request_psn, hf_falcon_pull_request_req_seqno);
    proto_tree_add_item(subtree, hf_falcon_pull_request_tail_rsvd1, tvb,
                        24, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_pull_request_req_length, tvb,
                        26, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_pull_request_tail_rsvd2, tvb,
                        28, 4, ENC_BIG_ENDIAN);
    return tvb_captured_length(tvb);
}

/* Pull Data (24-byte header + payload). */
static int
dissect_falcon_pull_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_pull_data,
                               ett_falcon_pull_data, FALCON_MIN_BASE,
                               "Falcon Pull Data");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_pull_data_version,
        hf_falcon_pull_data_rsvd, hf_falcon_pull_data_dest_cid,
        hf_falcon_pull_data_dest_function,
        hf_falcon_pull_data_protocol_type, hf_falcon_pull_data_packet_type,
        hf_falcon_pull_data_ack_req, hf_falcon_pull_data_ack_data_psn,
        hf_falcon_pull_data_ack_req_psn, hf_falcon_pull_data_psn,
        hf_falcon_pull_data_req_seqno);
    if (tvb_reported_length(tvb) > FALCON_MIN_BASE) {
        proto_tree_add_item(subtree, hf_falcon_pull_data_payload, tvb,
                            24, -1, ENC_NA);
    }
    return tvb_captured_length(tvb);
}

/* Push Data (28-byte header + payload). */
static int
dissect_falcon_push_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_push_data,
                               ett_falcon_push_data, FALCON_LEN_PUSH_DATA,
                               "Falcon Push Data");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_push_data_version,
        hf_falcon_push_data_rsvd, hf_falcon_push_data_dest_cid,
        hf_falcon_push_data_dest_function,
        hf_falcon_push_data_protocol_type, hf_falcon_push_data_packet_type,
        hf_falcon_push_data_ack_req, hf_falcon_push_data_ack_data_psn,
        hf_falcon_push_data_ack_req_psn, hf_falcon_push_data_psn,
        hf_falcon_push_data_req_seqno);
    proto_tree_add_item(subtree, hf_falcon_push_data_tail_rsvd, tvb,
                        24, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_push_data_req_length, tvb,
                        26, 2, ENC_BIG_ENDIAN);
    if (tvb_reported_length(tvb) > FALCON_LEN_PUSH_DATA) {
        proto_tree_add_item(subtree, hf_falcon_push_data_payload, tvb,
                            28, -1, ENC_NA);
    }
    return tvb_captured_length(tvb);
}

/* Resync (32 bytes). */
static int
dissect_falcon_resync(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_resync,
                               ett_falcon_resync, FALCON_LEN_RESYNC,
                               "Falcon Resync");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_resync_version,
        hf_falcon_resync_rsvd, hf_falcon_resync_dest_cid,
        hf_falcon_resync_dest_function, hf_falcon_resync_protocol_type,
        hf_falcon_resync_packet_type, hf_falcon_resync_ack_req,
        hf_falcon_resync_ack_data_psn, hf_falcon_resync_ack_req_psn,
        hf_falcon_resync_psn, hf_falcon_resync_req_seqno);
    proto_tree_add_item(subtree, hf_falcon_resync_resync_code, tvb,
                        24, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_resync_resync_pkt_type, tvb,
                        25, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_resync_tail_rsvd1, tvb,
                        25, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_resync_tail_rsvd2, tvb,
                        26, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_resync_vendor_defined, tvb,
                        28, 4, ENC_BIG_ENDIAN);
    return tvb_captured_length(tvb);
}

/* Base header (packet_type 1, 24 bytes): the bare preamble — the
 * ACK/NACK timestamp positions carry reserved words. */
static int
dissect_falcon_base_hdr(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_base_hdr,
                               ett_falcon_base_hdr, FALCON_LEN_BASE_HDR,
                               "Falcon Base Header");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_base_hdr_version,
        hf_falcon_base_hdr_rsvd, hf_falcon_base_hdr_dest_cid,
        hf_falcon_base_hdr_dest_function, hf_falcon_base_hdr_protocol_type,
        hf_falcon_base_hdr_packet_type, hf_falcon_base_hdr_ack_req,
        hf_falcon_base_hdr_ack_data_psn, hf_falcon_base_hdr_ack_req_psn,
        hf_falcon_base_hdr_rsvd_word16, hf_falcon_base_hdr_rsvd_word20);
    return tvb_captured_length(tvb);
}

/* Base ACK (32 bytes): preamble with timestamps + telemetry tail. */
static int
dissect_falcon_base_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_base_ack,
                               ett_falcon_base_ack, FALCON_LEN_BASE_ACK,
                               "Falcon Base ACK");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_base_ack_version,
        hf_falcon_base_ack_rsvd, hf_falcon_base_ack_dest_cid,
        hf_falcon_base_ack_dest_function, hf_falcon_base_ack_protocol_type,
        hf_falcon_base_ack_packet_type, hf_falcon_base_ack_ack_req,
        hf_falcon_base_ack_ack_data_psn, hf_falcon_base_ack_ack_req_psn,
        hf_falcon_base_ack_timestamp_t1, hf_falcon_base_ack_timestamp_t2);
    dissect_falcon_ack_tail(subtree, tvb, hf_falcon_base_ack_hop_count,
        hf_falcon_base_ack_rx_buffer_occ, hf_falcon_base_ack_ecn_rx_pkt_cnt,
        hf_falcon_base_ack_tail_rsvd5, hf_falcon_base_ack_tail_rsvd6,
        hf_falcon_base_ack_tail_rsvd7, hf_falcon_base_ack_tail_rsvd8,
        hf_falcon_base_ack_rue_info);
    return tvb_captured_length(tvb);
}

/* Extended ACK (72 bytes): base ACK + the three bitmap groups. */
static int
dissect_falcon_ext_ack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_ext_ack,
                               ett_falcon_ext_ack, FALCON_LEN_EXT_ACK,
                               "Falcon Extended ACK");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_ext_ack_version,
        hf_falcon_ext_ack_rsvd, hf_falcon_ext_ack_dest_cid,
        hf_falcon_ext_ack_dest_function, hf_falcon_ext_ack_protocol_type,
        hf_falcon_ext_ack_packet_type, hf_falcon_ext_ack_ack_req,
        hf_falcon_ext_ack_ack_data_psn, hf_falcon_ext_ack_ack_req_psn,
        hf_falcon_ext_ack_timestamp_t1, hf_falcon_ext_ack_timestamp_t2);
    dissect_falcon_ack_tail(subtree, tvb, hf_falcon_ext_ack_hop_count,
        hf_falcon_ext_ack_rx_buffer_occ, hf_falcon_ext_ack_ecn_rx_pkt_cnt,
        hf_falcon_ext_ack_tail_rsvd5, hf_falcon_ext_ack_tail_rsvd6,
        hf_falcon_ext_ack_tail_rsvd7, hf_falcon_ext_ack_tail_rsvd8,
        hf_falcon_ext_ack_rue_info);
    proto_tree_add_item(subtree, hf_falcon_ext_ack_data_ack_bitmap, tvb,
                        32, 16, ENC_NA);
    proto_tree_add_item(subtree, hf_falcon_ext_ack_data_rx_bitmap, tvb,
                        48, 16, ENC_NA);
    proto_tree_add_item(subtree, hf_falcon_ext_ack_req_ack_bitmap, tvb,
                        64, 8, ENC_NA);
    return tvb_captured_length(tvb);
}

/* NACK (40 bytes): telemetry tail — the NACK variant's rue_info has
 * no oo_wind_notify bit, so its mask covers all 23 bits — then the
 * NACK PSN and the code group. */
static int
dissect_falcon_nack(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = falcon_msg_start(tvb, pinfo, tree, proto_falcon_nack,
                               ett_falcon_nack, FALCON_LEN_NACK,
                               "Falcon NACK");
    if (subtree == NULL)
        return tvb_captured_length(tvb);

    dissect_falcon_preamble(subtree, tvb, hf_falcon_nack_version,
        hf_falcon_nack_rsvd, hf_falcon_nack_dest_cid,
        hf_falcon_nack_dest_function, hf_falcon_nack_protocol_type,
        hf_falcon_nack_packet_type, hf_falcon_nack_ack_req,
        hf_falcon_nack_ack_data_psn, hf_falcon_nack_ack_req_psn,
        hf_falcon_nack_timestamp_t1, hf_falcon_nack_timestamp_t2);
    dissect_falcon_ack_tail(subtree, tvb, hf_falcon_nack_hop_count,
        hf_falcon_nack_rx_buffer_occ, hf_falcon_nack_ecn_rx_pkt_cnt,
        hf_falcon_nack_tail_rsvd5, hf_falcon_nack_tail_rsvd6,
        hf_falcon_nack_tail_rsvd7, hf_falcon_nack_tail_rsvd8,
        hf_falcon_nack_rue_info);
    proto_tree_add_item(subtree, hf_falcon_nack_nack_psn, tvb,
                        32, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_nack_code, tvb,
                        36, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_tail_rsvd10, tvb,
                        37, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_rnr_nack_timeout, tvb,
                        37, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_window, tvb,
                        38, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_tail_rsvd11, tvb,
                        38, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_falcon_nack_ulp_nack_code, tvb,
                        39, 1, ENC_BIG_ENDIAN);
    return tvb_captured_length(tvb);
}

/* UDP dispatcher: validates the version, then shows the version and
 * packet-type switch-header views and hands off to the per-type
 * message dissector. */
static int
dissect_falcon(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    uint8_t     version, packet_type;
    unsigned    msg_len;
    dissector_handle_t msg_handle;

    if (tvb_captured_length(tvb) < FALCON_MIN_VERSION)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Falcon");

    version = (tvb_get_uint8(tvb, 0) & 0xF0) >> 4;
    call_dissector(falcon_version_handle, tvb, pinfo, tree);
    if (version != 1) {
        proto_tree_add_expert_format(tree, pinfo, &ei_falcon_unknown_version,
            tvb, 0, 1, "Unknown Falcon version %u", version);
        return tvb_captured_length(tvb);
    }

    if (tvb_captured_length(tvb) < FALCON_MIN_PACKET_TYPE)
        return tvb_captured_length(tvb);

    call_dissector(falcon_packet_type_handle, tvb, pinfo, tree);
    packet_type = (tvb_get_uint8(tvb, 7) & 0x1E) >> 1;
    switch (packet_type) {
    case 0:  msg_handle = falcon_pull_request_handle; msg_len = FALCON_LEN_PULL_REQ;  break;
    case 1:  msg_handle = falcon_base_hdr_handle;     msg_len = FALCON_LEN_BASE_HDR; break;
    case 3:  msg_handle = falcon_pull_data_handle;    msg_len = FALCON_LEN_PULL_DATA; break;
    case 5:  msg_handle = falcon_push_data_handle;    msg_len = FALCON_LEN_PUSH_DATA; break;
    case 6:  msg_handle = falcon_resync_handle;       msg_len = FALCON_LEN_RESYNC;    break;
    case 8:  msg_handle = falcon_nack_handle;         msg_len = FALCON_LEN_NACK;      break;
    case 9:  msg_handle = falcon_base_ack_handle;     msg_len = FALCON_LEN_BASE_ACK; break;
    case 10: msg_handle = falcon_ext_ack_handle;      msg_len = FALCON_LEN_EXT_ACK;  break;
    default:
        proto_tree_add_expert_format(tree, pinfo, &ei_falcon_unknown_packet_type,
            tvb, 7, 1, "Unknown Falcon packet type %u", packet_type);
        return tvb_captured_length(tvb);
    }

    if (tvb_captured_length(tvb) >= msg_len)
        call_dissector(msg_handle, tvb, pinfo, tree);

    return tvb_captured_length(tvb);
}

/* ── Registration ───────────────────────────────────────────── */

static hf_register_info hf_falcon[] = {
    /* Version switch header (1 byte) */
    { &hf_falcon_version_version, {
        "Version", "falcon.version.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_version_rsvd, {
        "Reserved", "falcon.version.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },

    /* Packet-type switch header (8 bytes) */
    { &hf_falcon_ptype_version, {
        "Version", "falcon.packet_type.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_ptype_rsvd1, {
        "Reserved 1", "falcon.packet_type.rsvd1", FT_UINT32, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_ptype_rsvd2, {
        "Reserved 2 (dest_function position)", "falcon.packet_type.rsvd2",
          FT_UINT24, BASE_HEX, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ptype_rsvd3, {
        "Reserved 3 (protocol_type position)", "falcon.packet_type.rsvd3",
          FT_UINT8, BASE_HEX, NULL, 0xE0, NULL, HFILL } },
    { &hf_falcon_ptype_packet_type, {
        "Packet type", "falcon.packet_type.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_ptype_rsvd4, {
        "Reserved 4 (ack_req position)", "falcon.packet_type.rsvd4",
          FT_UINT8, BASE_HEX, NULL, 0x01, NULL, HFILL } },

    /* Pull Request */
    { &hf_falcon_pull_request_version, {
        "Version", "falcon.pull_request.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_pull_request_rsvd, {
        "Reserved", "falcon.pull_request.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_pull_request_dest_cid, {
        "Destination CID", "falcon.pull_request.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_dest_function, {
        "Destination function", "falcon.pull_request.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_protocol_type, {
        "Protocol type", "falcon.pull_request.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_pull_request_packet_type, {
        "Packet type", "falcon.pull_request.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_pull_request_ack_req, {
        "Acknowledgment requested", "falcon.pull_request.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_pull_request_ack_data_psn, {
        "ACK data PSN", "falcon.pull_request.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_ack_req_psn, {
        "ACK request PSN", "falcon.pull_request.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_psn, {
        "PSN", "falcon.pull_request.psn", FT_UINT32, BASE_DEC, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_pull_request_req_seqno, {
        "Request sequence number", "falcon.pull_request.req_seqno", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_tail_rsvd1, {
        "Reserved 1", "falcon.pull_request.rsvd1", FT_UINT16, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_pull_request_req_length, {
        "Request length", "falcon.pull_request.req_length", FT_UINT16, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_request_tail_rsvd2, {
        "Reserved 2", "falcon.pull_request.rsvd2", FT_UINT32, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },

    /* Pull Data */
    { &hf_falcon_pull_data_version, {
        "Version", "falcon.pull_data.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_pull_data_rsvd, {
        "Reserved", "falcon.pull_data.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_pull_data_dest_cid, {
        "Destination CID", "falcon.pull_data.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_data_dest_function, {
        "Destination function", "falcon.pull_data.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_data_protocol_type, {
        "Protocol type", "falcon.pull_data.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_pull_data_packet_type, {
        "Packet type", "falcon.pull_data.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_pull_data_ack_req, {
        "Acknowledgment requested", "falcon.pull_data.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_pull_data_ack_data_psn, {
        "ACK data PSN", "falcon.pull_data.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_data_ack_req_psn, {
        "ACK request PSN", "falcon.pull_data.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_data_psn, {
        "PSN", "falcon.pull_data.psn", FT_UINT32, BASE_DEC, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_pull_data_req_seqno, {
        "Request sequence number", "falcon.pull_data.req_seqno", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_pull_data_payload, {
        "Payload", "falcon.pull_data.payload", FT_BYTES, BASE_NONE, NULL, 0x0,
          NULL, HFILL } },

    /* Push Data */
    { &hf_falcon_push_data_version, {
        "Version", "falcon.push_data.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_push_data_rsvd, {
        "Reserved", "falcon.push_data.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_push_data_dest_cid, {
        "Destination CID", "falcon.push_data.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_dest_function, {
        "Destination function", "falcon.push_data.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_protocol_type, {
        "Protocol type", "falcon.push_data.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_push_data_packet_type, {
        "Packet type", "falcon.push_data.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_push_data_ack_req, {
        "Acknowledgment requested", "falcon.push_data.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_push_data_ack_data_psn, {
        "ACK data PSN", "falcon.push_data.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_ack_req_psn, {
        "ACK request PSN", "falcon.push_data.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_psn, {
        "PSN", "falcon.push_data.psn", FT_UINT32, BASE_DEC, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_push_data_req_seqno, {
        "Request sequence number", "falcon.push_data.req_seqno", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_tail_rsvd, {
        "Reserved", "falcon.push_data.rsvd", FT_UINT16, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_push_data_req_length, {
        "Request length", "falcon.push_data.req_length", FT_UINT16, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_push_data_payload, {
        "Payload", "falcon.push_data.payload", FT_BYTES, BASE_NONE, NULL, 0x0,
          NULL, HFILL } },

    /* Resync */
    { &hf_falcon_resync_version, {
        "Version", "falcon.resync.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_resync_rsvd, {
        "Reserved", "falcon.resync.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_resync_dest_cid, {
        "Destination CID", "falcon.resync.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_resync_dest_function, {
        "Destination function", "falcon.resync.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_resync_protocol_type, {
        "Protocol type", "falcon.resync.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_resync_packet_type, {
        "Packet type", "falcon.resync.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_resync_ack_req, {
        "Acknowledgment requested", "falcon.resync.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_resync_ack_data_psn, {
        "ACK data PSN", "falcon.resync.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_resync_ack_req_psn, {
        "ACK request PSN", "falcon.resync.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_resync_psn, {
        "PSN", "falcon.resync.psn", FT_UINT32, BASE_DEC, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_resync_req_seqno, {
        "Request sequence number", "falcon.resync.req_seqno", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_resync_resync_code, {
        "Resync code", "falcon.resync.resync_code", FT_UINT8, BASE_DEC,
          VALS(falcon_resync_code_vals), 0x0, NULL, HFILL } },
    { &hf_falcon_resync_resync_pkt_type, {
        "Resync packet type", "falcon.resync.resync_pkt_type", FT_UINT8, BASE_DEC,
          NULL, 0xF0, NULL, HFILL } },
    { &hf_falcon_resync_tail_rsvd1, {
        "Reserved 1", "falcon.resync.rsvd1", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_resync_tail_rsvd2, {
        "Reserved 2", "falcon.resync.rsvd2", FT_UINT16, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_resync_vendor_defined, {
        "Vendor defined", "falcon.resync.vendor_defined", FT_UINT32, BASE_HEX,
          NULL, 0x0, NULL, HFILL } },

    /* Base ACK */
    { &hf_falcon_base_ack_version, {
        "Version", "falcon.base_ack.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_base_ack_rsvd, {
        "Reserved", "falcon.base_ack.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_base_ack_dest_cid, {
        "Destination CID", "falcon.base_ack.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_dest_function, {
        "Destination function", "falcon.base_ack.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_protocol_type, {
        "Protocol type", "falcon.base_ack.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_base_ack_packet_type, {
        "Packet type", "falcon.base_ack.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_base_ack_ack_req, {
        "Acknowledgment requested", "falcon.base_ack.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_base_ack_ack_data_psn, {
        "ACK data PSN", "falcon.base_ack.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_ack_req_psn, {
        "ACK request PSN", "falcon.base_ack.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_timestamp_t1, {
        "Timestamp T1", "falcon.base_ack.timestamp_t1", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_timestamp_t2, {
        "Timestamp T2", "falcon.base_ack.timestamp_t2", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_ack_hop_count, {
        "Hop count", "falcon.base_ack.hop_count", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_base_ack_rx_buffer_occ, {
        "RX buffer occupancy", "falcon.base_ack.rx_buffer_occ", FT_UINT16,
          BASE_DEC, NULL, 0x0F80, NULL, HFILL } },
    { &hf_falcon_base_ack_ecn_rx_pkt_cnt, {
        "ECN RX packet count", "falcon.base_ack.ecn_rx_pkt_cnt", FT_UINT16,
          BASE_DEC, NULL, 0x7FFE, NULL, HFILL } },
    { &hf_falcon_base_ack_tail_rsvd5, {
        "Reserved 5", "falcon.base_ack.rsvd5", FT_UINT8, BASE_HEX, NULL, 0x01,
          NULL, HFILL } },
    { &hf_falcon_base_ack_tail_rsvd6, {
        "Reserved 6", "falcon.base_ack.rsvd6", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_base_ack_tail_rsvd7, {
        "Reserved 7", "falcon.base_ack.rsvd7", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_base_ack_tail_rsvd8, {
        "Reserved 8", "falcon.base_ack.rsvd8", FT_UINT8, BASE_HEX, NULL, 0x80,
          NULL, HFILL } },
    { &hf_falcon_base_ack_rue_info, {
        "RUE info", "falcon.base_ack.rue_info", FT_UINT32, BASE_HEX, NULL,
          0x7FFFFC, NULL, HFILL } },

    /* Extended ACK: same telemetry tail (RUE mask 0x7FFFFC) plus the
     * three bitmap groups. */
    { &hf_falcon_ext_ack_version, {
        "Version", "falcon.ext_ack.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_rsvd, {
        "Reserved", "falcon.ext_ack.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_dest_cid, {
        "Destination CID", "falcon.ext_ack.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_dest_function, {
        "Destination function", "falcon.ext_ack.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_protocol_type, {
        "Protocol type", "falcon.ext_ack.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_ext_ack_packet_type, {
        "Packet type", "falcon.ext_ack.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_ext_ack_ack_req, {
        "Acknowledgment requested", "falcon.ext_ack.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_ext_ack_ack_data_psn, {
        "ACK data PSN", "falcon.ext_ack.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_ack_req_psn, {
        "ACK request PSN", "falcon.ext_ack.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_timestamp_t1, {
        "Timestamp T1", "falcon.ext_ack.timestamp_t1", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_timestamp_t2, {
        "Timestamp T2", "falcon.ext_ack.timestamp_t2", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_hop_count, {
        "Hop count", "falcon.ext_ack.hop_count", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_rx_buffer_occ, {
        "RX buffer occupancy", "falcon.ext_ack.rx_buffer_occ", FT_UINT16,
          BASE_DEC, NULL, 0x0F80, NULL, HFILL } },
    { &hf_falcon_ext_ack_ecn_rx_pkt_cnt, {
        "ECN RX packet count", "falcon.ext_ack.ecn_rx_pkt_cnt", FT_UINT16,
          BASE_DEC, NULL, 0x7FFE, NULL, HFILL } },
    { &hf_falcon_ext_ack_tail_rsvd5, {
        "Reserved 5", "falcon.ext_ack.rsvd5", FT_UINT8, BASE_HEX, NULL, 0x01,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_tail_rsvd6, {
        "Reserved 6", "falcon.ext_ack.rsvd6", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_tail_rsvd7, {
        "Reserved 7", "falcon.ext_ack.rsvd7", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_tail_rsvd8, {
        "Reserved 8", "falcon.ext_ack.rsvd8", FT_UINT8, BASE_HEX, NULL, 0x80,
          NULL, HFILL } },
    { &hf_falcon_ext_ack_rue_info, {
        "RUE info", "falcon.ext_ack.rue_info", FT_UINT32, BASE_HEX, NULL,
          0x7FFFFC, NULL, HFILL } },
    { &hf_falcon_ext_ack_data_ack_bitmap, {
        "Data ACK bitmap", "falcon.ext_ack.data_ack_bitmap", FT_BYTES, BASE_NONE,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_data_rx_bitmap, {
        "Data RX bitmap", "falcon.ext_ack.data_rx_bitmap", FT_BYTES, BASE_NONE,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_ext_ack_req_ack_bitmap, {
        "Request ACK bitmap", "falcon.ext_ack.req_ack_bitmap", FT_BYTES,
          BASE_NONE, NULL, 0x0, NULL, HFILL } },

    /* Base header (packet_type 1): the bare preamble — the ACK/NACK
     * timestamp positions carry reserved words. */
    { &hf_falcon_base_hdr_version, {
        "Version", "falcon.base_hdr.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_base_hdr_rsvd, {
        "Reserved", "falcon.base_hdr.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_base_hdr_dest_cid, {
        "Destination CID", "falcon.base_hdr.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_hdr_dest_function, {
        "Destination function", "falcon.base_hdr.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_hdr_protocol_type, {
        "Protocol type", "falcon.base_hdr.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_base_hdr_packet_type, {
        "Packet type", "falcon.base_hdr.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_base_hdr_ack_req, {
        "Acknowledgment requested", "falcon.base_hdr.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_base_hdr_ack_data_psn, {
        "ACK data PSN", "falcon.base_hdr.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_hdr_ack_req_psn, {
        "ACK request PSN", "falcon.base_hdr.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_hdr_rsvd_word16, {
        "Reserved (timestamp T1 position)", "falcon.base_hdr.reserved_word16",
          FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_base_hdr_rsvd_word20, {
        "Reserved (timestamp T2 position)", "falcon.base_hdr.reserved_word20",
          FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL } },

    /* NACK: telemetry tail with RUE mask 0x7FFFFF (the NACK variant
     * has no oo_wind_notify bit), then the NACK PSN and code group. */
    { &hf_falcon_nack_version, {
        "Version", "falcon.nack.version", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_nack_rsvd, {
        "Reserved", "falcon.nack.rsvd", FT_UINT8, BASE_HEX, NULL, 0x0F,
          NULL, HFILL } },
    { &hf_falcon_nack_dest_cid, {
        "Destination CID", "falcon.nack.dest_cid", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_dest_function, {
        "Destination function", "falcon.nack.dest_function", FT_UINT32,
          BASE_DEC, NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_protocol_type, {
        "Protocol type", "falcon.nack.protocol_type", FT_UINT8, BASE_DEC,
          VALS(falcon_proto_type_vals), 0xE0, NULL, HFILL } },
    { &hf_falcon_nack_packet_type, {
        "Packet type", "falcon.nack.packet_type", FT_UINT8, BASE_DEC,
          VALS(falcon_pkt_type_vals), 0x1E, NULL, HFILL } },
    { &hf_falcon_nack_ack_req, {
        "Acknowledgment requested", "falcon.nack.ack_req", FT_BOOLEAN, 8,
          NULL, 0x01, NULL, HFILL } },
    { &hf_falcon_nack_ack_data_psn, {
        "ACK data PSN", "falcon.nack.ack_data_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_ack_req_psn, {
        "ACK request PSN", "falcon.nack.ack_req_psn", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_timestamp_t1, {
        "Timestamp T1", "falcon.nack.timestamp_t1", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_timestamp_t2, {
        "Timestamp T2", "falcon.nack.timestamp_t2", FT_UINT32, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
    { &hf_falcon_nack_hop_count, {
        "Hop count", "falcon.nack.hop_count", FT_UINT8, BASE_DEC, NULL, 0xF0,
          NULL, HFILL } },
    { &hf_falcon_nack_rx_buffer_occ, {
        "RX buffer occupancy", "falcon.nack.rx_buffer_occ", FT_UINT16,
          BASE_DEC, NULL, 0x0F80, NULL, HFILL } },
    { &hf_falcon_nack_ecn_rx_pkt_cnt, {
        "ECN RX packet count", "falcon.nack.ecn_rx_pkt_cnt", FT_UINT16,
          BASE_DEC, NULL, 0x7FFE, NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd5, {
        "Reserved 5", "falcon.nack.rsvd5", FT_UINT8, BASE_HEX, NULL, 0x01,
          NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd6, {
        "Reserved 6", "falcon.nack.rsvd6", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd7, {
        "Reserved 7", "falcon.nack.rsvd7", FT_UINT8, BASE_HEX, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd8, {
        "Reserved 8", "falcon.nack.rsvd8", FT_UINT8, BASE_HEX, NULL, 0x80,
          NULL, HFILL } },
    { &hf_falcon_nack_rue_info, {
        "RUE info", "falcon.nack.rue_info", FT_UINT32, BASE_HEX, NULL,
          0x7FFFFF, NULL, HFILL } },
    { &hf_falcon_nack_nack_psn, {
        "NACK PSN", "falcon.nack.nack_psn", FT_UINT32, BASE_DEC, NULL, 0x0,
          NULL, HFILL } },
    { &hf_falcon_nack_nack_code, {
        "NACK code", "falcon.nack.nack_code", FT_UINT8, BASE_DEC,
          VALS(falcon_nack_code_vals), 0x0, NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd10, {
        "Reserved 10", "falcon.nack.rsvd10", FT_UINT8, BASE_HEX, NULL, 0xE0,
          NULL, HFILL } },
    { &hf_falcon_nack_rnr_nack_timeout, {
        "RNR NACK timeout", "falcon.nack.rnr_nack_timeout", FT_UINT8, BASE_DEC,
          NULL, 0x1F, NULL, HFILL } },
    { &hf_falcon_nack_window, {
        "Window", "falcon.nack.window", FT_BOOLEAN, 8, NULL, 0x80,
          NULL, HFILL } },
    { &hf_falcon_nack_tail_rsvd11, {
        "Reserved 11", "falcon.nack.rsvd11", FT_UINT8, BASE_HEX, NULL, 0x7F,
          NULL, HFILL } },
    { &hf_falcon_nack_ulp_nack_code, {
        "ULP NACK code", "falcon.nack.ulp_nack_code", FT_UINT8, BASE_DEC,
          NULL, 0x0, NULL, HFILL } },
};

static ei_register_info ei_falcon_fields[] = {
    { &ei_falcon_unknown_version,
      { "falcon.unknown_version", PI_PROTOCOL, PI_WARN,
        "Unknown Falcon version", EXPFILL } },
    { &ei_falcon_unknown_packet_type,
      { "falcon.unknown_packet_type", PI_PROTOCOL, PI_WARN,
        "Unknown Falcon packet type", EXPFILL } },
    { &ei_falcon_msg_too_short,
      { "falcon.msg_too_short", PI_MALFORMED, PI_ERROR,
        "Falcon message too short", EXPFILL } },
};

static int *const ett_falcon[] = {
    &ett_falcon_version,
    &ett_falcon_packet_type,
    &ett_falcon_pull_request,
    &ett_falcon_pull_data,
    &ett_falcon_push_data,
    &ett_falcon_resync,
    &ett_falcon_nack,
    &ett_falcon_base_ack,
    &ett_falcon_ext_ack,
    &ett_falcon_base_hdr,
};

void
proto_register_falcon(void)
{
    /* The dispatcher itself has no fields; it chains the switch-header
     * views and the per-type message layers. All fields register
     * under it (filter names are globally unique). */
    proto_falcon = proto_register_protocol(
        "Falcon Transport Protocol", "Falcon", "falcon");
    proto_falcon_version = proto_register_protocol(
        "Falcon Version Switch Header", "Falcon Version", "falcon.version");
    proto_falcon_packet_type = proto_register_protocol(
        "Falcon Packet-Type Switch Header", "Falcon Packet Type",
        "falcon.packet_type");
    proto_falcon_pull_request = proto_register_protocol(
        "Falcon Pull Request", "Falcon Pull Request", "falcon.pull_request");
    proto_falcon_pull_data = proto_register_protocol(
        "Falcon Pull Data", "Falcon Pull Data", "falcon.pull_data");
    proto_falcon_push_data = proto_register_protocol(
        "Falcon Push Data", "Falcon Push Data", "falcon.push_data");
    proto_falcon_resync = proto_register_protocol(
        "Falcon Resync", "Falcon Resync", "falcon.resync");
    proto_falcon_nack = proto_register_protocol(
        "Falcon NACK", "Falcon NACK", "falcon.nack");
    proto_falcon_base_ack = proto_register_protocol(
        "Falcon Base ACK", "Falcon Base ACK", "falcon.base_ack");
    proto_falcon_ext_ack = proto_register_protocol(
        "Falcon Extended ACK", "Falcon Extended ACK", "falcon.ext_ack");
    proto_falcon_base_hdr = proto_register_protocol(
        "Falcon Base Header", "Falcon Base Header", "falcon.base_hdr");

    proto_register_field_array(proto_falcon, hf_falcon,
                               array_length(hf_falcon));
    proto_register_subtree_array(ett_falcon, array_length(ett_falcon));
    expert_falcon = expert_register_protocol(proto_falcon);
    expert_register_field_array(expert_falcon, ei_falcon_fields,
        array_length(ei_falcon_fields));

    register_dissector("falcon.version", dissect_falcon_version,
                       proto_falcon_version);
    register_dissector("falcon.packet_type", dissect_falcon_packet_type,
                       proto_falcon_packet_type);
    register_dissector("falcon.pull_request", dissect_falcon_pull_request,
                       proto_falcon_pull_request);
    register_dissector("falcon.pull_data", dissect_falcon_pull_data,
                       proto_falcon_pull_data);
    register_dissector("falcon.push_data", dissect_falcon_push_data,
                       proto_falcon_push_data);
    register_dissector("falcon.resync", dissect_falcon_resync,
                       proto_falcon_resync);
    register_dissector("falcon.nack", dissect_falcon_nack, proto_falcon_nack);
    register_dissector("falcon.base_ack", dissect_falcon_base_ack,
                       proto_falcon_base_ack);
    register_dissector("falcon.ext_ack", dissect_falcon_ext_ack,
                       proto_falcon_ext_ack);
    register_dissector("falcon.base_hdr", dissect_falcon_base_hdr,
                       proto_falcon_base_hdr);
}

void
proto_handoff_falcon(void)
{
    falcon_version_handle = find_dissector("falcon.version");
    falcon_packet_type_handle = find_dissector("falcon.packet_type");
    falcon_pull_request_handle = find_dissector("falcon.pull_request");
    falcon_pull_data_handle = find_dissector("falcon.pull_data");
    falcon_push_data_handle = find_dissector("falcon.push_data");
    falcon_resync_handle = find_dissector("falcon.resync");
    falcon_nack_handle = find_dissector("falcon.nack");
    falcon_base_ack_handle = find_dissector("falcon.base_ack");
    falcon_ext_ack_handle = find_dissector("falcon.ext_ack");
    falcon_base_hdr_handle = find_dissector("falcon.base_hdr");

    falcon_handle = create_dissector_handle(dissect_falcon, proto_falcon);
    /* UDP 7777 is not in the IANA registry; registered as a
     * preference so deployments not using the reference port can
     * change or disable it. */
    dissector_add_uint_with_preference("udp.port", FALCON_DEFAULT_UDP_PORT,
                                       falcon_handle);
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
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
