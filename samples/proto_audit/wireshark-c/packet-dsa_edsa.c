/* packet-dsa_edsa.c
 * Routines for Marvell DSA / EDSA switch tags
 *
 * Marvell (Link Street / mv88e6xxx) switches prepend a Distributed
 * Switch Architecture tag to frames on their CPU port. The 4-byte tag
 * occupies the frame's ethertype slot (regular DSA), or is carried
 * behind the dedicated ETH_P_EDSA ethertype 0xDADA plus two zero bytes
 * (EDSA). The tag carries the command (to-CPU / from-CPU / forward),
 * the switch device index and port, and for from-CPU traffic the
 * 802.1Q VLAN id to forward under.
 *
 * Ported from the proto-audit Lua dissector (lua/dsa_edsa.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/dsa.md),
 * both cross-checked byte-for-byte against Linux net/dsa/tag_dsa.c
 * (dsa_xmit_ll / dsa_rcv_ll / edsa_xmit / edsa_rcv, kernel 7.0), the
 * authoritative wire-format diagrams.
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
#include <epan/etypes.h>

void proto_register_dsa_edsa(void);
void proto_handoff_dsa_edsa(void);

/* ETH_P_EDSA, Linux include/uapi/linux/if_ether.h (not an IANA
 * assignment, but the de-facto standard from the kernel driver).
 * etypes.h does not carry it yet; a Gerrit submission should add it
 * there and drop this fallback. */
#ifndef ETHERTYPE_MARVELL_EDSA
#define ETHERTYPE_MARVELL_EDSA 0xDADA
#endif

/* Regular DSA tag: the 4-byte tag replaces the frame ethertype.
 * EDSA tag: 0xDADA + 2 zero bytes + the same 4-byte tag (the kernel
 * counts all 8 bytes as EDSA_HLEN). */
#define DSA_TAG_LEN  4
#define EDSA_TAG_LEN 8

/* ── Wire format (kernel tag_dsa.c header diagram, MSB-first) ────
 *
 * byte 0: cmd(2) | tagged(1) | dev(5)
 * byte 1: port(5) | trunk/code[2](1) | code[1]/rsvd(1) | cfi(1)
 * byte 2: rsvd(3) | code[0]/cfi(1) | vid[11:8](4)
 * byte 3: vid[7:0]
 *
 * Bits 13 and 19 are cmd-dependent aliases (trunk / code[2] and
 * code[0] / cfi) — the fields below model the common superset, as the
 * Linux driver itself decodes them.
 */

static const value_string dsa_cmd_vals[] = {
    { 0x00, "To CPU" },
    { 0x01, "From CPU" },
    { 0x02, "To Sniffer" },
    { 0x03, "Forward" },
    { 0, NULL }
};

static const value_string dsa_code_vals[] = {
    { 0x00, "Management trap" },
    { 0x01, "Frame to register" },
    { 0x02, "IGMP/MLD trap" },
    { 0x03, "Policy trap" },
    { 0x04, "ARP mirror" },
    { 0x05, "Policy mirror" },
    { 0, NULL }
};

static int proto_dsa;
static int proto_edsa;

static int ett_dsa;
static int ett_edsa;

static expert_module_t *expert_dsa;
static expert_field ei_dsa_tag_too_short;
static expert_field ei_edsa_tag_too_short;

static dissector_handle_t edsa_handle;
static dissector_table_t ethertype_dissector_table;

/* ── DSA (regular 4-byte tag) ───────────────────────────────────── */

static int hf_dsa_cmd;
static int hf_dsa_tagged;
static int hf_dsa_dev;
static int hf_dsa_port;
static int hf_dsa_trunk;
static int hf_dsa_cfi;
static int hf_dsa_code;
static int hf_dsa_vid;

/* ── EDSA (extended 8-byte tag) ──────────────────────────────────── */

static int hf_edsa_rsvd;
static int hf_edsa_cmd;
static int hf_edsa_tagged;
static int hf_edsa_dev;
static int hf_edsa_port;
static int hf_edsa_trunk;
static int hf_edsa_cfi;
static int hf_edsa_code;
static int hf_edsa_vid;
static int hf_edsa_etype;

/* Common prologue of the tag dissectors: column setup, the protocol
 * item covering the tag, and a too-short guard. Returns NULL when the
 * tvb is too short to hold the tag. */
static proto_tree *
dsa_tag_start(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
              int proto, int ett, unsigned len, const char *label,
              const char *colname, expert_field *ei)
{
    proto_item *ti;
    proto_tree *subtree;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, colname);

    if (tvb_captured_length(tvb) < len) {
        proto_tree_add_expert_format(tree, pinfo, ei,
            tvb, 0, tvb_captured_length(tvb),
            "Tag too short: %u bytes, need %u",
            tvb_captured_length(tvb), len);
        return NULL;
    }

    ti = proto_tree_add_item(tree, proto, tvb, 0, (int)len, ENC_NA);
    proto_item_set_text(ti, "%s", label);
    subtree = proto_item_add_subtree(ti, ett);
    return subtree;
}

/* Regular DSA tag: | cmd | tagged | dev | port | trunk/code | cfi |
 * code | vid | (4 bytes replacing the frame ethertype). No inner
 * dispatch follows — the tag IS the ethertype slot, so the payload
 * after it belongs to the receiver's ethertype framing, which the
 * kernel reconstructs in dsa_rcv. */
static int
dissect_dsa(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;

    subtree = dsa_tag_start(tvb, pinfo, tree, proto_dsa, ett_dsa,
                            DSA_TAG_LEN, "Marvell DSA tag", "DSA",
                            &ei_dsa_tag_too_short);
    if (subtree == NULL)
        return 0;

    proto_tree_add_item(subtree, hf_dsa_cmd, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_tagged, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_dev, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_port, tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_trunk, tvb, 1, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_code, tvb, 1, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_cfi, tvb, 1, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_dsa_vid, tvb, 2, 2, ENC_BIG_ENDIAN);
    return DSA_TAG_LEN;
}

/* EDSA tag: [0xDADA][0x0000][4-byte tag][inner ethertype][payload].
 * Chainable: the inner ethertype dispatches the encapsulated
 * protocol (kernel edsa_rcv strips the 8 tag bytes and the inner
 * ethertype becomes the frame's ethertype). */
static int
dissect_edsa(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_tree *subtree;
    uint32_t etype;
    tvbuff_t *next_tvb;

    subtree = dsa_tag_start(tvb, pinfo, tree, proto_edsa, ett_edsa,
                            EDSA_TAG_LEN, "Marvell EDSA tag", "EDSA",
                            &ei_edsa_tag_too_short);
    if (subtree == NULL)
        return 0;

    proto_tree_add_item(subtree, hf_edsa_rsvd, tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_cmd, tvb, 2, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_tagged, tvb, 2, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_dev, tvb, 2, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_port, tvb, 2, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_trunk, tvb, 3, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_code, tvb, 3, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_cfi, tvb, 3, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_vid, tvb, 4, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(subtree, hf_edsa_etype, tvb, 6, 2, ENC_BIG_ENDIAN);

    etype = tvb_get_ntohs(tvb, 6);
    if (tvb_captured_length(tvb) > EDSA_TAG_LEN) {
        next_tvb = tvb_new_subset_remaining(tvb, EDSA_TAG_LEN);
        add_new_data_source(pinfo, next_tvb, "EDSA payload");
        dissector_try_uint(ethertype_dissector_table, etype, next_tvb,
                           pinfo, tree);
    }
    return EDSA_TAG_LEN;
}

void
proto_register_dsa_edsa(void)
{
    static hf_register_info hf_dsa[] = {
        { &hf_dsa_cmd,
          { "Command", "dsa.cmd", FT_UINT8, BASE_HEX,
            VALS(dsa_cmd_vals), 0xC0, NULL, HFILL }},
        { &hf_dsa_tagged,
          { "Tagged (was 802.1Q)", "dsa.tagged", FT_BOOLEAN, 8,
            NULL, 0x20, NULL, HFILL }},
        { &hf_dsa_dev,
          { "Device", "dsa.dev", FT_UINT8, BASE_DEC,
            NULL, 0x1F, NULL, HFILL }},
        { &hf_dsa_port,
          { "Port", "dsa.port", FT_UINT16, BASE_DEC,
            NULL, 0x00F8, NULL, HFILL }},
        { &hf_dsa_trunk,
          { "Trunk (TO_CPU: code[2])", "dsa.trunk", FT_BOOLEAN, 8,
            NULL, 0x04, NULL, HFILL }},
        { &hf_dsa_cfi,
          { "CFI", "dsa.cfi", FT_BOOLEAN, 8,
            NULL, 0x01, NULL, HFILL }},
        { &hf_dsa_code,
          { "TO_CPU code", "dsa.code", FT_UINT8, BASE_HEX,
            VALS(dsa_code_vals), 0x06, NULL, HFILL }},
        { &hf_dsa_vid,
          { "VID", "dsa.vid", FT_UINT16, BASE_HEX,
            NULL, 0x0FFF, NULL, HFILL }},
    };

    static hf_register_info hf_edsa[] = {
        { &hf_edsa_rsvd,
          { "Reserved (zero bytes)", "edsa.rsvd", FT_UINT16, BASE_HEX,
            NULL, 0x0, NULL, HFILL }},
        { &hf_edsa_cmd,
          { "Command", "edsa.cmd", FT_UINT8, BASE_HEX,
            VALS(dsa_cmd_vals), 0xC0, NULL, HFILL }},
        { &hf_edsa_tagged,
          { "Tagged (was 802.1Q)", "edsa.tagged", FT_BOOLEAN, 8,
            NULL, 0x20, NULL, HFILL }},
        { &hf_edsa_dev,
          { "Device", "edsa.dev", FT_UINT8, BASE_DEC,
            NULL, 0x1F, NULL, HFILL }},
        { &hf_edsa_port,
          { "Port", "edsa.port", FT_UINT16, BASE_DEC,
            NULL, 0x00F8, NULL, HFILL }},
        { &hf_edsa_trunk,
          { "Trunk (TO_CPU: code[2])", "edsa.trunk", FT_BOOLEAN, 8,
            NULL, 0x04, NULL, HFILL }},
        { &hf_edsa_cfi,
          { "CFI", "edsa.cfi", FT_BOOLEAN, 8,
            NULL, 0x01, NULL, HFILL }},
        { &hf_edsa_code,
          { "TO_CPU code", "edsa.code", FT_UINT8, BASE_HEX,
            VALS(dsa_code_vals), 0x06, NULL, HFILL }},
        { &hf_edsa_vid,
          { "VID", "edsa.vid", FT_UINT16, BASE_HEX,
            NULL, 0x0FFF, NULL, HFILL }},
        { &hf_edsa_etype,
          { "Inner EtherType", "edsa.ether_type", FT_UINT16, BASE_HEX,
            NULL, 0x0, NULL, HFILL }},
    };

    static int *ett[] = {
        &ett_dsa,
        &ett_edsa,
    };

    static ei_register_info ei[] = {
        { &ei_dsa_tag_too_short,
          { "dsa.tag_too_short", PI_MALFORMED, PI_ERROR,
            "DSA tag too short", EXPFILL }},
        { &ei_edsa_tag_too_short,
          { "edsa.tag_too_short", PI_MALFORMED, PI_ERROR,
            "EDSA tag too short", EXPFILL }},
    };

    proto_dsa = proto_register_protocol(
        "Marvell DSA tag", "DSA", "dsa");
    proto_edsa = proto_register_protocol(
        "Marvell EDSA (Extended DSA tag)", "EDSA", "edsa");

    proto_register_field_array(proto_dsa, hf_dsa, array_length(hf_dsa));
    proto_register_field_array(proto_edsa, hf_edsa, array_length(hf_edsa));
    proto_register_subtree_array(ett, array_length(ett));
    expert_dsa = expert_register_protocol(proto_dsa);
    expert_register_field_array(expert_dsa, ei, array_length(ei));

    register_dissector("dsa", dissect_dsa, proto_dsa);
    register_dissector("edsa", dissect_edsa, proto_edsa);
}

void
proto_handoff_dsa_edsa(void)
{
    ethertype_dissector_table = find_dissector_table("ethertype");

    /* A regular DSA frame has no ethertype the table could match (the
     * tag occupies the slot), so DSA is only reachable by name —
     * packet-exported_pdu's DISSECTOR_NAME or decode-as. EDSA is the
     * kernel's ETH_P_EDSA. */
    edsa_handle = find_dissector("edsa");
    dissector_add_uint("ethertype", ETHERTYPE_MARVELL_EDSA, edsa_handle);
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
