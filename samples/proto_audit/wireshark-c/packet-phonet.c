/* packet-phonet.c
 * Routines for Phonet (Nokia PaHo protocol)
 *
 * Field layout: Linux include/uapi/linux/phonet.h (struct phonethdr),
 * cross-checked against Documentation/networking/phonet.rst:
 *
 *   byte 0:     destination device
 *   byte 1:     source device
 *   byte 2:     resource (0x00 data/unspecified, 0xD9 software update
 *               service, 0xF0 PN_COMMGR)
 *   bytes 3-4:  message length, incl. header (big endian)
 *   byte 5:     destination object
 *   byte 6:     source object
 *   bytes 7-8:  common payload header (struct phonetmsg) — present only
 *               when the message carries payload bytes past the
 *               7-byte header
 *
 * Ported from the proto-audit Lua dissector (lua/phonet.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/phonet.md).
 *
 * Stock Wireshark 4.6 has no Phonet dissector and no wtap encap;
 * registration is by name only (resolved through exported_pdu's
 * DISSECTOR_NAME tag).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>

void proto_register_phonet(void);
void proto_handoff_phonet(void);

static int proto_phonet = -1;

static int hf_phonet_rdev = -1;
static int hf_phonet_sdev = -1;
static int hf_phonet_res = -1;
static int hf_phonet_length = -1;
static int hf_phonet_robj = -1;
static int hf_phonet_sobj = -1;
static int hf_phonet_trans_id = -1;
static int hf_phonet_msg_id = -1;

static gint ett_phonet = -1;

/* Resource identifiers worth naming (include/uapi/linux/phonet.h) */
static const value_string phonet_resources[] = {
    { 0x00, "Data / unspecified" },
    { 0xD9, "Software update service" },
    { 0xF0, "Common message (PN_COMMGR)" },
    { 0, NULL }
};

static int
dissect_phonet(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 7)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "phonet");

    proto_item *ti = proto_tree_add_item(tree, proto_phonet, tvb, 0, -1, ENC_NA);
    proto_item_set_text(ti, "Phonet");
    proto_tree *t = proto_item_add_subtree(ti, ett_phonet);

    proto_tree_add_item(t, hf_phonet_rdev, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_phonet_sdev, tvb, 1, 1, ENC_NA);
    proto_tree_add_item(t, hf_phonet_res, tvb, 2, 1, ENC_NA);
    proto_tree_add_item(t, hf_phonet_length, tvb, 3, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_phonet_robj, tvb, 5, 1, ENC_NA);
    proto_tree_add_item(t, hf_phonet_sobj, tvb, 6, 1, ENC_NA);

    if (tvb_reported_length(tvb) > 7) {
        /* Common payload header (struct phonetmsg) */
        proto_item *pi = proto_tree_add_item(t, proto_phonet, tvb, 7, -1, ENC_NA);
        proto_item_set_text(pi, "Common Phonet payload header");
        proto_tree *pm = proto_item_add_subtree(pi, ett_phonet);
        proto_tree_add_item(pm, hf_phonet_trans_id, tvb, 7, 1, ENC_NA);
        proto_tree_add_item(pm, hf_phonet_msg_id, tvb, 8, 1, ENC_NA);
    }
    return tvb_captured_length(tvb);
}

void
proto_register_phonet(void)
{
    static hf_register_info hf[] = {
        { &hf_phonet_rdev,
            { "Destination device", "phonet.rdev", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_sdev,
            { "Source device", "phonet.sdev", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_res,
            { "Resource", "phonet.res", FT_UINT8, BASE_HEX,
              phonet_resources, 0, NULL, HFILL }},
        { &hf_phonet_length,
            { "Message length (incl. header)", "phonet.length", FT_UINT16, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_robj,
            { "Destination object", "phonet.robj", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_sobj,
            { "Source object", "phonet.sobj", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_trans_id,
            { "Transaction ID", "phonet.trans_id", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_phonet_msg_id,
            { "Message ID", "phonet.msg_id", FT_UINT8, BASE_HEX,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_phonet
    };

    proto_phonet = proto_register_protocol(
        "Phonet (Nokia PaHo)",     /* name */
        "Phonet",                  /* short name */
        "phonet"                   /* filter_name */
    );

    proto_register_field_array(proto_phonet, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    register_dissector("phonet", dissect_phonet, proto_phonet);
}

void
proto_handoff_phonet(void)
{
    /* Name registration only: stock Wireshark 4.6 has no Phonet
     * dissector and no wtap encap, so the layer resolves through
     * exported_pdu's DISSECTOR_NAME tag (find_dissector). */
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
