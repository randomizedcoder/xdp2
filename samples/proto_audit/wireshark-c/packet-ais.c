/* packet-ais.c
 * Routines for AIS (Automatic Identification System) broadcast messages
 *
 * Field layout: ITU-R M.1371-5, Annex 2 — Message 1: Position Report
 * Class A (168 bits / 21 bytes). The sub-byte fields are read
 * byte-granularly with masks, the granularity the audit's split-aware
 * comparison covers (the GUE pattern).
 *
 * Ported from the proto-audit Lua dissector (lua/ais.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/ais.md).
 *
 * Stock Wireshark 4.6 has no "ais" dissector; registration is by name
 * only (resolved through exported_pdu's DISSECTOR_NAME tag). Stock
 * dissects AIVDM/AIVDO text sentences instead — whether this raw
 * bit-packed M.1371 payload should live behind "ais.m1371" or a new
 * encap is the Gerrit discussion point.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>

void proto_register_ais(void);
void proto_handoff_ais(void);

static int proto_ais = -1;

static int hf_ais_msg_id = -1;
static int hf_ais_repeat = -1;
static int hf_ais_mmsi = -1;
static int hf_ais_nav_status = -1;
static int hf_ais_rot = -1;
static int hf_ais_sog = -1;
static int hf_ais_pos_acc = -1;
static int hf_ais_longitude = -1;
static int hf_ais_latitude = -1;
static int hf_ais_cog = -1;
static int hf_ais_true_heading = -1;
static int hf_ais_timestamp = -1;
static int hf_ais_special_manoeuvre = -1;
static int hf_ais_raim = -1;
static int hf_ais_comm_state_hi = -1;
static int hf_ais_comm_state_lo = -1;

static gint ett_ais = -1;

static int
dissect_ais(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 21)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "ais");

    proto_item *ti = proto_tree_add_item(tree, proto_ais, tvb, 0, 21, ENC_NA);
    proto_item_set_text(ti, "AIS position report (Message 1)");
    proto_tree *t = proto_item_add_subtree(ti, ett_ais);

    proto_tree_add_item(t, hf_ais_msg_id, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_repeat, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_mmsi, tvb, 1, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_nav_status, tvb, 4, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_rot, tvb, 5, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_sog, tvb, 6, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_pos_acc, tvb, 7, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_longitude, tvb, 7, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_latitude, tvb, 11, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_cog, tvb, 14, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_true_heading, tvb, 16, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_timestamp, tvb, 17, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_special_manoeuvre, tvb, 17, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_ais_raim, tvb, 18, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_comm_state_hi, tvb, 18, 1, ENC_NA);
    proto_tree_add_item(t, hf_ais_comm_state_lo, tvb, 19, 2, ENC_BIG_ENDIAN);
    return 21;
}

void
proto_register_ais(void)
{
    static hf_register_info hf[] = {
        { &hf_ais_msg_id,
            { "Message ID", "ais.msg_id", FT_UINT8, BASE_DEC,
              NULL, 0xFC, NULL, HFILL }},
        { &hf_ais_repeat,
            { "Repeat indicator", "ais.repeat", FT_UINT8, BASE_DEC,
              NULL, 0x03, NULL, HFILL }},
        { &hf_ais_mmsi,
            { "User ID (MMSI)", "ais.mmsi", FT_UINT32, BASE_DEC,
              NULL, 0x3FFFFFFF, NULL, HFILL }},
        { &hf_ais_nav_status,
            { "Navigational status", "ais.nav_status", FT_UINT8, BASE_DEC,
              NULL, 0xC0, NULL, HFILL }},
        { &hf_ais_rot,
            { "Rate of turn", "ais.rot", FT_UINT16, BASE_DEC,
              NULL, 0x3FC0, NULL, HFILL }},
        { &hf_ais_sog,
            { "Speed over ground (x10 kn)", "ais.sog", FT_UINT16, BASE_DEC,
              NULL, 0x03FC, NULL, HFILL }},
        { &hf_ais_pos_acc,
            { "Position accuracy (1 = DGPS)", "ais.pos_acc", FT_UINT8, BASE_DEC,
              NULL, 0x04, NULL, HFILL }},
        { &hf_ais_longitude,
            { "Longitude (1/10000 min)", "ais.longitude", FT_UINT32, BASE_DEC,
              NULL, 0x03FFFFFF, NULL, HFILL }},
        { &hf_ais_latitude,
            { "Latitude (1/10000 min)", "ais.latitude", FT_UINT32, BASE_DEC,
              NULL, 0x7FFFFFFF, NULL, HFILL }},
        { &hf_ais_cog,
            { "Course over ground (x10 deg)", "ais.cog", FT_UINT16, BASE_DEC,
              NULL, 0x0FFF, NULL, HFILL }},
        { &hf_ais_true_heading,
            { "True heading", "ais.true_heading", FT_UINT16, BASE_DEC,
              NULL, 0xFE00, NULL, HFILL }},
        { &hf_ais_timestamp,
            { "Time stamp (sec)", "ais.timestamp", FT_UINT8, BASE_DEC,
              NULL, 0x7E, NULL, HFILL }},
        { &hf_ais_special_manoeuvre,
            { "Special manoeuvre", "ais.special_manoeuvre", FT_UINT16, BASE_DEC,
              NULL, 0x8001, NULL, HFILL }},
        { &hf_ais_raim,
            { "RAIM flag", "ais.raim", FT_UINT8, BASE_DEC,
              NULL, 0x08, NULL, HFILL }},
        { &hf_ais_comm_state_hi,
            { "Communication state (SOTDMA, hi)", "ais.comm_state_hi", FT_UINT8, BASE_HEX,
              NULL, 0x07, NULL, HFILL }},
        { &hf_ais_comm_state_lo,
            { "Communication state (SOTDMA, lo)", "ais.comm_state_lo", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_ais
    };

    proto_ais = proto_register_protocol(
        "AIS (Automatic Identification System)", /* name */
        "AIS",                                   /* short name */
        "ais"                                    /* filter_name */
    );

    proto_register_field_array(proto_ais, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    register_dissector("ais", dissect_ais, proto_ais);
}

void
proto_handoff_ais(void)
{
    /* Name registration only: stock Wireshark 4.6 has no "ais"
     * dissector, so the layer resolves through exported_pdu's
     * DISSECTOR_NAME tag (find_dissector). */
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
