/* packet-gue.c
 * Routines for GUE (Generic UDP Encapsulation), RFC 8926
 *
 * GUE encapsulates IP packets (and control messages) in UDP; the UDP
 * port 6080 is assigned by the RFC. The four-byte base header is
 *
 *   byte 0:     version(2) | C(1) | Hlen(5)
 *   byte 1:     proto/ctype — IP protocol for data messages, control
 *               message type when C is set (RFC 8926 section 3.2.2)
 *   bytes 2-3:  standard flags (network order)
 *
 * Hlen counts 32-bit words AFTER the base header (Linux
 * net/ipv4/fou_core.c: guehlen = sizeof(*guehdr) + (hlen << 2)), so
 * Hlen 0 is the bare 4-byte header.
 *
 * Ported from the proto-audit Lua dissector (lua/gue.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/gue.md),
 * cross-checked byte-for-byte against Linux include/net/gue.h
 * (struct guehdr).
 *
 * Stock Wireshark 4.6 has no GUE dissector. The UDP port is
 * RFC-assigned (no preference/decode-as dance needed).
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

/* RFC 8926 assigns the GUE UDP port. */
#define GUE_UDP_PORT 6080

void proto_register_gue(void);
void proto_handoff_gue(void);

static int proto_gue = -1;

static int hf_gue_version = -1;
static int hf_gue_c_bit = -1;
static int hf_gue_hlen = -1;
static int hf_gue_proto_ctype = -1;
static int hf_gue_flags = -1;

static gint ett_gue = -1;

static expert_field ei_gue_unknown_version;

static dissector_handle_t gue_handle;
static dissector_table_t ip_dissector_table;
static dissector_handle_t data_handle;

static int
dissect_gue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 4)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "GUE");

    guint8 hdr0 = tvb_get_uint8(tvb, 0);
    guint8 version = (hdr0 & 0xC0) >> 6;
    gboolean c = (hdr0 & 0x20) != 0;

    proto_item *ti = proto_tree_add_item(tree, proto_gue, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_gue);

    proto_tree_add_item(t, hf_gue_version, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_gue_c_bit, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_gue_hlen, tvb, 0, 1, ENC_NA);
    proto_tree_add_item(t, hf_gue_proto_ctype, tvb, 1, 1, ENC_NA);
    proto_tree_add_item(t, hf_gue_flags, tvb, 2, 2, ENC_NA);

    if (version != 0 && tree != NULL) {
        expert_add_info_format(pinfo, ti, &ei_gue_unknown_version,
                               "Unknown GUE version %u", version);
    }

    /* Inner packet / control message starts after the optional fields
     * (Hlen counts 32-bit words past the base header). */
    int off = 4 + (hdr0 & 0x1F) * 4;
    if (tvb_reported_length(tvb) > off) {
        tvbuff_t *next_tvb = tvb_new_subset_remaining(tvb, off);
        if (c) {
            call_dissector(data_handle, next_tvb, pinfo, tree);
        } else {
            guint8 proto = tvb_get_uint8(tvb, 1);
            if (!dissector_try_uint(ip_dissector_table, proto,
                                   next_tvb, pinfo, tree))
                call_dissector(data_handle, next_tvb, pinfo, tree);
        }
    }
    return tvb_captured_length(tvb);
}

void
proto_register_gue(void)
{
    static hf_register_info hf[] = {
        { &hf_gue_version,
            { "Version", "gue.version", FT_UINT8, BASE_DEC,
              NULL, 0xC0, NULL, HFILL }},
        { &hf_gue_c_bit,
            { "Control message", "gue.c_bit", FT_BOOLEAN, 8,
              NULL, 0x20, NULL, HFILL }},
        { &hf_gue_hlen,
            { "Header length (32-bit words after the base header)", "gue.hlen", FT_UINT8, BASE_DEC,
              NULL, 0x1F, NULL, HFILL }},
        { &hf_gue_proto_ctype,
            { "Protocol / control type", "gue.proto_ctype", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_gue_flags,
            { "Standard flags", "gue.flags", FT_UINT16, BASE_HEX,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_gue
    };

    static ei_register_info ei[] = {
        { &ei_gue_unknown_version,
            { "gue.unknown_version", PI_PROTOCOL, PI_WARN,
              "Unknown GUE version" }},
    };

    expert_module_t *expert_gue;

    proto_gue = proto_register_protocol(
        "Generic UDP Encapsulation", /* name */
        "GUE",                      /* short name */
        "gue"                       /* filter_name */
    );

    proto_register_field_array(proto_gue, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_gue = expert_register_protocol(proto_gue);
    expert_register_field_array(expert_gue, ei, array_length(ei));

    gue_handle = register_dissector("gue", dissect_gue, proto_gue);
}

void
proto_handoff_gue(void)
{
    ip_dissector_table = find_dissector_table("ip.proto");
    data_handle = find_dissector("data");

    dissector_add_uint("udp.port", GUE_UDP_PORT, gue_handle);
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
