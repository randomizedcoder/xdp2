/* packet-nats.c
 * Routines for the NATS wire protocol
 *
 * The NATS protocol (nats.io reference "NATS Protocol") is line-based
 * text: "OP <arguments>\r\n". The dissector models the fixed prefix
 * every message starts with — the 4-byte operation and the separator
 * space — with the remainder as variable payload.
 *
 * Ported from the proto-audit Lua dissector (lua/nats.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/nats.md).
 *
 * Stock Wireshark 4.6 has no NATS dissector. NATS rides TCP port 4222,
 * which IANA assigns to it — but stock gsm_ipa (A-bis over IP) also
 * claims 4222; that claim is a squat (ip.access never registered the
 * port) and taking the port back is the Gerrit discussion point.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>

/* NATS default client port (IANA-assigned). */
#define NATS_TCP_PORT 4222

void proto_register_nats(void);
void proto_handoff_nats(void);

static int proto_nats = -1;

static int hf_nats_op = -1;
static int hf_nats_sep = -1;
static int hf_nats_payload = -1;

static gint ett_nats = -1;

static const value_string nats_ops[] = {
    { 0x494E464F, "INFO" },  /* server greeting (connection init) */
    { 0x50494E47, "PING" },  /* keepalive */
    { 0x504F4E47, "PONG" },  /* keepalive reply */
    { 0x2D455252, "-ERR" },  /* server error */
    { 0x48505542, "HPUB" },  /* publish with headers */
    { 0x484D5347, "HMSG" },  /* message delivery with headers */
    { 0, NULL }
};

static dissector_handle_t nats_handle;

static int
dissect_nats(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 4)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NATS");

    proto_item *ti = proto_tree_add_item(tree, proto_nats, tvb, 0, -1, ENC_NA);
    proto_tree *t = proto_item_add_subtree(ti, ett_nats);

    proto_tree_add_item(t, hf_nats_op, tvb, 0, 4, ENC_BIG_ENDIAN);
    const gchar *op_str =
        try_val_to_str(tvb_get_ntohl(tvb, 0), nats_ops);
    col_set_str(pinfo->cinfo, COL_INFO,
                op_str ? op_str : "Unknown operation");

    /* The Lua reference adds fields only when fully present, so short
     * messages stay byte-identical while offsets are fuzz-safe. */
    if (tvb_reported_length(tvb) >= 5)
        proto_tree_add_item(t, hf_nats_sep, tvb, 4, 1, ENC_NA);
    if (tvb_reported_length(tvb) > 5)
        proto_tree_add_item(t, hf_nats_payload, tvb, 5, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

void
proto_register_nats(void)
{
    static hf_register_info hf[] = {
        { &hf_nats_op,
            { "Operation", "nats.op", FT_UINT32, BASE_HEX,
              nats_ops, 0, NULL, HFILL }},
        { &hf_nats_sep,
            { "Separator (space)", "nats.sep", FT_UINT8, BASE_DEC,
              NULL, 0, NULL, HFILL }},
        { &hf_nats_payload,
            { "Arguments / body", "nats.payload", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_nats
    };

    proto_nats = proto_register_protocol(
        "NATS Message Protocol",   /* name */
        "NATS",                    /* short name */
        "nats"                     /* filter_name */
    );

    proto_register_field_array(proto_nats, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    nats_handle = register_dissector("nats", dissect_nats, proto_nats);
}

void
proto_handoff_nats(void)
{
    /* IANA assigns TCP 4222 to NATS; stock gsm_ipa also claims it (a
     * squat — ip.access never registered the port). Registering after
     * the built-ins takes the port back, exactly like the Lua
     * reference; dropping gsm_ipa's stale claim is the upstream
     * discussion. */
    dissector_add_uint("tcp.port", NATS_TCP_PORT, nats_handle);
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
