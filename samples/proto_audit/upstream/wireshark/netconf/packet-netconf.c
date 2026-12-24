/* packet-netconf.c
 * Routines for NETCONF over SSH (RFC 6242)
 *
 * A NETCONF-over-SSH session (RFC 6242 section 5) begins with the SSH
 * transport version banner "SSH-<proto>-<software> <comments>\r\n"
 * (RFC 4253 section 4.2); NETCONF's chunk-framed RPCs (RFC 6242
 * section 4.1) start only after the full SSH exchange, so the bytes a
 * fresh capture shows are the banner. This dissector models the fixed
 * banner prefix — the "SSH-" magic and the protocol version
 * ("SSH-2.0-" = 8 bytes); the software string is variable payload.
 *
 * Ported from the proto-audit Lua dissector (lua/netconf.lua) and the
 * audit's curated field reference (samples/proto_audit/specs/netconf.md).
 *
 * Stock Wireshark 4.6 has no NETCONF dissector. The TCP port 830 is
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

/* RFC 6242 assigns the NETCONF TCP port. */
#define NETCONF_TCP_PORT 830

void proto_register_netconf(void);
void proto_handoff_netconf(void);

static int proto_netconf = -1;

static int hf_netconf_ssh_magic = -1;
static int hf_netconf_ssh_version = -1;
static int hf_netconf_payload = -1;

static gint ett_netconf = -1;

static dissector_handle_t netconf_handle;

static int
dissect_netconf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    if (tvb_reported_length(tvb) < 4)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "NETCONF");
    col_set_str(pinfo->cinfo, COL_INFO, "SSH transport banner");

    proto_item *ti = proto_tree_add_item(tree, proto_netconf, tvb, 0, -1, ENC_NA);
    proto_item_set_text(ti, "NETCONF over SSH");
    proto_tree *t = proto_item_add_subtree(ti, ett_netconf);

    proto_tree_add_item(t, hf_netconf_ssh_magic, tvb, 0, 4, ENC_NA);
    /* The Lua reference adds fields only when fully present, so short
     * banners stay byte-identical while offsets are fuzz-safe. */
    if (tvb_reported_length(tvb) >= 8)
        proto_tree_add_item(t, hf_netconf_ssh_version, tvb, 4, 4, ENC_NA);
    if (tvb_reported_length(tvb) > 8)
        proto_tree_add_item(t, hf_netconf_payload, tvb, 8, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

void
proto_register_netconf(void)
{
    static hf_register_info hf[] = {
        { &hf_netconf_ssh_magic,
            { "SSH banner magic (\"SSH-\")", "netconf.ssh_magic", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_netconf_ssh_version,
            { "SSH protocol version", "netconf.ssh_version", FT_UINT32, BASE_HEX,
              NULL, 0, NULL, HFILL }},
        { &hf_netconf_payload,
            { "Banner remainder", "netconf.payload", FT_BYTES, BASE_NONE,
              NULL, 0, NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_netconf
    };

    proto_netconf = proto_register_protocol(
        "NETCONF over SSH",       /* name */
        "NETCONF",                /* short name */
        "netconf"                 /* filter_name */
    );

    proto_register_field_array(proto_netconf, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    netconf_handle = register_dissector("netconf", dissect_netconf, proto_netconf);
}

void
proto_handoff_netconf(void)
{
    dissector_add_uint("tcp.port", NETCONF_TCP_PORT, netconf_handle);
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
