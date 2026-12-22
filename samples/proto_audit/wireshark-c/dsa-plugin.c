/* dsa-plugin.c
 * Loadable-plugin glue for packet-dsa_edsa.c
 *
 * Builds the Marvell DSA/EDSA dissectors as a Wireshark 4.6 C plugin
 * so they can be loaded into the stock tshark (plugin ABI 4.6) without
 * rebuilding Wireshark — the mechanism behind the wireshark-upstream
 * plan §3 acceptance test (drop the family's Lua; stock tshark + this
 * plugin must keep validate Gold and roundtrip byte_exact).
 *
 * The dissectors themselves (packet-dsa_edsa.c) are written in the
 * upstream in-tree style; for a Gerrit submission the plugin glue is
 * replaced by the build-system registration (doc/README.dissector).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <epan/packet.h>

#ifndef VERSION
#define VERSION "0.1.0"
#endif

WS_DLL_PUBLIC_DEF const char plugin_version[] = VERSION;
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

extern void proto_register_dsa_edsa(void);
extern void proto_handoff_dsa_edsa(void);

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

void
plugin_register(void)
{
    static proto_plugin plug;

    plug.register_protoinfo = proto_register_dsa_edsa;
    plug.register_handoff = proto_handoff_dsa_edsa;
    proto_register_plugin(&plug);
}

uint32_t
plugin_describe(void)
{
    return WS_PLUGIN_DESC_DISSECTOR;
}
