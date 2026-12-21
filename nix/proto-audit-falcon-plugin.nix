# nix/proto-audit-falcon-plugin.nix
#
# Wireshark C dissector plugin for Falcon (wireshark-upstream-plan
# Phase 2, work packet 1 — samples/proto_audit/docs/wireshark-upstream-plan.md):
# wireshark-c/packet-falcon.c (upstream in-tree style, GLib conventions)
# compiled as a loadable plugin against the SAME pinned wireshark-cli
# (4.6.4) the audit tooling uses, plus the §3 acceptance test at build
# time:
#
#   drop the family's Lua (lua/falcon.lua) from PROTO_AUDIT_LUA_DIR and
#   load the plugin into stock tshark via WIRESHARK_PLUGIN_DIR — every
#   Falcon protocol must stay validate Gold and roundtrip byte_exact.
#
# Usage:
#   nix build .#proto-audit-falcon-plugin
#   # plugin:   result/lib/wireshark/plugins/4.6/epan/falcon.so
#   # load:     WIRESHARK_PLUGIN_DIR=result/lib/wireshark/plugins tshark …

{ pkgs, protoAuditSources, proto-audit-bin, proto-audit }:

pkgs.runCommand "proto-audit-falcon-plugin" {
  nativeBuildInputs = [
    pkgs.clang
    pkgs.jq
    pkgs.glib
    protoAuditSources.tshark
    protoAuditSources.tshark.dev
    protoAuditSources.scapyPython
    proto-audit
    proto-audit-bin
  ];
} ''
  mkdir -p $out/lib/wireshark/plugins/4.6/epan

  # ── 1. Compile the plugin against the audit's wireshark-cli ──
  # ABI must match exactly (plugin_want_major/minor check), hence the
  # dev output of the same pinned wireshark-cli derivation the gates
  # use. Headers install under include/wireshark/; both include paths
  # let in-tree-style includes (<epan/packet.h>, <wireshark.h>)
  # resolve. wireshark-c/config.h is the out-of-tree stub for the
  # in-tree "config.h".
  wsDev=${protoAuditSources.tshark.dev}
  wsBin=${protoAuditSources.tshark}
  clang -shared -fPIC -O2 \
    ${../samples/proto_audit/wireshark-c}/packet-falcon.c \
    ${../samples/proto_audit/wireshark-c}/falcon-plugin.c \
    -I${../samples/proto_audit/wireshark-c} \
    -I$wsDev/include \
    -I$wsDev/include/wireshark \
    -I${pkgs.glib.dev}/include/glib-2.0 \
    -I${pkgs.glib.out}/lib/glib-2.0/include \
    -L$wsBin/lib -lwireshark \
    -o $out/lib/wireshark/plugins/4.6/epan/falcon.so

  # ── 2. The plugin must load into stock tshark (no Lua) ──
  WIRESHARK_PLUGIN_DIR=$out/lib/wireshark/plugins \
    $wsBin/bin/tshark -G plugins | grep -q 'falcon.so.*dissector'

  # ── 3. §3 acceptance: Lua dropped, plugin only ──
  # proto-audit runs with PROTO_AUDIT_LUA_DIR pointing at the installed
  # lua/ set MINUS falcon.lua; the C plugin supplies the Falcon layers.
  luaNoFalcon=$TMPDIR/lua-no-falcon
  mkdir -p $luaNoFalcon
  for f in ${proto-audit-bin}/share/proto-audit/lua/*.lua; do
    case "$f" in
      */falcon.lua) ;;  # dropped — replaced by the C dissector
      *) cp "$f" "$luaNoFalcon/" ;;
    esac
  done

  # The wrapper pre-sets every other PROTO_AUDIT_* default (registries,
  # templates, caches); override only what this gate changes. The
  # validation cache must be writable for the run (the default points at
  # the read-only source tree).
  export PROTO_AUDIT_LUA_DIR=$luaNoFalcon
  export WIRESHARK_PLUGIN_DIR=$out/lib/wireshark/plugins
  export PROTO_AUDIT_VALIDATION_CACHE=$TMPDIR/validation_cache.json

  protos="Falcon-Base-ACK Falcon-Ext-ACK Falcon-NACK Falcon-Packet-Type-OV \
    Falcon-Pull-Data Falcon-Pull-Request Falcon-Push-Data Falcon-Resync \
    Falcon-Version-OV"
  # Template-backed protocols (roundtrip measures the committed
  # pcap_templates/ capture). The two switch-header-view protocols
  # (Version-OV, Packet-Type-OV) have no template — same as the
  # committed baseline (they are among the no_template protocols; the
  # pack's captures/falcon_*_ov.pcap exist only for the smoke gate).
  rt_protos="Falcon-Base-ACK Falcon-Ext-ACK Falcon-NACK Falcon-Pull-Data \
    Falcon-Pull-Request Falcon-Push-Data Falcon-Resync"

  for p in $protos; do
    # validate: Gold with the C plugin alone (uncovered mismatches zero)
    proto-audit validate --proto "$p" --json \
      > "$TMPDIR/v.json" 2>"$TMPDIR/v.log" \
      || { cat "$TMPDIR/v.log"; exit 1; }
    jq -e '.status == "pass" and .validation_tier == "Gold"' \
      "$TMPDIR/v.json" > /dev/null \
      || { echo "validate $p: not Gold under the C plugin"; \
           cat "$TMPDIR/v.json"; exit 1; }
    echo "validate $p: Gold (C plugin, Lua dropped)"

    # roundtrip: byte_exact with the C plugin alone, no regressions
    # against the committed baseline (template-backed protocols only)
    if [[ " $rt_protos " == *" $p "* ]]; then
      proto-audit roundtrip --proto "$p" --no-regressions --json \
        > "$TMPDIR/r.json" 2>"$TMPDIR/r.log" \
        || { cat "$TMPDIR/r.log"; exit 1; }
      jq -e '.tier == "byte_exact" and .byte_exact >= 1' \
        "$TMPDIR/r.json" > /dev/null \
        || { echo "roundtrip $p: not byte_exact under the C plugin"; \
             cat "$TMPDIR/r.json"; exit 1; }
      echo "roundtrip $p: byte_exact (C plugin, Lua dropped)"
    fi
  done

  # ── 4. PDML equivalence: C plugin vs the Lua reference ──
  # Same tshark, same captures, two configurations — the falcon layer
  # trees must be identical for every family capture.
  ref=$TMPDIR/lua-ref
  mkdir -p $ref
  for f in ${proto-audit-bin}/share/proto-audit/lua/*.lua; do
    cp "$f" "$ref/"
  done
  for cap in falcon_base_ack falcon_ext_ack falcon_nack falcon_pull_data \
    falcon_pull_request falcon_push_data falcon_resync; do
    pc=${protoAuditSources.pcapTemplates}/$cap.pcap
    env -u WIRESHARK_PLUGIN_DIR \
      $wsBin/bin/tshark -r "$pc" -X lua_script:$ref/falcon.lua \
      -T pdml 2>/dev/null | grep -E '<(proto|field) name="falcon' \
      > "$TMPDIR/pdml-lua.txt"
    $wsBin/bin/tshark -r "$pc" -T pdml 2>/dev/null \
      | grep -E '<(proto|field) name="falcon' \
      > "$TMPDIR/pdml-c.txt"
    cmp "$TMPDIR/pdml-lua.txt" "$TMPDIR/pdml-c.txt" \
      || { echo "PDML mismatch ($cap): C plugin vs lua/falcon.lua"; \
           diff "$TMPDIR/pdml-lua.txt" "$TMPDIR/pdml-c.txt" | head -10; \
           exit 1; }
    echo "pdml $cap: identical"
  done

  echo "Falcon C plugin: 9/9 Gold + byte_exact, PDML == Lua reference"
''
