# nix/proto-audit-c-plugin.nix
#
# Generic §3-acceptance gate for the Wireshark C dissector ports
# (wireshark-upstream-plan Phase 2, samples/proto_audit/wireshark-c/).
# Parameters describe one family's port; the derivation
#
#   1. compiles the family's C sources as a loadable plugin against the
#      SAME pinned wireshark-cli (4.6.4) the audit tooling uses —
#      plugin ABI (plugin_want_major/minor = 4/6) comes from the
#      installed headers, so no Wireshark rebuild is needed, and
#   2. runs the plan's §3 acceptance test at build time:
#
#      drop the family's Lua from PROTO_AUDIT_LUA_DIR and load the
#      plugin into stock tshark via WIRESHARK_PLUGIN_DIR — the family's
#      protocols must stay validate Gold and roundtrip byte_exact
#      (template-backed ones, no regressions vs the committed
#      baseline), and the PDML must be byte-identical to the family's
#      Lua reference on every family capture.
#
# Usage:
#   nix build .#proto-audit-falcon-plugin   # packet 1 (Falcon)
#   nix build .#proto-audit-dsa-plugin      # packet 2 (DSA/EDSA)
#   # plugin:   <result>/lib/wireshark/plugins/4.6/epan/<name>.so
#   # load:     WIRESHARK_PLUGIN_DIR=<result>/lib/wireshark/plugins tshark …
#
# Parameters:
#   name            family identifier (derivation + .so name)
#   cFiles          .c filenames under samples/proto_audit/wireshark-c/
#   dropLua         .lua filenames (under lua/) replaced by the C port
#   validateProtos  protocols that must stay validate Gold (Lua dropped)
#   rtProtos        template-backed subset that must stay byte_exact
#   pdmlCaptures    [ { cap = "<stem>"; probe = "<name prefix or regex>"; } ]
#                   captures whose PDML must match the Lua reference;
#                   probe greps the <proto|field name="<probe>…" lines
#                   (the family's layer tree only)
#   pdmlDir         directory the pdmlCaptures live in (defaults to
#                   the roundtrip pcap templates; families without a
#                   template use the plugin-pack sample captures)

{ pkgs, protoAuditSources, proto-audit-bin, proto-audit
, name, cFiles, dropLua, validateProtos, rtProtos, pdmlCaptures
, pdmlDir ? protoAuditSources.pcapTemplates
}:

pkgs.runCommand "proto-audit-${name}-plugin" {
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
  srcs=""
  for f in ${pkgs.lib.concatStringsSep " " cFiles}; do
    srcs="$srcs ${../samples/proto_audit/wireshark-c}/$f"
  done
  clang -shared -fPIC -O2 \
    $srcs \
    -I${../samples/proto_audit/wireshark-c} \
    -I$wsDev/include \
    -I$wsDev/include/wireshark \
    -I${pkgs.glib.dev}/include/glib-2.0 \
    -I${pkgs.glib.out}/lib/glib-2.0/include \
    -L$wsBin/lib -lwireshark \
    -o $out/lib/wireshark/plugins/4.6/epan/${name}.so

  # ── 2. The plugin must load into stock tshark (no Lua) ──
  WIRESHARK_PLUGIN_DIR=$out/lib/wireshark/plugins \
    $wsBin/bin/tshark -G plugins | grep -q '${name}.so.*dissector'

  # ── 3. §3 acceptance: Lua dropped, plugin only ──
  # proto-audit runs with PROTO_AUDIT_LUA_DIR pointing at the installed
  # lua/ set MINUS the family's file(s); the C plugin supplies the
  # family's layers.
  luaDrop=$TMPDIR/lua-no-${name}
  mkdir -p $luaDrop
  dropPatterns="${pkgs.lib.concatStringsSep "|" (map (d: "*/" + d) dropLua)}"
  for f in ${proto-audit-bin}/share/proto-audit/lua/*.lua; do
    case "$f" in
      $dropPatterns) ;;  # dropped — replaced by the C dissector
      *) cp "$f" "$luaDrop/" ;;
    esac
  done

  # The wrapper pre-sets every other PROTO_AUDIT_* default (registries,
  # templates, caches); override only what this gate changes. The
  # validation cache must be writable for the run (the default points at
  # the read-only source tree).
  export PROTO_AUDIT_LUA_DIR=$luaDrop
  export WIRESHARK_PLUGIN_DIR=$out/lib/wireshark/plugins
  export PROTO_AUDIT_VALIDATION_CACHE=$TMPDIR/validation_cache.json

  for p in ${pkgs.lib.concatStringsSep " " validateProtos}; do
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
    # against the committed baseline (template-backed protocols only;
    # others stay no_template exactly as in the baseline)
    case " ${pkgs.lib.concatStringsSep " " rtProtos} " in
      *" $p "*)
        proto-audit roundtrip --proto "$p" --no-regressions --json \
          > "$TMPDIR/r.json" 2>"$TMPDIR/r.log" \
          || { cat "$TMPDIR/r.log"; exit 1; }
        jq -e '.tier == "byte_exact" and .byte_exact >= 1' \
          "$TMPDIR/r.json" > /dev/null \
          || { echo "roundtrip $p: not byte_exact under the C plugin"; \
               cat "$TMPDIR/r.json"; exit 1; }
        echo "roundtrip $p: byte_exact (C plugin, Lua dropped)"
        ;;
    esac
  done

  # ── 4. PDML equivalence: C plugin vs the Lua reference ──
  # Same tshark, same captures, two configurations — the family's
  # layer trees must be identical for every family capture.
  ref=$TMPDIR/lua-ref
  mkdir -p $ref
  for f in ${proto-audit-bin}/share/proto-audit/lua/*.lua; do
    cp "$f" "$ref/"
  done
  refLuaArgs=""
  for lf in ${pkgs.lib.concatStringsSep " " dropLua}; do
    refLuaArgs="$refLuaArgs -X lua_script:$ref/$lf"
  done
${pkgs.lib.concatStrings (map (cap: ''
    pc=${pdmlDir}/${cap.cap}.pcap
    env -u WIRESHARK_PLUGIN_DIR \
      $wsBin/bin/tshark $refLuaArgs -r "$pc" \
      -T pdml 2>/dev/null | grep -E "<(proto|field) name=\"${cap.probe}" \
      > "$TMPDIR/pdml-lua.txt"
    $wsBin/bin/tshark -r "$pc" -T pdml 2>/dev/null \
      | grep -E "<(proto|field) name=\"${cap.probe}" \
      > "$TMPDIR/pdml-c.txt"
    cmp "$TMPDIR/pdml-lua.txt" "$TMPDIR/pdml-c.txt" \
      || { echo "PDML mismatch (${cap.cap}): C plugin vs Lua reference"; \
           diff "$TMPDIR/pdml-lua.txt" "$TMPDIR/pdml-c.txt" | head -10; \
           exit 1; }
    echo "pdml ${cap.cap}: identical"
'') pdmlCaptures)}

  echo "${name} C plugin: ${pkgs.lib.concatStringsSep ", " validateProtos} — Gold + byte_exact (where template-backed), PDML == Lua reference"
''
