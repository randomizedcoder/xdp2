# nix/proto-audit-wireshark-plugin.nix
#
# Wireshark Lua plugin pack (wireshark-upstream-plan Phase 1 —
# samples/proto_audit/docs/wireshark-upstream-plan.md): the 15 dissectors
# (39 protocols, 16 families) stock Wireshark 4.6 has no dissector for,
# packaged as a drop-in personal-plugin directory with all 39 family
# sample captures, plus the smoke gate: the build fails unless every
# capture dissects in stock tshark (no PROTO_AUDIT_* env) via BOTH
# invocation paths (pack loader + per-file) with identical field counts.
# dissectors/ must stay byte-identical to lua/ — cmp-enforced here, and
# by the cargo test test_wireshark_plugin_pack_in_sync in-repo.
#
# Usage:
#   nix build .#proto-audit-wireshark-plugin
#   # Drop-in:   cp result/share/proto-audit/wireshark-plugin/dissectors/*.lua \
#   #              ~/.local/lib/wireshark/plugins/proto-audit/
#   # One-shot:  tshark -r x.pcap -X lua_script:result/share/proto-audit/wireshark-plugin/init.lua

{ pkgs, protoAuditSources, proto-audit-bin }:

pkgs.runCommand "proto-audit-wireshark-plugin" {
  nativeBuildInputs = [
    protoAuditSources.tshark
    pkgs.bash
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.zstd
  ];
} ''
  pack=$out/share/proto-audit/wireshark-plugin
  mkdir -p $pack/dissectors $pack/captures

  cp ${../samples/proto_audit/wireshark-plugin}/init.lua $pack/
  cp ${../samples/proto_audit/wireshark-plugin}/README.md $pack/
  cp ${../samples/proto_audit/wireshark-plugin}/dissectors/*.lua $pack/dissectors/
  cp ${../samples/proto_audit/wireshark-plugin}/captures/*.pcap $pack/captures/
  cp ${../samples/proto_audit/wireshark-plugin}/smoke.sh $pack/
  chmod +x $pack/smoke.sh

  # dissectors/ must be byte-identical to lua/ (the smoke gate below
  # loads the pack, not lua/ — this cmp keeps the two in lockstep)
  for f in $pack/dissectors/*.lua; do
    cmp "$f" ${proto-audit-bin}/share/proto-audit/lua/$(basename "$f")
  done

  # Family sample captures from the committed template set (the other
  # 36 of the 39; the 3 pack captures ship above)
  for cap in \
    srp_login_req srp_login_rsp srp_login_rej srp_cmd srp_rsp \
    srp_tsk_mgmt srp_i_logout srp_t_logout srp_cred_req srp_cred_rsp \
    ssp_frame_hdr ssp_command_iu ssp_response_iu ssp_xfer_rdy ssp_tmf_iu \
    sas_identify ata_h2d_fis ata_d2h_fis \
    falcon_base_ack falcon_ext_ack falcon_nack falcon_pull_data \
    falcon_pull_request falcon_push_data falcon_resync \
    nats netconf dsa edsa phonet rmon acme est ais opc_da http3; do
    cp ${protoAuditSources.pcapTemplates}/$cap.pcap $pack/captures/
  done

  # Smoke gate: all 39 gap-protocol captures must dissect in stock
  # tshark through both invocation paths with equal field counts.
  # TEMPLATES_DIR = the assembled captures (the pack is self-contained).
  # (invoked via bash: /usr/bin/env does not exist in the sandbox)
  bash $pack/smoke.sh ${protoAuditSources.tshark}/bin/tshark $pack/captures

  # Release tarball alongside the unpacked tree
  tar -C $out/share/proto-audit -caf \
    $out/proto-audit-wireshark-plugin.tar.zst \
    wireshark-plugin

  echo "Wireshark Lua plugin pack in $pack (39 protocols, 16 families)"
  echo "Drop-in: copy $pack/dissectors/*.lua into a personal plugin dir"
  echo "One-shot: tshark -r x.pcap -X lua_script:$pack/init.lua"
''
