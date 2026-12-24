# proto-audit-wireshark-check — Wireshark C scaffold generator check
# (wireshark-upstream-plan Phase 3).
#
# Generates a packet-<name>.c scaffold for every one of the 39 plugin-
# pack gap protocols with `proto-audit generate --target wireshark-c`,
# then compile-tests each against the SAME pinned wireshark-cli (4.6.4)
# the §3 gates use (dev headers + glib), with -fsyntax-only. A scaffold
# that does not compile is a generator bug — the check fails the build.
#
# Inputs:
#   protoAuditSources  the flake's pinned source set (tshark = the
#                      wireshark-cli, kernelSrc, scapyPython, …)
#   proto-audit-bin    raw Rust binary (env defaults baked in)
#
# Output:
#   $out/scaffolds/packet-<name>.c   the generated scaffolds
#   $out/logs/summary.txt            pass/fail counts

{ pkgs, protoAuditSources, proto-audit-bin
}:

let
  # The 39 plugin-pack gap protocols (wireshark-plugin/smoke.sh's list,
  # by canonical name — 16 families).
  packProtos = [
    # scsi_srp.lua — 10 SRP message types (T10 SRP r16a)
    "SRP_Login_Req" "SRP_Login_Rsp" "SRP_Login_Rej" "SRP_Cmd" "SRP_Rsp"
    "SRP_TSK_Mgmt" "SRP_I_Logout" "SRP_T_Logout" "SRP_Cred_Req" "SRP_Cred_Rsp"
    # sas_ssp.lua — 5 SSP frames (T10 SAS-3) + SAS identify + ATA FIS
    "SSP_Frame_Hdr" "SSP_Command_IU" "SSP_Response_IU" "SSP_XFER_RDY" "SSP_TMF_IU"
    "SAS_Identify" "ATA_H2D_FIS" "ATA_D2H_FIS"
    # falcon.lua — 9 OCP-NET Falcon message types
    "Falcon-Version-OV" "Falcon-Packet-Type-OV" "Falcon-Pull-Request"
    "Falcon-Pull-Data" "Falcon-Push-Data" "Falcon-Resync"
    "Falcon-Base-ACK" "Falcon-Ext-ACK" "Falcon-NACK"
    # single-protocol families
    "GUE" "NATS" "NETCONF" "DSA" "EDSA" "Phonet"
    # the five non-goal families, scaffolded anyway — the generator has
    # no reason to fail on them, and their Lua stays the reference
    "RMON" "ACME" "EST" "AIS" "OPC_DA" "HTTP3"
  ];
  packCount = toString (builtins.length packProtos);
in
pkgs.runCommand "proto-audit-wireshark-check" {
  nativeBuildInputs = [
    pkgs.clang
    pkgs.glib
    protoAuditSources.tshark.dev
    proto-audit-bin
  ];
} ''
  mkdir -p $out/scaffolds $out/logs

  wsDev=${protoAuditSources.tshark.dev}

  genFlags="--proto-defs-dir ${../src/include/xdp2/proto_defs} \
    --kernel-src ${protoAuditSources.kernelSrc} \
    --scapy-helper ${proto-audit-bin}/share/proto-audit/scapy_dump.py \
    --python ${protoAuditSources.scapyPython}/bin/python3 \
    --tshark-bin ${protoAuditSources.tshark}/bin/tshark \
    --etherparse-src ${protoAuditSources.etherparseSrc}"

  passed=0
  failed=0

  for p in ${pkgs.lib.concatStringsSep " " packProtos}; do
    stem=$(echo "$p" | tr 'A-Z-' 'a-z_')
    out_c=$out/scaffolds/packet-$stem.c
    if ! proto-audit generate --target wireshark-c --proto "$p" \
        --output "$out_c" $genFlags >>$out/logs/generate.log 2>&1; then
      echo "GEN-FAIL: $p" >>$out/logs/failures.txt
      failed=$((failed + 1))
      continue
    fi
    if clang -fsyntax-only -fPIC \
        -I${../samples/proto_audit/wireshark-c} \
        -I$wsDev/include \
        -I$wsDev/include/wireshark \
        -I${pkgs.glib.dev}/include/glib-2.0 \
        -I${pkgs.glib.out}/lib/glib-2.0/include \
        "$out_c" 2>>$out/logs/compile.log; then
      passed=$((passed + 1))
    else
      failed=$((failed + 1))
      echo "COMPILE-FAIL: $p" >>$out/logs/failures.txt
    fi
  done

  echo "wireshark-c scaffold check: $passed passed, $failed failed (of ${packCount})" | tee $out/logs/summary.txt
  if [ "$failed" -ne 0 ]; then
    echo "FAILURES:" | tee -a $out/logs/summary.txt
    cat $out/logs/failures.txt | tee -a $out/logs/summary.txt
    exit 1
  fi
''
