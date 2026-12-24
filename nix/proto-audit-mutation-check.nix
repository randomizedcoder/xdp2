# proto-audit-mutation-check — adversarial mutation corpus gate
# (wireshark-upstream-plan Phase 4).
#
# Runs `roundtrip --proto all --tier curated --mutate all --tshark-scan`
# over every curated protocol with a template pcap (464 protocols,
# ~22k deterministic truncate/zero/length/bitflip mutants), against two
# oracles:
#
#   - the native P2 parser + preserve serializer under catch_unwind —
#     a panic on adversarial input is a repo defect (fail the build);
#   - the pinned STOCK tshark (wireshark-cli 4.6.4, no Lua) with -V —
#     a signal death or hang is a Wireshark crash: the gate bisects to
#     the exact mutant packet and keeps the repro pcap in
#     $out/findings/ (upstream bug-report material).
#
# Zero-tolerance by design (plan acceptance: "zero unreported
# findings"). The corpus is deterministic (evenly spaced positions, no
# RNG), so a finding's repro pcap regenerates exactly.
#
# Inputs:
#   proto-audit        the env-var wrapper (PROTO_AUDIT_* defaults)
#   protoAuditSources  pinned sources; tshark = wireshark-cli on PATH,
#                      scapyPython for the def pipeline
#
# Output:
#   $out/mutation.txt / mutation.json / mutation.log  full report
#   $out/findings/     repro pcaps (empty when clean; mutant pcaps are
#                      written per protocol and deleted when clean)

{ pkgs
, proto-audit
, protoAuditSources
}:

pkgs.runCommand "proto-audit-mutation-check"
{
  nativeBuildInputs = [
    proto-audit
    protoAuditSources.scapyPython
    protoAuditSources.tshark
  ];
}
  ''
  mkdir -p $out/findings

  set +e
  proto-audit roundtrip --proto all --tier curated \
    --mutate all --tshark-scan \
    --findings-dir $out/findings \
    --report $out/mutation.txt \
    --json > $out/mutation.json 2>$out/mutation.log
  status=$?
  set -e

  cat $out/mutation.log >&2
  grep -E "^mutation corpus|^findings:|^mutate:" $out/mutation.txt >&2 || true

  if [ $status -ne 0 ]; then
    echo "mutation corpus gate FAILED (see the log above)" >&2
    exit $status
  fi

  echo "Mutation corpus gate passed; report in $out"
  ls -la $out/ $out/findings/
''
