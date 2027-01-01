# proto-audit-dpdk-kits — DPDK header kits gate.
#
# A kit (samples/proto_audit/upstream/dpdk/<name>/) is a hand-finished
# DPDK lib/net header that could be submitted upstream, with the files
# that prove it:
#
#   rte_<proto>.h      the header (no `TODO: describe` placeholders)
#   checks.c           run-time decode/encode checks from the spec's table
#   layout_asserts.h   static assertions shared with the big-endian build
#   integration.patch  meson.build + Doxygen index entries (-p1 on DPDK)
#   commit-msg.txt     the upstream commit message
#   protocol, ir_source  the protocol's canonical name and the source
#                       whose definition is the reference layout
#
# For each kit this gate:
#
#   1. fails while the header still has a `TODO: describe` placeholder
#      (a scaffold that was never finished from the specification);
#   2. compiles and runs checks.c on the host (little-endian): every field
#      is decoded from, and encoded to, wire bytes placed by hand from the
#      specification's field table;
#   3. compiles checks.c with a big-endian cross compiler and runs it under
#      QEMU user-mode, so the header's big-endian branch is executed, not
#      just compiled;
#   4. compares the header's layout with proto-audit's IR for the protocol
#      (`cross-gen --dpdk-header`), a layout derived from the kernel and
#      tshark rather than from this kit;
#   5. composes the upstream commit (header + integration.patch) on the
#      pinned DPDK and runs DPDK's own devtools/checkpatches.sh on it.
#      The .mailmap "unknown contributor" finding is expected (see
#      below) and is the only finding the gate accepts.
#
# Inputs:
#   kits               attribute set of name -> kit directory path
#   protoAuditSources  the flake's pinned source set
#   proto-audit        wrapped proto-audit (env defaults baked in)
#
# Output:
#   $out/<kit>/0001-*.patch        the composed commit, as format-patch
#   $out/<kit>/checkpatch.txt      checkpatches.sh output
#   $out/<kit>/le, $out/<kit>/be   the layout check binaries
#   $out/logs/summary.txt

{ pkgs, kits ? { }, protoAuditSources, proto-audit }:

let
  inherit (pkgs) lib;

  beGcc = pkgs.pkgsCross.ppc64.stdenv.cc;
  beGlibc = pkgs.pkgsCross.ppc64.glibc;
  beCC = "${beGcc}/bin/powerpc64-unknown-linux-gnuabielfv2-gcc";

  # meson writes rte_build_config.h at build time; the headers need only
  # the cache line size from it.
  rteBuildConfig = pkgs.writeTextDir "rte_build_config.h" ''
    #define RTE_CACHE_LINE_SIZE 64
  '';

  kitGate = name: kit:
    pkgs.runCommand "proto-audit-dpdk-kit-${name}"
      {
        nativeBuildInputs = [
        pkgs.jq
        pkgs.qemu
        beGcc
        # checkpatches.sh: git (format-patch), patch, perl (checkpatch.pl),
        # python (check-symbol-change.py)
        pkgs.git
        pkgs.patch
        pkgs.perl
        pkgs.python3
        proto-audit
        protoAuditSources.tshark
        protoAuditSources.scapyPython
      ];
        passthru = { inherit kit; };
      }
      ''
      set -euo pipefail
      kit=${kit}
      hdr=$(ls "$kit"/rte_*.h)
      mkdir -p "$out"

      echo "=== 1. no placeholders"
      if grep -n 'TODO: describe' "$hdr"; then
        echo "ERROR: $hdr still has TODO placeholders; finish it from the specification" >&2
        exit 1
      fi

      dpdk=${pkgs.dpdk.src}
      tar -xJf "$dpdk"
      src=$(echo dpdk-*)
      inc="-I$kit -I$src/lib/net -I$src/lib/eal/include -I$src/config -I${rteBuildConfig}"

      echo "=== 2. little-endian run"
      ${pkgs.stdenv.cc}/bin/cc -std=c11 -Wall -Wextra -Werror -pedantic \
        $inc -I$src/lib/eal/x86/include -I$src/lib/eal/linux/include \
        "$kit/checks.c" -o "$out/le"
      "$out/le"

      echo "=== 3. big-endian run (powerpc64, QEMU user-mode)"
      ${beCC} -std=c11 -Wall -Wextra -Werror -pedantic \
        $inc -I$src/lib/eal/ppc/include -I$src/lib/eal/linux/include \
        "$kit/checks.c" -o "$out/be"
      ${pkgs.qemu}/bin/qemu-ppc64 -L ${beGlibc} "$out/be"

      echo "=== 4. layout vs the IR (source: $(cat "$kit/ir_source"))"
      # The kit names the source whose definition is its reference, so the
      # comparison does not depend on which definition is richest.
      proto-audit cross-gen --proto "$(cat "$kit/protocol")" --target dpdk \
        --ir-source "$(cat "$kit/ir_source")" \
        --dpdk-header "$hdr" --json > "$out/crossgen.json"
      jq -e '.[0].passed == true' "$out/crossgen.json" > /dev/null || {
        echo "ERROR: kit layout differs from the IR:" >&2
        jq '.[0].field_diffs' "$out/crossgen.json" >&2
        exit 1
      }
      jq -c '.[0] | {passed, fields_agree, splits_covered}' "$out/crossgen.json"

      echo "=== 5. DPDK checkpatches.sh on the composed commit"
      export GIT_AUTHOR_NAME="proto-audit kit gate" GIT_AUTHOR_EMAIL="kit-gate@localhost" \
        GIT_COMMITTER_NAME="proto-audit kit gate" GIT_COMMITTER_EMAIL="kit-gate@localhost"
      patchShebangs "$src"/devtools/check-symbol-change.py "$src"/devtools/check-git-log.sh
      git init -q "$src"
      (cd "$src" && git add -A && git commit -q -m "base")
      cp "$hdr" "$src/lib/net/"
      (cd "$src" && patch --no-backup-if-mismatch -p1 -s < "$kit/integration.patch")
      # Signed as the gate itself: this commit only exists to run the
      # checks; the submitter re-commits with their own -s.
      (cd "$src" && git add -A && git commit -q -s -F "$kit/commit-msg.txt")
      (cd "$src" && git format-patch -1 --stdout) > "$out/kit.patch"
      # checkpatch.pl from the kernel tarball (the flake's kernelSrc
      # keeps only the headers); it must be an executable file path.
      tar -xf ${pkgs.linuxPackages.kernel.src} --wildcards \
        '*/scripts/checkpatch.pl' '*/scripts/spelling.txt'
      chmod +x */scripts/checkpatch.pl
      export DPDK_CHECKPATCH_PATH=$PWD/$(ls -d linux-*)/scripts/checkpatch.pl
      export DPDK_CHECKPATCH_CODESPELL=disable
      # checkpatches.sh runs check-git-log.sh, whose .mailmap check fails for
      # any identity not yet in DPDK's .mailmap — every new contributor. That
      # one finding is expected here (the gate's identity is a new
      # contributor by construction; maintainers add real submitters to
      # .mailmap when merging) and is the only finding accepted.
      (cd "$src" && devtools/checkpatches.sh -v "$out/kit.patch") \
        > "$out/checkpatch.txt" 2>&1 || true
      sed -E -e '/^### \[PATCH\]/d' -e '/^Running checkpatch.pl:$/d' \
             -e '/^Checking .*:$/d' -e '/^[0-9]+\/[0-9]+ valid patch$/d' \
             -e '/^Invalid patch\(es\) found - checked [0-9]+ patches?$/d' \
             -e '/^Contributor name\/email mismatch with \.mailmap:$/d' \
             -e '/^\s+<addr> is unknown in \.mailmap$/d' -e '/^\s*$/d' \
        "$out/checkpatch.txt" > "$out/unexpected.txt"
      if [ -s "$out/unexpected.txt" ]; then
        cat "$out/unexpected.txt" >&2
        echo "ERROR: DPDK checkpatches.sh rejected the kit (see above)" >&2
        exit 1
      fi
      echo "checkpatch: clean apart from the expected new-contributor .mailmap finding"
      tail -3 "$out/checkpatch.txt"
    '';

  allKits = builtins.attrValues (builtins.mapAttrs kitGate kits);
in
pkgs.runCommand "proto-audit-dpdk-kits"
{
  passthru = { inherit allKits; };
}
  ''
    mkdir -p "$out/logs"
    for k in ${lib.concatStringsSep " " allKits}; do
      name=$(basename "$k" | sed -E 's/^[a-z0-9]{32}-proto-audit-dpdk-kit-//')
      mkdir -p "$out/$name"
      cp -r "$k"/. "$out/$name/"
      echo "$name: ok ($(cat "$k/crossgen.json" | ${pkgs.jq}/bin/jq -c '.[0] | {passed, fields_agree, splits_covered}'))" >> "$out/logs/summary.txt"
    done
  ''
