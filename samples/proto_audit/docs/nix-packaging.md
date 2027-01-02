# Nix Packaging

proto-audit uses Nix flakes for reproducible builds, external source pinning,
and cached report generation. All external sources are Nix-pinned so builds
are fully deterministic. See the comments at the top of
`nix/proto-audit-sources.nix` for the complete guide on adding new sources.

## nix/proto-audit.nix

Rust package build using `rustPlatform.buildRustPackage`. When `Cargo.lock`
changes, update `cargoHash`:

1. Set `cargoHash = pkgs.lib.fakeHash;`
2. Run `nix build .#proto-audit`
3. Copy the correct hash from the error message
4. Paste it back into `cargoHash`

## nix/proto-audit-sources.nix

External source pinning, patching, and provisioning:

| Output | Source | Patching |
|---|---|---|
| `kernelSrc` | Linux 6.12 `include/` + `drivers/net/` + `net/` trees | None |
| `dpdkSrc` | DPDK `lib/net/*.h` protocol headers | None |
| `ndpiSrc` | nDPI `src/include/` headers (ndpi_typedefs.h) | None |
| `pppdSrc` | pppd `pppd/*.h` + `include/` headers | None |
| `scapyPython` | Python 3.14 + scapy | None |
| `tshark` | wireshark-cli binary | None |
| `etherparseSrc` | GitHub-pinned etherparse crate | 332 per-protocol overlay patches |
| `libpcapSrc` | GitHub-pinned libpcap source | 332 per-protocol overlay patches |

### Source Patching with `applyPatches`

etherparse and libpcap sources are extended with per-protocol overlay struct
patches using Nix's `pkgs.applyPatches`. A helper function `patchesIn`
dynamically reads all `.patch` files from a directory, so adding a new
protocol requires only dropping a `.patch` file — no Nix changes needed:

```nix
# Helper: collect all .patch files from a directory
patchesIn = dir:
  map (f: dir + "/${f}")
    (builtins.filter (f: pkgs.lib.hasSuffix ".patch" f)
      (builtins.attrNames (builtins.readDir dir)));

# etherparse with 31 overlay struct patches
etherparseSrc = pkgs.applyPatches {
  src = pkgs.fetchFromGitHub {
    owner = "JulianSchmid";
    repo = "etherparse";
    rev = "f87e17057...";
    hash = "sha256-...";
  };
  patches = patchesIn ../samples/proto_audit/patches/etherparse;
};

# libpcap with 18 overlay struct patches
libpcapSrc = pkgs.applyPatches {
  src = pkgs.fetchFromGitHub {
    owner = "the-tcpdump-group";
    repo = "libpcap";
    rev = "ccc5817bd...";
    hash = "sha256-...";
  };
  patches = patchesIn ../samples/proto_audit/patches/libpcap;
};
```

Each patch creates a single new file (e.g., `src/proto_audit/gre.rs` or
`pcap/proto_audit/gre.h`), making patches order-independent and
conflict-free. See [Source Patching](patching.md) for the full list of
overlay protocols and fine-grained field analysis.

## Flake Outputs

| Output | Kind | Description |
|---|---|---|
| `proto-audit` | `nix run` / `nix build` | `writeShellApplication` wrapper setting all `PROTO_AUDIT_*` env vars. Interactive entry point for every subcommand. |
| `proto-audit-bin` | `nix build` | Raw Rust binary (no env defaults). Useful when you want to override paths yourself. |
| `proto-audit-report` | `nix build` (cached) | Runs `audit`, `matrix`, `findings`, `list`, and XDP2 `scan` in text + JSON form, plus the `roundtrip` summary, `pcap-coverage` manifest, and the P1/P2 `crosscheck --gold-scan` report (pcap round-trip plan, overall DoD #4 — informational, `--gate 0`). Outputs land in `result/{audit,matrix,findings,protocols,xdp2-scan,roundtrip,pcap-coverage,crosscheck}.{txt,json}`. |
| `proto-audit-c-check` | `nix build` (cached) | Generates every curated-tier protocol as a C header (`generate-all --target c --tier curated`) and compile-tests each with `clang -fsyntax-only -target bpf`. Outputs: `result/headers/*.h`, `result/logs/{generate.log,compile.log,failures.txt,summary.txt}`. Catches generator regressions across the whole curated set. Batch 14 made it a real gate: it had been reporting "0 passed" without failing (the cc-wrapper's `-fzero-call-used-regs`, kernel 7.0's non-standalone `linux/types.h`, and glibc's 32-bit stubs under the bpf target each broke every header before it was parsed). It now compiles with the unwrapped clang against the built `xdp2` include tree and `linuxHeaders` (the BPF objects' include set), requires every IR-generated (struct-bearing) header to compile — 257 of 257 (batch 14 fixed six generator bugs to get there: duplicate struct members where the IR repeats a field name) — and ratchets the kernel-header-reference class (0-field defs that `#include` a kernel-internal header; not compilable outside the kernel build; 183 headers) at ≤ 110 failures — 107 with kernel 7.0; 7.4's `net/mld.h` uses the kernel-internal `u16` type, which took the three MLD headers from compiling to not. The ceiling (`cCheckReferenceMax` in `flake.nix`) moves only with the pinned kernel tree, never with a generator change. |
| `proto-audit-wireshark-check` | `nix build` (cached) | Generates a `packet-<name>.c` Wireshark C scaffold (`generate --target wireshark-c`) for each of the 39 plugin-pack gap protocols and compile-tests each with `clang -fsyntax-only` against the pinned wireshark-cli 4.6.4 dev headers + glib (the same header set the §3 plugin gates use). Outputs: `result/scaffolds/packet-<name>.c` (39) + `packet-srp-family.c` (the `--family scsi.srp` opcode-dispatch merge), `result/logs/summary.txt` (40 total). Catches scaffold-generator regressions (see the Wireshark upstream plan, Phase 3 + family follow-up). |
| `proto-audit-dpdk-kits` | `nix build` (cached) | For each DPDK header kit under `samples/proto_audit/upstream/dpdk/` (a hand-finished `rte_<proto>.h` that could go upstream): fails on any `TODO: describe` placeholder; compiles and runs the kit's `checks.c` on the host and, cross-compiled for big-endian powerpc64 with `pkgsCross.ppc64`, under `qemu-ppc64`; compares the header's layout with the IR from the kit's `ir_source` (`cross-gen --ir-source ... --dpdk-header ...`); composes the upstream commit (header + `integration.patch`) on the pinned DPDK and runs `devtools/checkpatches.sh` on it, accepting only the `.mailmap` finding every new contributor gets. Outputs: `result/<kit>/{kit.patch,checkpatch.txt,unexpected.txt,le,be,crossgen.json}`, `result/logs/summary.txt`. |
| `proto-audit-mutation-check` | `nix build` (cached, gated) | Adversarial mutation corpus (Wireshark upstream plan Phase 4): deterministic `truncate`/`zero`/`length`/`bitflip` mutants of every curated protocol's template pcap (464 protocols, ~22k mutants), run against the native P2 parser under `catch_unwind` (a panic fails the build) and the pinned stock tshark 4.6.4 with `-V` (signal death / hang = finding, bisected to the exact mutant). Outputs: `result/mutation.{txt,json,log}`, repro pcaps in `result/findings/` (empty when clean). |
| `proto-audit-validate-all` | `nix build` (cached) | Runs `validate --proto all --tier curated --json` through the wrapper — IR→PCAP→tshark→IR round-trip for every curated protocol, same environment as `nix run`. Fails unless the set of protocols that do not pass equals `samples/proto_audit/validation_failures` (new failures fail the build; stale entries that now pass must be removed). Output: `validate_all.json`, `non_passing.txt`, `audit_baseline.json` |
| `proto-audit-crosscheck-gate` | `nix build` (cached, gated) | Runs `crosscheck --gold-scan --gate 100` — tshark (P1) vs native IR (P2) target-layer field-value agreement over every Gold protocol's template; fails below 100% (agree/(agree+gaps+mismatch)). The ir-def-quality acceptance gate (48.2% → 100% over batches 1–10). Batch 14 added the targeted walk (the protocol named as decode-as target) to the same report and gate, with ratchets: compared ≥ 508 rows, coverage ≥ 99.8%, 0 byte mismatches — raised per batch until it takes the 100% gate (batch 15 closed its queue to QUIC Retry's two end-anchored fields). Outputs: `result/crosscheck.txt`, `result/crosscheck.json`. |
| `proto-audit-variant-gate` | `nix build` (cached, gated) | Runs `crosscheck --variant-scan --gate 100` — ir-def-quality batch 13: `helpers/scapy_variants.py` rebuilds every conditional Gold template's scapy layer once per discriminator value of its modelled conditions (the message types the gold scan's one template never shows); each instance is crosschecked like a template (tshark P1 vs the walk). Fails below 100% or under 15 built instances. Outputs: `result/variants.txt`, `result/variants.json`. |
| `proto-audit-pcap-coverage` | `nix build` (cached, gated) | Runs `pcap-coverage` — per-protocol PCAP coverage manifest across templates / corpus / OMI / xtcp2. Outputs: `result/pcap_manifest.json`, `result/pcap-coverage.txt`. Fails the build when more routable protocols than the baseline (`samples/proto_audit/pcap_coverage_baseline`) lack any pcap source. See [PCAP Round-Trip Plan](pcap-roundtrip-plan.md). |
| `proto-audit-pcap-roundtrip` | `nix build` (cached, gated) | Runs `roundtrip --proto all --tier curated --gate 80 --min-byte-exact (samples/proto_audit/roundtrip_baseline) --no-regressions` — pcap→P2 parse→preserve-serialize→byte-exact compare for every curated protocol with a pcap. Outputs: `result/roundtrip.txt` (+`.json`), `result/roundtrip.log`. Fails on a ByteExact count below the ratchet, a share under 80%, or any per-protocol tier regression vs `samples/proto_audit/roundtrip_cache.json` (improvements print in the log — commit the refreshed cache via `roundtrip --update-cache`). See [PCAP Round-Trip Plan](pcap-roundtrip-plan.md). |

### Typical invocations

    # Ad-hoc query (interactive; scapy/tshark already wired)
    nix run .#proto-audit -- list
    nix run .#proto-audit -- compare --proto IPv4
    nix run .#proto-audit -- validate --proto TCP

    # Pre-built cached reports — reproducible across machines
    nix build .#proto-audit-report        && cat  result/matrix.txt
    nix build .#proto-audit-c-check       && cat  result/logs/summary.txt
    nix build .#proto-audit-wireshark-check && cat result/logs/summary.txt
    nix build .#proto-audit-dpdk-kits      && cat result/logs/summary.txt
    nix build .#proto-audit-mutation-check && head result/mutation.txt
    nix build .#proto-audit-validate-all  && head result/validate_all.json
    nix build .#proto-audit-crosscheck-gate && head result/crosscheck.txt  # P1/P2 crosscheck acceptance (100%)
    nix build .#proto-audit-variant-gate  && head result/variants.txt  # non-template instances (100%)
    nix build .#proto-audit-pcap-coverage  && cat   result/pcap-coverage.txt
    nix build .#proto-audit-pcap-roundtrip && head result/roundtrip.txt

### CI usage

`proto-audit-c-check`, `proto-audit-validate-all`,
`proto-audit-crosscheck-gate`, `proto-audit-variant-gate`, `proto-audit-pcap-coverage`, and
`proto-audit-pcap-roundtrip` are the regression gates: each produces a
deterministic output that can be
diffed against a previous run to detect generator or extractor drift.
The summary files (`logs/summary.txt`, `validate_all.json`) are small
enough to commit as baselines. The pcap-coverage gate compares against the
routable-gap baseline in `samples/proto_audit/pcap_coverage_baseline` —
update it downward as gaps close; the pcap-roundtrip gate ratchets the
ByteExact count in `samples/proto_audit/roundtrip_baseline` (update upward
as gaps close) and compares per-protocol tiers against
`samples/proto_audit/roundtrip_cache.json` (refresh with a local
`roundtrip --proto all --tier curated --update-cache` run, then commit).
See [pcap-roundtrip-progress.md](pcap-roundtrip-progress.md).

The `proto-audit` wrapper sets environment variables so the tool finds all
external sources without CLI flags. See the
[environment variable table](field-matching.md#environment-variables) in
field-matching.md for the full list.
