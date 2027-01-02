# XDP2 Development Notes

## Nix

This project uses Nix flakes for all builds, tests, and development environments. Always use `nix develop`, `nix build`, or `nix run` — never install dependencies manually.

Key targets:
- `nix develop` — development shell with all tools
- `nix build .#xdp2` — production build
- `nix build .#proto-audit` — protocol audit tool (wrapped with all sources)
- `nix build .#proto-audit-report` — full cached audit report (audit, matrix, findings, list, xdp2-scan — text + JSON)
- `nix build .#proto-audit-c-check` — generate every curated protocol as a C header and compile-test with `clang -target bpf` (CI regression gate: every struct-bearing header must compile (257 of 257); the kernel-header-reference class is ratcheted at ≤ 110 failures)
- `nix build .#proto-audit-dpdk-kits` — DPDK header kits (`samples/proto_audit/upstream/dpdk/`): each hand-finished header is run through its layout checks on the host and on big-endian powerpc64 (QEMU), compared with the IR, and checked with DPDK's `devtools/checkpatches.sh`
- `nix build .#proto-audit-validate-all` — round-trip `validate --proto all --tier curated`; fails unless the non-passing protocols equal `samples/proto_audit/validation_failures` (CI regression gate)
- `nix build .#proto-audit-crosscheck-gate` — P1/P2 crosscheck acceptance gate: `crosscheck --gold-scan --gate 100` (tshark vs native IR field agreement; the ir-def-quality queue closed at 100% on the generic walk; the targeted walk — batch 14, the protocol named as decode-as target, 509 templates — is ratcheted: compared ≥ 508, coverage ≥ 99.8% — batch 15 closed its queue to QUIC Retry's two end-anchored fields)
- `nix build .#proto-audit-variant-gate` — non-template instance gate: `crosscheck --variant-scan --gate 100` (scapy rebuilds every conditional Gold template once per discriminator value; each instance crosschecked like a template, plus an instance-count floor)
- `nix build .#proto-audit-pcap-roundtrip` — pcap round-trip gate: 80% ByteExact share + count ratchet (`roundtrip_baseline`) + per-protocol no-regression vs `roundtrip_cache.json`
- `nix build .#proto-audit-scapy-crossgen` — scapy class-level cross-gen gate (ratchet `scapy_crossgen_baseline`, currently 559)
- `nix build .#proto-audit-scapy-stack` — scapy payload-chain gate: generated classes chain through `bind_layers` (ratchet `scapy_stack_baseline`, currently 115)
- `nix build .#proto-audit-scapy-build` — scapy byte-exact build gate: `bytes(pkt)` from generated defaults must equal the serializer-packed IR (ratchet `scapy_build_baseline`, currently 410)
- `nix build .#proto-audit-scapy-pkg` — scapy package gate: regenerates the committed `scapy/proto_audit/` tree (217 gap-set modules) from IR, fails on drift, smoke-tests import+build of every class
- `nix run .#proto-audit -- gen-scapy-pkg` — regenerate the importable scapy/proto_audit package (commit after IR/generator changes; the pkg gate fails on drift)
- `nix run .#proto-audit -- <subcommand>` — run proto-audit interactively
- `nix develop --command cargo test` — run Rust tests (from samples/proto_audit/)

## proto-audit

The proto-audit tool lives in `samples/proto_audit/`. It compares protocol definitions across XDP2, Linux kernel, Scapy, and tshark.

- Rust source: `samples/proto_audit/src/`
- Nix packaging: `nix/proto-audit.nix` (build), `nix/proto-audit-sources.nix` (external sources)
- The `proto-audit` flake output is a `writeShellApplication` wrapper that sets `PROTO_AUDIT_*` env vars
- The `proto-audit-bin` output is the raw Rust binary without env var defaults
- When updating Cargo dependencies, you must update `cargoHash` in `nix/proto-audit.nix` (set to `pkgs.lib.fakeHash`, build, copy the hash from the error)
