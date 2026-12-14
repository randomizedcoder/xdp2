# PCAP Round-Trip Implementation Progress

**Companion to:** [pcap-roundtrip-plan.md](pcap-roundtrip-plan.md)
**Last updated:** 2026-12-14 (created — no implementation started yet)

This is the working tracker for the pcap round-trip plan. Update it as work lands:
check off items, fill in the coverage tables, and append a row to the Progress
History on every meaningful change. Metric tables should be re-measured and
snapshotted at each milestone (commands in [How to run](#how-to-run)).

**Status legend:** ⬜ not started · 🟨 in progress · ✅ done · ⏸ deferred · 🚫 blocked

---

## Status Dashboard

| Phase | Scope | Status | Started | Completed |
|---|---|---|---|---|
| 0 | Inventory & pcap manifest | ⬜ | — | — |
| 1 | PacketIR + pcap file I/O | ⬜ | — | — |
| 2 | P1: tshark PDML → PacketIR values | ⬜ | — | — |
| 3 | P2: native IR-driven parser | ⬜ | — | — |
| 4 | Value-driven serializer + `roundtrip` command | ⬜ | — | — |
| 5 | Gap filling (templates, OMI/xtcp2 wiring, synthesis) | ⬜ | — | — |
| 6 | CI gates & reports | ⬜ | — | — |

## Baseline Metrics (pre-implementation snapshot)

Measured from the tree on 2026-12-14, before any plan work. These are the
numbers to beat.

| Metric | Value |
|---|---|
| Curated protocols | 567 |
| Validation cache entries | 459 (333 Gold / 41 Silver / 63 Bronze / 22 Unvalidated) |
| PCAP templates (`pcap_templates/`) | 378 files |
| Curated protocols matched to a template by name | ~374 |
| Curated protocols with **no** template by name | 193 |
| — of which netlink (`NL_*` etc.) | 29 (xtcp2 pcaps available) |
| — of which UE spec (`SUE-*`/`UET-*`) | 34 (must synthesize) |
| — of which trading (ITCH/PITCH/SBE/EOBI/SoupBin) | 27 (OMI pcaps available) |
| — of which InfiniBand sub-headers (`IB *`) | 9 |
| — of which EAP / Zigbee-Thread-Matter / LLDP variants | 15 |
| — other singles | 79 |
| PCAP corpus (Nix-fetched) | 624 files, 305 dissectors |
| STACK_ROUTES | 468 routes / 461 distinct children, 16 link roots, 105 UpperPDU dissectors |
| Pipeline matrix (existing, PDML-level) | 42.2% cells pass; 245 protocols at 0/8 |
| Byte-exact pcap round trips | **0** (capability does not exist yet) |

Notes:
- Template-by-name matching is heuristic (see plan §2.3); Phase 0's manifest
  replaces these approximations with authoritative numbers.
- The existing `validate` Gold tier never exercises IR→wire serialization for
  template-backed protocols (templates are copied verbatim — plan §2.2).

---

## Phase 0 — Inventory & manifest — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 0.1 | `pcap-coverage` subcommand (`--json`) | ⬜ | | |
| 0.2 | `pcap_manifest.json` generation (templates + corpus + OMI + xtcp2 + generated) | ⬜ | | |
| 0.3 | Name-alias resolution fix in `find_pcap_for_protocol` / `load_pcap_template` (e.g. `IS-IS`↔`isis.pcap`, `UDP-Lite`↔`udplite.pcap`) | ⬜ | | |
| 0.4 | Authoritative gap list: curated protocols with zero pcaps across all four sources | ⬜ | | |
| 0.5 | Nix derivation `proto-audit-pcap-coverage` (text + JSON report) | ⬜ | | |

**Acceptance:** `nix build .#proto-audit-pcap-coverage` produces the report; gate
correctly fails while routable protocols have no pcap source. — ⬜

**Resulting numbers (fill in):**

| Metric | Value |
|---|---|
| Curated protocols with ≥1 pcap (any source) | |
| Curated protocols with zero pcaps | |
| Manifest entries | |

## Phase 1 — PacketIR + pcap file I/O — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 1.1 | `pcapfile` module: read/write classic pcap (LE/BE, µs/ns magics) | ⬜ | | |
| 1.2 | pcapng read support (framing + per-packet link type preserved) | ⬜ | | |
| 1.3 | Multi-record round-trip (all records, not just first) | ⬜ | | |
| 1.4 | `PacketIR` types (`PacketFile`/`PacketRecord`/`LayerInstance`/`FieldValue`) + serde JSON | ⬜ | | |
| 1.5 | Refactor `netlink.rs` pcap parsing + template loading onto `pcapfile` | ⬜ | | |
| 1.6 | Unit tests: every magic variant; unmodified-file read→write identity | ⬜ | | |

**Acceptance:** `roundtrip --pcap pcap_templates/dns.pcap --stage parse --json`
prints layers, field values, payload. — ⬜

## Phase 2 — P1: tshark PDML → PacketIR values — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 2.1 | `pdml_to_packet_ir()` in tshark extractor (values, nesting, byte ranges) | ⬜ | | |
| 2.2 | Dissector→canonical mapping through `name_mapping` | ⬜ | | |
| 2.3 | Sub-byte merged fields: keep merged raw bytes | ⬜ | | |

**Acceptance:** PacketIR for all 378 templates + corpus sample; per-protocol
field-value coverage report. — ⬜

**Field-value coverage (fill in):** templates with PacketIR: ____ / 378;
avg IR fields with values: ____%

## Phase 3 — P2: native IR-driven parser — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 3.1 | `parse_packet(bytes, ProtocolDef map)` → `Vec<LayerInstance>` | ⬜ | | |
| 3.2 | Dispatch via `STACK_ROUTES` + `dispatch_table`; payload passthrough | ⬜ | | |
| 3.3 | `is_length` variable-length handling where IR has it | ⬜ | | |
| 3.4 | `crosscheck --pcap F` (P1 vs P2 value agreement report) | ⬜ | | |

**Acceptance:** on the Gold protocols' templates, P2 extracts ≥95% of the field
values P1 does; all disagreements explained. — ⬜

**Crosscheck results (fill in):**

| Metric | Value |
|---|---|
| Protocols crosschecked | |
| Avg P2/P1 field-value agreement | |
| Unexplained disagreements | |

## Phase 4 — Value-driven serializer + `roundtrip` command — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 4.1 | `serialize_packet(PacketIR)` in `preserve` mode (values + payload verbatim, fixups off) | ⬜ | | |
| 4.2 | `roundtrip --pcap F [--proto P]` single-file mode | ⬜ | | |
| 4.3 | `roundtrip --proto all [--tier curated]` batch mode + roundtrip cache | ⬜ | | |
| 4.4 | Tier assignment (ByteExact / FieldExact / Fail / Passthrough) | ⬜ | | |
| 4.5 | Diff report: first differing layer/field/bit + hexdiff | ⬜ | | |
| 4.6 | Sanity test: one flipped payload byte must fail the gate | ⬜ | | |

**Acceptance:** baseline over all templates; ≥80% ByteExact on first run
(measure, remainder become work items). — ⬜

**Baseline run (fill in):**

| Tier | Count |
|---|---|
| ByteExact | |
| FieldExact | |
| Fail | |
| Passthrough | |
| Error (no parse path) | |

## Phase 5 — Gap filling — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 5.1 | Wire OMI pcaps into manifest + roundtrip for 27 trading protocols | ⬜ | | |
| 5.2 | Wire xtcp2 pcaps for 29 netlink protocols | ⬜ | | |
| 5.3 | Synthesize + freeze fixtures for `UET-*`/Falcon/SUNH from UE-spec IR | ⬜ | | |
| 5.4 | Author templates for remaining singles (extend `helpers/gen_pcap_templates.py`) | ⬜ | | |
| 5.5 | Exceptions list finalized (every non-passing protocol has a reason) | ⬜ | | |

**Acceptance:** every curated protocol either passes ByteExact/FieldExact on ≥1
pcap or appears on the exceptions list. — ⬜

**Gap burn-down (fill in per milestone):**

| Date | Zero-pcap protocols | ByteExact | FieldExact | Fail | Exceptions |
|---|---|---|---|---|---|
| | | | | | |

**Exceptions list (fill in as discovered):**

| Protocol | Reason | Disposition |
|---|---|---|
| | | |

## Phase 6 — CI gates & reports — ⬜ Not started

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 6.1 | `proto-audit-pcap-roundtrip` derivation + in-repo baseline JSON | ⬜ | | |
| 6.2 | Regression gate: fail on regressions vs baseline; improvements update baseline | ⬜ | | |
| 6.3 | Roundtrip summary + manifest in `proto-audit-report` | ⬜ | | |
| 6.4 | Unit tests in `roundtrip_tests.rs` for new path | ⬜ | | |
| 6.5 | Docs updated: validation.md (#5–#8 implemented marks), roadmap.md | ⬜ | | |

**Acceptance:** deliberate byte-flip in the serializer turns the gate red;
reverting turns it green. — ⬜

---

## Open Decisions (from plan §5)

| # | Decision | Status | Resolved |
|---|---|---|---|
| 1 | Default gate parser: P2 native (recommended) vs P1 tshark | ⬜ Open | |
| 2 | FieldExact counts for the gate, or reported separately (recommend: separate; gate on ByteExact) | ⬜ Open | |
| 3 | Synthesized UET/Falcon fixtures: checked in under `pcap_templates/generated/` (recommended) vs Nix derivation | ⬜ Open | |

## Definition of Done (overall)

- [ ] Every curated protocol (567) has ≥1 pcap recorded in `pcap_manifest.json`
- [ ] Every curated protocol passes ByteExact or FieldExact on ≥1 pcap, or is on the exceptions list with a reason
- [ ] `nix build .#proto-audit-pcap-roundtrip` gate green; regression-safe via baseline
- [ ] P1/P2 crosscheck report exists for Gold-tier templates
- [ ] Docs updated (validation.md, roadmap.md, README metrics)

## Progress History

Append one row per meaningful change. Keep entries terse; link commits when available.

| Date | Phase | Change |
|---|---|---|
| 2026-12-14 | — | Plan written (`docs/pcap-roundtrip-plan.md`); this tracker created; baseline metrics recorded. No implementation yet. |

---

## How to run

Commands land with their phases; until then only the existing tooling runs.

```bash
# Phase 0 (once implemented)
nix build .#proto-audit-pcap-coverage && cat result/pcap-coverage.txt

# Phase 1–4 (once implemented)
nix run .#proto-audit -- roundtrip --pcap pcap_templates/dns.pcap --stage parse --json
nix run .#proto-audit -- roundtrip --pcap pcap_templates/tcp.pcap
nix run .#proto-audit -- roundtrip --proto all --tier curated --json
nix run .#proto-audit -- crosscheck --pcap pcap_templates/dns.pcap

# Phase 6 gate (once implemented)
nix build .#proto-audit-pcap-roundtrip

# Existing tooling (for comparison baselines)
nix run .#proto-audit -- validate --proto TCP
nix build .#proto-audit-validate-all
nix build .#proto-audit-report
```

When updating this document:
1. Tick the item's status and fill `Completed` (date).
2. Update the Status Dashboard row for the phase.
3. Re-measure affected metric tables and note deltas in Progress History.
4. Update `Last updated` at the top.
