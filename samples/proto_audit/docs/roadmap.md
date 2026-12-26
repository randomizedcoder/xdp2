# Proto-Audit Roadmap

## Context

The proto-audit tool (`samples/proto_audit/`) compares protocol header definitions
across 9 independent sources (XDP2, Linux kernel, Scapy, tshark, etherparse,
libpcap, Kaitai Struct, Suricata, OMI), normalizes them into a common IR, and generates code
for all targets.

The goal is to scale beyond **1,000 protocols** with extreme correctness, making
proto-audit the best and largest single source of packet parsing definitions —
with XDP2 as the primary beneficiary.

---

## Current State (2026-04-13)

| Metric | Count |
|--------|-------|
| Curated protocols | 428 |
| Gold (round-trip validated) | 212+ |
| Independent sources | 9 (XDP2, kernel, Scapy, tshark, etherparse, libpcap, Kaitai, Suricata, OMI) |
| XDP2 proto_defs | 238 (incl. 16 new trading leaf proto_defs) |
| OMI trading msgs curated | ~27 (ITCH v5, PITCH v2, SBE MDP3, EOBI, SoupBinTCP) |
| Overlay patches | 332 etherparse + 332 libpcap (incl. 27 trading `trading_*.patch` each) |
| Unit tests | 420 |
| PCAP templates | 62 |
| PCAP corpus | 624 files covering 305 dissectors |
| CLI commands | 22 (adds `gen-patches`) |

## Completed Phases

### Phase 0: Foundation Hardening (DONE)

- `data/auto_mappings.json` + `auto_table.rs` for data-driven name mapping
- IR extensions: `StandardRef`, `StandardBody`, `ProtocolLayer`
- ProtocolNames builder: `.rfcs()`, `.ieee()`, `.iana_registry()`
- RFC/IEEE/IANA metadata on all 206 curated protocols

### Phase 1: Automated Cross-Source Matching (DONE)

- `auto_matcher.rs` with tiered matching (exact, decode_table, long_name, abbreviation, containment)
- `scapy_dump.py --discover-all-rich` for fields_desc, bind_layers, docstrings
- `auto-match` CLI command
- `gen_auto_mappings.py` bulk generator (939 entries)
- 52 auto-mapped protocols have Scapy class mappings

### Phase 2: PCAP Corpus & tshark Extraction Scaling (DONE)

- PacketLife.net + Wireshark SampleCaptures PCAP corpus (624 files, 305 dissectors)
- PDML extraction pipeline in Nix (pre-extracted at build time)
- `corpus` command for coverage inspection
- Batch-generated 206 libpcap overlay patches from corpus PDML
- `generate-libpcap-patches` command for automated patch generation

### Phase 3: Quality Assurance Framework (DONE)

- Gold/Silver/Bronze/Unvalidated validation tiers
- Validation cache persistence
- `validate --proto all` for batch round-trip testing
- Regression testing Nix derivation (`proto-audit-validate-all`)
- Protocol prioritization engine (`prioritize`)
- 6-source coverage matrix with gap analysis (`coverage`)

### Phase 4: RFC/IANA Standards Integration (DONE)

- IANA registry fetching in Nix
- `parse_iana.py` + `extractors/iana.rs` for dispatch table validation
- `standards` command with per-protocol and summary views

### Phase 5: Scale to 1,000+ & XDP2 Code Generation (DONE)

- Batch C code generation (`generate-all --target c`)
- Synthetic struct generation for protocols without kernel structs
- 217 decode table entries (up from 12)
- 8,358 protocols tracked
- `search` command across all protocols

### Phase 6: 7th Source — Kaitai Struct (DONE)

- Added Kaitai Struct as independent protocol source
- `kaitai_id` field on `DiscoveredProtocol`
- ~20 protocols gain truly independent 7th source

### Phase 7: 8th Source — Suricata (DONE)

- Added Suricata as 8th independent source
- Rust app-layer parser extraction via regex
- ~15 protocols with struct-level field extraction
- 48 PCAP templates for round-trip validation
- 390 unit tests

### Phase 9: OMI as 9th Source + Trading Protocol Expansion (DONE)

- **OMI extractor**: `src/extractors/omi.rs` consumes Open Markets Initiative
  c-structs and Wireshark Lua dissectors for exchange trading feeds. 9th
  independent proto-audit source.
- **Per-message tshark extraction**: `extract_field_as_proto` in
  `src/extractors/tshark.rs` pulls only the leaf message fields when an
  `.omi_tshark(lua, pcap, field)` triple is wired in the name table.
- **Workstream 1 — OMI tshark coverage**: 3 EOBI v3 entries (OrderAdd,
  SnapshotOrder, Heartbeat) with full c-struct + Lua + PCAP triangle and
  per-entry roundtrip tests.
- **Workstream 2 — IR → upstream patches**: New `gen-patches --target
  <libpcap|etherparse> --source omi` subcommand. Produced 27 libpcap + 27
  etherparse `trading_*.patch` files from OMI IR.
- **Workstream 3 — XDP2 trading parse-nodes**: 16 leaf proto_defs under
  `src/include/xdp2/proto_defs/trading/` (ITCH v5 + PITCH v2). xdp2
  extractor prefers curated `.xdp2()` var lookup over fuzzy matching.
- Phase A (leaf proto_defs with `min_len`) complete; Phase B (char-based
  dispatch DSL) and Phase C (OMI c-structs as XDP2 field layouts) deferred.

### Phase 8: Curated Integration & Verification Expansion (DONE)

- **Kaitai & Suricata curated**: Added `kaitai_id`/`kaitai_file` and `suricata_module`/`suricata_struct` fields to `ProtocolNames`, populated 12 Kaitai + 20 Suricata curated mappings
- **Cross-generator round-trip**: `crossgen` command generates code (C, Rust, Scapy) → re-extracts → compares to original IR. 9 cross-generator tests.
- **Corpus cross-parsing**: `corpus-parse` command parses same PCAP through tshark + Scapy, compares field values with hex/int normalization
- **PCAP template expansion**: 48 → 62 templates (added LLDP, CDP, STP, EAPOL, EAP, CoAP, HSRP, PTP, TFTP, Syslog, NBNS, MGCP, OpenFlow, BFD)
- **Gold promotion**: 85 → 112 Gold protocols
- **Value-level comparator**: `compare_field_values()` in comparator.rs
- **scapy_dump.py extensions**: `--dissect-pcap` and `--extra` modes
- 400 unit tests

---

## Next Steps

### Done: PCAP Round-Trip Validation (Phase 5/6 of the [round-trip plan](pcap-roundtrip-plan.md))

Corpus round-trip, per-source pcap parse, and multi-parse validation
approaches ([validation.md](validation.md) #5–#8) are implemented: 565
protocols measured, **562 ByteExact (99.5%)**, 3 passthrough, 0 fails
(Phase 5 gap filling closed 2026-12-26: 179 → 562 across increments
1–20), 80% share gate + count ratchet (`roundtrip_baseline` = 562) +
per-protocol no-regression gate wired into `nix build
.#proto-audit-pcap-roundtrip`, and approach #5 (generated-vs-corpus
framing comparison via `proto-audit framing`) measures structural validity
against real captures (246 protocols with corpus captures, 196 exact).
The remaining passthrough set is 3 items, each with a documented reason
(CAN_J1939 framing, SCSI generic-target, SDP text); the historical hard
blockers (arbitrary-port trading protocols, netlink-attr layers, the
UET/Falcon cluster) all closed in increments 5.10–5.19.

### Done: Dissector framework for the no-stock-dissector backlog — 460/460

39 of the 460 curated protocols had no stock Wireshark 4.6 dissector
(verified against the wireshark source tree), so validate-all could
never reach Gold for them. All 39 are now covered by our own Lua
dissectors — loaded into every tshark invocation via
`PROTO_AUDIT_LUA_DIR` — with the specification texts saved under
`specs/`. The SRP (10), SSP/SAS/ATA (8), port-table trio
GUE/NATS/NETCONF (3), Falcon (9), DSA/EDSA (2), the application family
Phonet, AIS, ACME, EST, RMON (5), and the final pair HTTP3 (namespaced
`http3.frames` — a same-name Lua Proto collides with the stock
dissector) and OPC_DA (license-blocked spec, modeled as the C706 §12.5.1
DCE RPC bind preamble) are all done; see
[Protocol Dissectors](dissectors.md) and `specs/INDEX.md`.
validate-all now reports 460 pass / 0 fail / 0 error.

### Near-Term: Continue Gold Promotion (112 → 150+)

112 protocols are Gold-validated. The main blockers for the remaining ~90 routable protocols:

1. **Fix NO_DISSECT protocols**: tshark can't dissect the generated PCAP because it needs proper encapsulation context (e.g., PCAP templates, pre-negotiation state). Solutions:
   - Generate more PCAP templates with protocol-specific link types
   - Use corpus PCAPs as templates where available
   - Add protocol-specific fixups for complex encapsulations

2. **Fix FAIL protocols**: Round-trip comparison fails due to field split tolerance issues. Solutions:
   - Extend split-aware comparison for remaining edge cases
   - Handle tshark's byte-aligned PDML rounding

### Near-Term: Bronze → Silver Promotion

27 Bronze protocols have only single-source extraction. Paths to Silver:

1. **Kaitai field extraction**: Wire up Kaitai Struct field extraction to produce ProtocolDefs. ~20 protocols gain a 2nd independent source.

2. **Scapy version gaps**: ~22 curated protocols have Scapy class names in table.rs that don't exist in the current Scapy version. Track Scapy releases and update.

3. **Suricata field extraction improvement**: Enhance Suricata parser to extract more field-level detail from app-layer parsers.

### Medium-Term: Coverage Expansion

1. **Curated protocol expansion**: Add 50-100 more curated protocols from the discovered tier (8,152 discovered protocols, many with tshark + Scapy coverage).

2. **Corpus expansion**: Add more PCAP sources (Netresec, Wireshark test captures, self-generated) to increase tshark extraction coverage.

3. **Cross-generator coverage**: Expand `crossgen` to cover all 206 curated protocols across all generator targets.

### Long-Term: CI & Maintenance

1. **CI pipeline**: Nix-based CI that rebuilds registries, runs regression tests, generates coverage reports on every commit.

2. **Source version tracking**: Automated updates when upstream sources (kernel, Scapy, tshark, etherparse) release new versions.

3. **Replace patches with code generation**: Generate overlay patches from IR rather than maintaining them by hand (Phase 5.4 from original roadmap).
