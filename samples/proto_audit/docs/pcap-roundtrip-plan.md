# PCAP Round-Tip Plan: pcap → IR → pcap

**Status:** Proposed (not started)
**Owner:** —
**Goal owner's words:** every protocol supported by proto-audit has `.pcap` files, and each
can do a full round trip from `.pcap` through the parser, into the intermediate form,
back out to a new `.pcap`, with the two pcaps confirmed to match.

This document is the implementation plan for that goal. It inventories what exists
today, defines the missing pieces, and phases the work with acceptance criteria.
Progress is tracked in [pcap-roundtrip-progress.md](pcap-roundtrip-progress.md).

---

## 1. The loop we are building

```
                    ┌──────────────── parse ────────────────┐
                    │                                        │
original.pcap ──────┴──▶ PacketIR ──▶ serialize ──▶ regenerated.pcap
   (per protocol,        (instance layer:      (value-driven,
    ≥1 file)              field values +         preserves framing,
                          raw layer bytes +      copies timestamps)
                          payload)
                                                         │
                              compare (byte-exact) ◀──────┘
```

Two independent parse paths feed the same `PacketIR`:

| Parser | How | Purpose |
|---|---|---|
| **P1: tshark PDML** | `tshark -T pdml` → per-layer `value=` hex | Independent oracle; today's only packet→IR path |
| **P2: native IR-driven** | slice bytes at `ProtocolDef` offsets | No external dependency; proves the IR itself parses real traffic (implements "Per-source PCAP parse", approach #7 in [validation.md](validation.md)) |

Byte-exact comparison is the acid test. The existing pipelines only ever compare
*parsed field values* (PDML), which cannot catch serializer bugs that produce
different bytes which tshark nonetheless tolerates (padding, stale length fields,
trailing payload bytes).

## 2. Current state (measured 2026-04)

### 2.1 What exists

| Capability | Status |
|---|---|
| `validate --proto P` | IR → PCAP → tshark → IR, **field-structure** compare. 333 Gold / 459 cached. |
| `pipeline --proto P --target T` | PCAP → IR → generator → re-extract → IR → PCAP → **PDML value** compare (not bytes) |
| `pcap_templates/` | 378 files, ~374 match a curated protocol name |
| PCAP corpus (Nix-fetched) | 624 files (166 PacketLife + 458 Wireshark samples), 305 dissectors, PDML pre-extracted at build time |
| OMI pcaps (Nix-fetched) | real wire captures for ITCH/PITCH/SBE/EOBI/SoupBin trading messages |
| xtcp2 pcaps (Nix-fetched) | real netlink `inet_diag` captures (per-kernel-version), parsed by `netlink.rs` |
| Serializer (`generator/pcap/serialize.rs`) | **definition-driven**: min-header only, default values, IPv4/IPv6/UDP/802.3 fixups |
| STACK_ROUTES | 468 routes / 461 distinct children, 16 link roots, 105 UpperPDU dissectors |

### 2.2 What is missing (the honest gaps)

1. **No packet-instance IR.** `ProtocolDef`/`FieldDef` are a *schema* (offsets,
   sizes, types). There is no representation of a *packet*: field values, raw
   layer bytes, payload. The tshark extractor parses PDML `value=`/`show=`
   attributes but `to_protocol_def()` **discards the values**.
2. **No value-driven serializer.** `serialize_header()` writes defaults
   (10.0.0.1, `02:00:00:00:00:01`, …), minimum fixed headers only — it cannot
   reproduce an arbitrary packet. Variable-length options/TLVs are never emitted.
3. **Templates bypass serialization entirely.** `generate_pcap()` returns the
   template file verbatim when one exists. Consequence: for the ~374
   template-backed protocols, `validate`'s "Gold" never exercises IR → wire
   serialization at all — it is a byte-copy followed by a tshark parse.
4. **`pipeline` never compares original bytes.** Step 2b *normalizes* the input
   by regenerating it from IR before comparing (`let _ = input_pcap_bytes;` —
   the original bytes are explicitly unused). The "PCAP comparison" is
   `compare_pdml_protocols()` on field values.
5. **No per-protocol pcap manifest.** Coverage is implicit: filename
   conventions in `pcap_templates/`, env-var-driven corpus dirs, `find_pcap_for_protocol()`
   exact-name lookup. Nothing answers "which protocols have pcaps?" authoritatively.
6. **193 curated protocols lack a template by name** (of 567). Some of those
   *do* have pcaps elsewhere (trading ← OMI, netlink ← xtcp2, others ← corpus),
   but no mechanism records that.

### 2.3 Template gap inventory (by family, name-matched)

| Family | Count | Pcap source available today? |
|---|---|---|
| Netlink (`NL_*`, Netlink, GenNetlink, NLAttr) | 29 | **Yes** — xtcp2 testdata pcaps |
| UE spec (`SUE-*`, `UET-*`) | 34 | No — must be synthesized from IR (no tshark dissector; native parser P2 makes this viable) |
| Trading (ITCH v5, PITCH v2, SBE MDP3, EOBI, SoupBinTCP) | 27 | **Yes** — OMI data packets |
| InfiniBand sub-headers (`IB *`) | 9 | Partially (UpperPDU routing) |
| EAP sub-types, Zigbee/Thread/Matter, LLDP variants | 15 | Corpus candidates |
| Other singles (FCOE, PROFINET, X25, ATM, SCSI, NVMe, CAN FD, LoRaWAN, …) | 79 | Corpus candidates + hand-authored templates |

Exact numbers will come from the Phase 0 manifest (name matching today is
heuristic; e.g. `IS-IS` vs `isis.pcap` do not match under `load_pcap_template`
rules).

## 3. Design

### 3.1 PacketIR — the instance layer (new)

Distinct from, and referencing, the schema layer (`ProtocolDef`):

```rust
/// One parsed pcap file.
struct PacketFile {
    link_type: u32,               // or per-interface for pcapng
    records: Vec<PacketRecord>,
}
struct PacketRecord {
    ts_sec: u32, ts_usec: u32,    // copied verbatim for byte-exact output
    incl_len: u32, orig_len: u32, // preserved verbatim
    layers: Vec<LayerInstance>,   // outermost first
    payload: Vec<u8>,             // bytes not covered by any layer
}
struct LayerInstance {
    protocol: String,             // canonical name ("IPv4")
    offset_bytes: usize,          // position in the packet
    len_bytes: usize,
    fields: Vec<FieldValue>,     // values keyed to FieldDef by (name, offset)
    raw: Vec<u8>,                 // raw slice of this layer
}
struct FieldValue {
    name: String,                 // canonical field name from the IR
    offset_bits: u32, size_bits: u32,
    raw: Vec<u8>,                 // exact wire bits for this field
    // optional interpretive views (not needed for byte-exactness)
}
```

Rules that make byte-exactness achievable:

- Every byte of the original packet is accounted for: either covered by a
  layer's `raw`/fields, or carried in `payload`. Nothing is dropped.
- Serialization writes field bytes from `FieldValue.raw` (or recomputes them
  from parsed values), copies `payload` verbatim, and reuses the original
  record header fields (timestamps, lengths).
- `ProtocolDef` is consulted for layout (offset/size/endianness of each field)
  and dispatch (which layer follows), but the *values* live only in the
  instance layer.

### 3.2 PCAP file I/O (new module `pcapfile`)

- Read/write classic pcap: both endiannesses (`a1b2c3d4` / `d4c3b2a1`), µs and
  ns (`a1b23c4d`) magic variants; preserve record headers verbatim.
- Read pcapng: preserve per-block bytes where possible; minimum: extract
  per-packet link type and record headers. Corpus contains pcapng files.
- Multi-record files: round trip every record, not just the first (templates
  already contain multi-packet captures; e.g. handshakes).
- The existing `netlink::parse_netlink_pcap` and `load_pcap_template` logic
  gets refactored onto this module.

### 3.3 Parsers (pcap → PacketIR)

**P1 — tshark PDML values** (extend `extractors/tshark.rs`):
- PDML already carries `pos`, `size`, `value` (hex) per field; today only the
  structure survives into `ProtocolDef`. Add a parallel path
  `pdml_to_packet_ir()` that keeps values and nesting, maps dissector names →
  canonical via `name_mapping`, and records byte ranges per layer.
- Sub-byte merged fields (tshark's byte-aligned PDML merging) are handled by
  keeping the merged raw bytes; the native parser P2 provides the split view.

**P2 — native IR-driven parser** (new, in `generator/pcap/` sibling `parser/`):
- Walk bytes top-down: start at DLT root, parse layer fields via
  `FieldDef` offsets/sizes/endianness, follow `dispatch_field` +
  `STACK_ROUTES`/`dispatch_table` to the next layer, stop when no route is
  known; remainder becomes `payload`.
- Handles variable length via `is_length` fields where the IR has them;
  otherwise layer length = `min_header_bits/8` and the rest is payload
  (passthrough keeps byte-exactness).
- **Cross-check mode:** run P1 and P2 on the same pcap and diff field values —
  a per-packet, value-level agreement audit of the IR against tshark. This is
  the strongest correctness signal the tool can produce, and it works for
  protocols tshark cannot dissect (UET-*, Falcon, SUNH, DSA…).

### 3.4 Serializer (PacketIR → pcap)

- **Mode `preserve` (default):** write fields from instance values, copy
  `payload`, copy record headers. Fixups (checksums/lengths) **off** — the
  values came from the wire. Target: byte-exact.
- **Mode `resynthesize` (stretch):** rebuild from parsed field *values* only
  (drop raw), recompute lengths/checksums via existing fixup helpers. This
  tests structural completeness of the IR — much harder; schedule after the
  preserve mode is green. A pass here upgrades a protocol to "IR-complete".
- Reuses `pack_field()` and the PCAP global/record header writers, extended to
  accept instance values instead of defaults.

### 3.5 Comparison & tiers

`compare_pcap(original, regenerated)`:
1. global header: link type must match; other fields normalized.
2. per record: timestamps, `incl_len`/`orig_len`, then **packet bytes**.
3. On mismatch: report first differing layer → field → bit, plus a hexdiff
   window (reuse `hex_dump`).

Result tier per (protocol, pcap):

| Tier | Meaning |
|---|---|
| **ByteExact** | packet bytes identical, all records |
| **FieldExact** | bytes differ but all IR field values + payload lengths match (framing/padding diffs only) |
| **Fail** | field values differ |
| **Passthrough** | protocol has no fields of its own (tunnel wrappers, metadata-only); round trip is a byte copy by construction |

### 3.6 Pcap manifest & coverage command

New subcommand `pcap-coverage`:

- Scans `pcap_templates/`, corpus dir (`PROTO_AUDIT_PCAP_CORPUS` +
  `corpus_summary.json`), OMI pcaps, xtcp2 pcaps, and optionally
  `--generated` (synthesized pcaps).
- Emits `pcap_manifest.json` (checked in, regenerated in CI):
  `protocol → { templates: [...], corpus: [...], omi: [...], xtcp2: [...], generated: [...] }`.
- Resolution order for round trips: hand template > corpus > OMI/xtcp2 >
  generated (matches `find_pcap_for_protocol` today, extended with aliases so
  `IS-IS`↔`isis.pcap`, `UDP-Lite`↔`udplite.pcap`, family dirs, etc. resolve).

## 4. Phased plan

Each phase lands green: tests + a runnable command/derivation. Later phases
build on earlier ones but nothing lands half-wired.

### Phase 0 — Inventory & manifest (small)

- [ ] `pcap-coverage` subcommand + `pcap_manifest.json` generation.
- [ ] Fix name-alias resolution in `find_pcap_template`/`load_pcap_template`
      (same alias table used by both).
- [ ] Authoritative gap list: how many of 567 curated protocols have zero
      pcaps across all four sources.
- **Acceptance:** `nix build .#proto-audit-pcap-coverage` → text + JSON report
  (`result/pcap-coverage.txt`). Gate: fails if any *routable* protocol has no
  pcap source at all (initially expected to fail; baseline recorded).

### Phase 1 — PacketIR + pcap file I/O (medium)

- [ ] `pcapfile` module: read/write all magic variants, pcapng read, multi-record.
- [ ] `PacketIR` types with serde JSON (`--json` everywhere, matching repo style).
- [ ] Refactor `netlink.rs` pcap parsing and template loading onto `pcapfile`.
- **Acceptance:** `roundtrip --pcap pcap_templates/dns.pcap --stage parse --json`
  prints layers, field values, payload; unit tests for every magic variant;
  byte-level read→write round trip of an unmodified file is identity
  (this alone is a real regression test for the pcap I/O layer).

### Phase 2 — P1: tshark PDML → PacketIR values (medium)

- [ ] `pdml_to_packet_ir()` in the tshark extractor (values, nesting, byte ranges).
- [ ] Dissector→canonical mapping via existing `name_mapping`.
- **Acceptance:** PacketIR for all 378 templates + corpus sample; report
  per-protocol field-value coverage (how many IR fields got a value).

### Phase 3 — P2: native IR-driven parser (medium-large)

- [ ] `parse_packet(bytes, &ProtocolDef map)` → `Vec<LayerInstance>`.
- [ ] Dispatch via `STACK_ROUTES` + `dispatch_table`; payload passthrough.
- [ ] `crosscheck --pcap F`: P1 vs P2 value agreement report.
- **Acceptance:** on the 112 Gold protocols' templates, P2 extracts ≥95% of
  the field values P1 does, with all disagreements explained (expected
  classes: tshark-only heuristic fields, merged sub-byte splits).

### Phase 4 — Value-driven serializer + `roundtrip` command (medium)

- [ ] `serialize_packet(PacketIR)` in `preserve` mode.
- [ ] `roundtrip --pcap F [--proto P]` and `roundtrip --proto all [--tier curated]`:
      pcap → PacketIR → pcap → compare; per-protocol tier assignment; results
      persisted to a roundtrip cache (mirroring `validation_cache.json`).
- [ ] Diff report: first differing layer/field/bit + hexdiff.
- **Acceptance:** baseline run over all templates; ≥80% ByteExact on first
      run (measure; the remainder become tracked work items). Unit test:
      flipping one payload byte must flip the result to FAIL (gate sanity).

### Phase 5 — Gap filling (large, incremental; tracked like pipeline-coverage.md)

- [x] Wire OMI pcaps into the manifest + roundtrip for the 27 trading
      protocols (Nix already fetches them; reuse `.omi_tshark(lua, pcap, field)`
      triples where they exist). — the 19 with captures measured via the
      5.10 decode-as payload fallback (arbitrary-port market-data carriers);
      the 8 without via 5.13 templates
- [x] Wire xtcp2 pcaps for the 29 netlink protocols (reuse
      `find_xtcp2_pcaps` + `parse_netlink_pcap`). — 6 measured from the xtcp2
      attr captures (5.10), 17 via 5.14 DLT 253 templates, the last 3 in 5.19
- [x] Synthesize pcaps for UET-*/Falcon/SUNH (no tshark dissector needed —
      P2 parses them natively; generate from UE-spec IR, freeze as checked-in
      fixtures). — all 36 byte_exact (inc 5.18; UET UDP 4793, SUE UDP 3333,
      SUNH 0x885B, Falcon-Base-Hdr port 7777 — the RoCEv2 route was never
      needed)
- [x] Author templates for the remaining singles (extend
      `helpers/gen_pcap_templates.py`), preferring corpus captures converted
      to templates where tshark already dissects them. — every ROUTABLE
      protocol has a template; 2 curated zero-pcap remain, each with a
      documented exception (NL_Diag_PragueInfo def-less, FCOE_FIP oracle
      spans) — RANAP and H225, the last two zero-pcap corpus captures,
      measured byte_exact in inc 5.20 (DLT 252 exported_pdu templates
      built from the corpus PDMLs' own field values)
- [x] Track progress in [pcap-roundtrip-progress.md](pcap-roundtrip-progress.md)
      (gap burn-down + exceptions list + history table, same style as
      [pipeline-coverage.md](pipeline-coverage.md)). — current through
      inc 5.20
- **Acceptance:** every curated protocol either (a) has ≥1 pcap passing
      ByteExact/FieldExact round trip, or (b) appears on a documented
      exceptions list with a reason (e.g. metadata-only, no wire format). —
      ✅ 562/565 ByteExact (99.5%), 0 fails; the 4 measured exceptions and 2
      zero-pcap entries each carry a triaged reason

### Phase 6 — CI gates & reports (small)

- [x] `proto-audit-pcap-roundtrip` derivation (pattern: `proto-audit-validate-all`):
      `roundtrip --proto all --tier curated --gate 80 --min-byte-exact
      (roundtrip_baseline) --no-regressions --report ...` (baseline JSON
      in-repo: `roundtrip_cache.json` + `roundtrip_baseline`).
- [x] Add roundtrip summary + manifest to `proto-audit-report`
      (informational `--gate 0 --min-byte-exact 0` re-runs; the gates stay
      in `proto-audit-pcap-roundtrip` / `proto-audit-pcap-coverage`).
- [x] Unit tests in `roundtrip_tests.rs` for the new path; docs updated
      ([validation.md](validation.md) #6–#8 get implemented marks — #5
      (generated-vs-corpus framing) stays future work —
      [roadmap.md](roadmap.md) next-steps section).
- **Acceptance:** deliberate byte-flip in a serializer makes the gate red;
      reverting makes it green.

## 5. Risks & open decisions

| Risk | Mitigation |
|---|---|
| tshark PDML merges sub-byte fields → value granularity loss | P2 native parser is the byte-exact path; P1 used only for cross-check |
| IR does not describe every byte (options, TLVs) → reserialize impossible | `preserve` mode passes unknown bytes through; `resynthesize` mode deferred and separately tiered |
| Corpus pcaps contain unrelated protocols / multiple stacks per file | Round trip is per-file, all records; manifest tags pcap→protocol via PDML probe |
| pcapng + ns-magic + big-endian variants in corpus | Phase 1 handles all four classic variants; pcapng read-only support with framing preservation |
| Templates are multi-packet with stateful dissectors (TLS handshakes) | Each record round-tripped independently; ByteExact still well-defined |
| Byte-exact may be unreachable for `resynthesize` (checksums, padding) | Explicitly a separate mode/tier; preserve mode is the gate |
| Scope creep into 8k discovered protocols | Curated tier (567) only for gates; discovered optional via `--tier` |

**Open decisions:**
1. Default parser for the shipped gate: P2 (native) recommended — no tshark
   dependency, byte-exact, exercises the IR. P1 stays as cross-check.
2. Whether FieldExact (framing-only diffs) counts as "match" for the gate, or
   is reported separately. Recommendation: separate; gate on ByteExact.
3. Where synthesized UET/Falcon fixtures live: `pcap_templates/generated/`
   (checked in) vs Nix derivation. Recommendation: checked in, for reviewability.

## 6. Non-goals (explicitly deferred)

- Structural re-serialization of variable-length options/TLVs from parsed
  values (`resynthesize` stretch goal only).
- Round-tripping through the XDP2 C parser / xdp2-rs ProtocolOps. Natural
  follow-up (the same fixtures then feed a C/Rust parser parity harness), but
  out of scope here.
- Discovered-tier (8k+) protocols; new protocol additions beyond gap-filling.
