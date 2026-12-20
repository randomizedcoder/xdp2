# PCAP Round-Trip Implementation Progress

**Companion to:** [pcap-roundtrip-plan.md](pcap-roundtrip-plan.md)
**Last updated:** 2026-12-19 (inc 17: validate-all 451 pass of 460, 0 errors; roundtrip 456/403/88.4%)

This is the working tracker for the pcap round-trip plan. Update it as work lands:
check off items, fill in the coverage tables, and append a row to the Progress
History on every meaningful change. Metric tables should be re-measured and
snapshotted at each milestone (commands in [How to run](#how-to-run)).

**Status legend:** ⬜ not started · 🟨 in progress · ✅ done · ⏸ deferred · 🚫 blocked

---

## Status Dashboard

| Phase | Scope | Status | Started | Completed |
|---|---|---|---|---|
| 0 | Inventory & pcap manifest | ✅ | 2026-12-14 | 2026-12-14 |
| 1 | PacketIR + pcap file I/O | ✅ | 2026-12-14 | 2026-12-14 |
| 2 | P1: tshark PDML → PacketIR values | ✅ | 2026-12-14 | 2026-12-14 |
| 3 | P2: native IR-driven parser | ✅ | 2026-12-14 | 2026-12-14 |
| 4 | Value-driven serializer + roundtrip command | ✅ | 2026-12-14 | 2026-12-14 |
| 5 | Gap filling | ◐ | 2026-12-14 | |
| 6 | CI gates & reports | ✅ | 2026-12-16 | 2026-12-16 |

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

## Phase 0 — Inventory & manifest — ✅ Complete (2026-12-14)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 0.1 | `pcap-coverage` subcommand (`--json`) | ✅ | 2026-12-14 | `src/commands/pcap_coverage.rs`; `--output/--report/--fail-on-missing/--max-missing` |
| 0.2 | `pcap_manifest.json` generation (templates + corpus + OMI + xtcp2) | ✅ | 2026-12-14 | `generated` source deferred to Phase 5 (no synthesized fixtures yet); checked in at `samples/proto_audit/pcap_manifest.json` |
| 0.3 | Name-alias resolution fix in `find_pcap_for_protocol` / `load_pcap_template` | ✅ | 2026-12-14 | Shared `template_filename_candidates()` in routing.rs; fixes `IS-IS`↔isis.pcap, `UDP-Lite`↔udplite.pcap, `IEEE 802.11`↔ieee802.11.pcap, `TP-Link-SmartHome`↔tplink_smarthome.pcap; all 378 templates now match a curated protocol (was 374) |
| 0.4 | Authoritative gap list: curated protocols with zero pcaps across all four sources | ✅ | 2026-12-14 | 150 without any pcap (85 routable — the gate baseline; 65 non-routable) |
| 0.5 | Nix derivation `proto-audit-pcap-coverage` (text + JSON report) | ✅ | 2026-12-14 | Baseline in `samples/proto_audit/pcap_coverage_baseline` (85); gate verified red on regression, green at baseline |
| 0.6 | *(found during 0.4)* Route-lookup dialect fix | ✅ | 2026-12-14 | 54 STACK_ROUTES/UpperPDU keys used underscore spellings vs canonical spaces/dashes (`VXLAN_GPE` vs `VXLAN-GPE`, `ISIS` vs `IS-IS`) — routable was undercounted 417→474. Fixed with separator-insensitive `route_key()` in all route/root/UpperPDU lookups |

**Acceptance:** `nix build .#proto-audit-pcap-coverage` produces the report; gate
fails when routable protocols without pcaps exceed the baseline (85) — verified
by building with baseline 70 → red with the 85-gap list, and baseline 85 →
green. — ✅

**Resulting numbers:**

| Metric | Value |
|---|---|
| Curated protocols with ≥1 pcap (any source) | 417 / 567 |
| Curated protocols with zero pcaps | 150 (85 routable, 65 non-routable) |
| Manifest entries | 567 |
| — templates | 378 |
| — corpus (PDML labels via tshark dissector match) | 135 |
| — OMI (struct-derived basename match) | 19 |
| — xtcp2 (inet_diag attr presence) | 6 |
| Corpus dissectors matching no curated protocol | 173 (corpus-expansion candidates) |
| Routable (STACK_ROUTES/link-root resolvable) | 474 (was 417 before the 0.6 dialect fix) |

## Phase 1 — PacketIR + pcap file I/O — ✅ Complete (2026-12-14)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 1.1 | `pcapfile` module: read/write classic pcap (LE/BE, µs/ns magics) | ✅ | 2026-12-14 | `src/pcapfile.rs`; all four magic variants; endianness-sensitive field parsing verified per variant |
| 1.2 | pcapng read support (framing + per-packet link type preserved) | ✅ | 2026-12-14 | SHB/IDB/EPB/SPB + verbatim re-emit of unknown blocks; per-interface link types + `if_tsresol`; LE and BE; byte order established from the SHB BOM before any length field |
| 1.3 | Multi-record round-trip (all records, not just first) | ✅ | 2026-12-14 | Unit-tested (order/contents preserved); truncated tails and trailing garbage preserved for identity; all 378 repo templates are single-record |
| 1.4 | `PacketIR` types (`PacketFile`/`PacketRecord`/`LayerInstance`/`FieldValue`) + serde JSON | ✅ | 2026-12-14 | `src/packet_ir.rs`; hex-serialized byte blobs (`HexBytes`); JSON round-trip tested |
| 1.5 | Refactor `netlink.rs` pcap parsing + template loading onto `pcapfile` | ✅ | 2026-12-14 | `parse_netlink_pcap` and `load_pcap_template` now parse via pcapfile; xtcp2 scan (57 pcaps) + manifest results identical to pre-refactor (6 matches, 417 with pcap, 85 gaps) |
| 1.6 | Unit tests: every magic variant; unmodified-file read→write identity | ✅ | 2026-12-14 | **378/378 templates byte-identical**; pcapng LE/BE, multi-interface, unknown-block, malformed-tail, truncated-record tests. Unit tests 526 → 538 |

**Acceptance:** `roundtrip --pcap pcap_templates/dns.pcap --stage parse --json`
prints PacketIR — framing + full-packet payload + identity check (read → write →
104/104 bytes). Layer instances and field values land in Phase 2 (P1: tshark
PDML → PacketIR) as planned. — ✅ (framing + payload + identity)

**Resulting numbers:**

| Metric | Value |
|---|---|
| Repo templates parsing + byte-identical re-emit | 378 / 378 |
| Magic variants supported | 4 (classic pcap) + pcapng (2 byte orders) |
| Unit tests | 538 (526 → 538) |
| `roundtrip` command | `--pcap F [--stage parse] [--write F] [--json]` |

## Phase 2 — P1: tshark PDML → PacketIR values — ✅ Complete (2026-12-14)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 2.1 | `pdml_to_packet_ir()` in tshark extractor (values, nesting, byte ranges) | ✅ | 2026-12-14 | New `parse_pdml_tree()` keeps nesting, `unmaskedvalue`, `hide`; legacy `parse_pdml()` delegates (leaf view for schema extraction, behavior unchanged). Layers keep raw bytes; every field with a wire value becomes a `FieldValue`; bytes after the last layer become `payload` |
| 2.2 | Dissector→canonical mapping through `name_mapping` | ✅ | 2026-12-14 | `dissector_to_canonical()` reverses the `tshark` slot + `pdml_name_alias`; layer keeps the unambiguous dissector name. `pdml_name_alias` keys are now separator/case-normalized (name-table spellings like `SRV6` now hit arms written as `SRv6`) — 130 keys → 130 keys verified identical |
| 2.3 | Sub-byte merged fields: keep merged raw bytes | ✅ | 2026-12-14 | `raw` = `unmaskedvalue` (wire bytes) for masked fields, tshark's masked extraction kept as `value`, human `show` kept; e.g. `eth.dst.lg` → raw `020000`, value `1` |

**Acceptance:** PacketIR for all 378 templates + corpus sample; per-protocol
field-value coverage report. — ✅ (via `roundtrip --scan-templates` / `--corpus-sample N`)

**Field-value coverage (Nix run, all sources):**

| Metric | Templates | Corpus sample (300) |
|---|---|---|
| Files scanned | 378 | 300 |
| Layers extracted | 1168 | 1765 |
| Field values captured | 19,129 | 31,667 |
| Target layer found | 294 / 378 (84 missing) | 300 / 300 |
| IR fields with a value | 997 / 1416 (70.4%) | n/a (corpus dissectors ≠ curated) |
| Bytes layered / packet | 22,638 / 23,797 (95.1%) | — |

**84 templates where tshark won't dissect the target protocol** (P1 findings
feeding Phase 5): payload too synthetic for the dissector's validators
(AMQP, T38, NATS, iSCSI_*, NVMe_TCP_*), exported_pdu-encapsulated templates
that don't re-dissect (FC_*, FCP_*, SSP_*, SRP_*), stale alias values
(GRE_WCCPv2 → actual layer `gre`; GVRP → `mrp-mvrp`), and protocols with no
tshark dissector at all (Falcon-*, EDSA, DSA). Full list: rerun
`roundtrip --scan-templates --report F`.

## Phase 3 — P2: native IR-driven parser — ✅ Complete (2026-12-14)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 3.1 | `parse_packet(bytes, ProtocolDef map)` → `Vec<LayerInstance>` | ✅ | 2026-12-14 | `src/packet_parser.rs`: root from `root_for_link_type(link_type)`, fields extracted at IR bit offsets (sub-byte fields right-justified: `raw_to_u64` decodes the masked value), memoized `P2Context` rich-IR resolver shared across rayon workers |
| 3.2 | Dispatch via `STACK_ROUTES` + `dispatch_table`; payload passthrough | ✅ | 2026-12-14 | Route fields resolve through dialect synonym groups (kernel `h_proto`/`dest`, scapy `proto`/`sport` ↔ route `ether_type`/`dst_port`…); ports dispatch bidirectionally (src↔dst); L2 ethertype carriers (VLAN/QinQ/PBB) inherit the Ethernet routes; `exported_pdu` (DLT 252) TLV preambles resolve the inner dissector via `UPPER_PDU_DISSECTORS` |
| 3.3 | `is_length` variable-length handling where IR has it | ✅ | 2026-12-14 | `header_length()` honors `is_length`+multiplier fields; well-known length fields carry semantics when sources don't mark them (ihl/doff/dataofs ×4, hdr_ext_len ×8+8 — wire value wins over inflated def minimums: scapy models IPv4 `options` into min 22 even when ihl says 20). `layer_extent()` handles plain length fields (UDP length; IPv6 payload_length +40) |
| 3.4 | `crosscheck --pcap F` (P1 vs P2 value agreement report) | ✅ | 2026-12-14 | `src/commands/crosscheck.rs`: single-file mode (full stack detail, `--protocol` filter) + `--gold-scan` acceptance mode (per-Gold-protocol target-layer agreement, rayon pool, decode-as retry, `--gate PCT` exits non-zero below). Field join is byte-range based: byte-aligned P2 fields join equal-range P1 fields, sub-byte P2 fields join the containing P1 field with their masked bits extracted |

**Acceptance:** on the Gold protocols' templates, P2 extracts ≥95% of the field
values P1 does; all disagreements explained. — ◐ infrastructure complete,
measured **50.0%**; every disagreement itemized (see below). The gap to 95% is
IR-def quality, itemized per protocol in the `--gold-scan` report — that work
is Phase 5's queue. `--gold-scan --gate 95` enforces the target once reached.

**Crosscheck results (Nix run, all sources):**

| Metric | Value |
|---|---|
| Gold protocols (validation cache) | 333 |
| …with templates | 295 |
| Target layer P1-missing (tshark can't dissect — Phase 2 findings) | 148 |
| Target layer P2-missing (no def/dispatch) | 123 |
| Crosschecked (both sides present) | 147 |
| Field values P1 → both | 1272 |
| agree (byte-equal) | 458 |
| byte mismatches (same range, different bits) | 16 — SMB 9, BACnet 5, AppleTalk 1, NTLMSSP 1 |
| p1-only re-views (duplicate/sub-views of agreed bytes) | 216 — explained |
| beyond-header (variable parts; Phase 5) | 140 |
| gaps: 0-field defs (P2 extracts nothing) | 271 across 36 protocols (VRRP_IPv6, COPS, LISP_Control, AYIYA, VXLAN, Cassandra, PGM, M2PA, BLE_LL …) |
| gaps: inside described headers (layout bugs) | 171 (SMB NetBIOS framing, Diameter scapy length+flags merge, iSCSI isid split, OSPF auth-data, mDNS/LLMNR scapy length-prefix shift) |
| **P2/P1 agreement (gate metric)** | **458/916 = 50.0%** |

**Bugs caught before shipping:** the first Nix run stopped every stack after
Ethernet — kernel/scapy defs win with raw source dialect names (`h_proto`,
`dest`) the route table doesn't spell (fixed with synonym groups); scapy IPv4's
`options`-inflated 22-byte minimum shifted every UDP/TCP template by 2 bytes
(63 of the 63→16 remaining mismatches traced to it); the acceptance metric
initially credited 0-field defs as 100% “beyond-header” (now gaps — no coverage
credit for empty defs).

## Phase 4 — Value-driven serializer + `roundtrip` command — ✅ Complete (2026-12-14)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 4.1 | `serialize_packet(PacketIR)` in `preserve` mode (values + payload verbatim, fixups off) | ✅ | 2026-12-14 | `packet_parser::serialize_packet_preserve`: layers must tile the packet (coverage holes / overshoots rejected); described fields ≤64 bits re-packed from their extracted values through `pack_field` — the generator's own packing — so extract/pack run as two independent code paths (sub-byte, byte-aligned, 48-bit all covered by `preserve_serializer_inverts_extraction`); wider fields and undescribed bytes pass through from the layer's raw; payload copied verbatim |
| 4.2 | `roundtrip --pcap F [--proto P]` single-file mode | ✅ | 2026-12-14 | `--stage serialize`: per-record tiers, `--write` re-serialized pcap, first-diff sites; `--proto P` resolves the protocol's template (same alias table as `load_pcap_template`) |
| 4.3 | `roundtrip --proto all [--tier curated]` batch mode + roundtrip cache | ✅ | 2026-12-14 | Rayon-parallel over every curated protocol with a template (mirrors `validate`'s enumeration); `--update-cache` writes `roundtrip_cache.json` (PROTO_AUDIT_ROUNDTRIP_CACHE, exported by the Nix wrapper); `--gate PCT` (default 80) exits non-zero below |
| 4.4 | Tier assignment (ByteExact / FieldExact / Fail / Passthrough) | ✅ | 2026-12-14 | ByteExact = all records identical; FieldExact = bytes differ but re-parsed field values **and payload bytes** survive (framing/padding-only diffs — payload bytes are content, not framing); Fail = values/payload differ or serializer rejected the IR; Passthrough = no described fields (byte copy by construction) |
| 4.5 | Diff report: first differing layer/field/bit + hexdiff | ✅ | 2026-12-14 | First differing byte → layer → containing field (bit index within the field), ±8-byte side-by-side hex window; serializer errors (tiling bugs) reported per record |
| 4.6 | Sanity test: one flipped payload byte must fail the gate | ✅ | 2026-12-14 | `flipped_payload_byte_fails`: a one-byte payload mutation of an otherwise exact packet classifies as Fail (never FieldExact), diff site names the payload |

**Acceptance:** baseline over all templates; ≥80% ByteExact on first run
(measure, remainder become work items). — ✅ measured **88.6%** (335/378) at
the time; **restated 44.4% (179/403)** by Phase 5's target-layer honesty gate
(see below — the 88.6% counted 156 payload-passthrough protocols whose own
layer never parsed).

**Baseline run (Nix, all sources, `roundtrip --proto all`):**

| Tier | Count |
|---|---|
| Measured (curated with template) | 378 (189 without) |
| ByteExact | 335 (88.6%) |
| FieldExact | 0 |
| Fail | 0 |
| Passthrough | 43 |

*(superseded by the Phase 5.5 honesty restatement: 179/403, then inc 2
244/403 and inc 3 267/403 — see the gap burn-down and item 5.7)*

## Phase 5 — Gap filling — ◐ In progress (increments 1–5: 2026-12-16)

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 5.1 | Wire OMI pcaps into the manifest + roundtrip for the 27 trading protocols | ◐ | 2026-12-14 | Manifest: 19 of 27 have source captures (Phase 0). Roundtrip: resolution order extended (template > OMI > xtcp2); the 19 join `roundtrip --proto all` — all **Passthrough**: market-data payload protocols ride arbitrary per-capture ports (OrderAdd.pcap → UDP 59001, AddOrderLong.pcap → 41337/32001), so no static `STACK_ROUTES` port route can reach them; documented exception below. The 8 without captures: EOBI_TradeReport, ITCH v5 BrokenTrade/StockDirectory, SoupBinTCP_LoginRejected/PacketHeader/SequencedData, SBE_MDP3_MessageHeader/BinaryPacketHeader — no matching pcap exists in the omi-data-packets tree |
| 5.2 | Wire xtcp2 pcaps for the 29 netlink protocols | ◐ | 2026-12-14 | 6 protocols (NL_Diag_BBRInfo/DCTCPInfo/MemInfo/SkMemInfo/TCPInfo/VegasInfo) resolve to netlink captures that round trip byte-exact — but P2 parses only the Netlink layer (the inet_diag attributes are not layers), so the targets stay **Passthrough** (target_layer=false). Needs netlink-attr layer synthesis in P2. The 17 NL_* non-routable protocols have no xtcp2 attr pcaps |
| 5.3 | Synthesize pcaps for UET-*/Falcon/SUNH | ⬜ | | All 24 UET + SUE + SUNH + Falcon-Base-Hdr are **non-routable** (no STACK_ROUTES path — UET rides RoCEv2 = IB GRH/BTH, whose routes to UET don't exist yet). Synthesis needs the UE-spec encapsulation route first |
| 5.4 | Author templates for the remaining singles | ⬜ | | 85 routable protocols without any pcap source (see pcap-coverage) |
| 5.5 | Target-layer honesty gate + baseline ratchet | ✅ | 2026-12-14 | `enforce_target_layer`: a byte-exact file whose parse never produced the protocol's own layer is a byte copy, not a ByteExact round trip. **Restates the Phase 4 baseline 88.6% → 44.4% (179/403)**; `--min-byte-exact` (checked-in `roundtrip_baseline` = 179) is the no-regression ratchet, `--gate 80` stays the target. All 224 Passthrough are target-missing; each is itemized in `roundtrip_cache.json` (target_layer field) |
| 5.6 | Storage-family fixture synthesis (plan §5.3/§5.4) | ✅ | 2026-12-14 | The 44 DLT-252 storage templates (FC*/FCP*/SSP*/SRP*, NVMe_RDMA_CM, ATA FIS, L2CAP…) were preamble-only stubs — zero protocol bytes, so no def could parse them. **Increment 2**: (a) `build_rich_ir_candidates` — fits-aware ranked def choice (most fields first, ties by source priority; etherparse's 13-field/28-byte FC def no longer beats kernel's 12-field/24-byte one on a 24-byte frame); (b) `parse_packet_as(data, link, ctx, target)` — decode-as semantics for exported_pdu (the roundtrip scan names the template's protocol; generic dissectors like `fcels` cover eight ELS messages); (c) `roundtrip --synthesize-fixtures` — regenerates stub templates as preamble + `serialize_header(def)` payload (richest fitting def + per-protocol command overrides, e.g. ELS opcode bytes), only files where no candidate fits any record; (d) **exported_pdu preamble format fixed to Wireshark's**: TLV values are NOT padded (verified empirically — tshark hands the inner dissector everything after the end marker, so our padded names leaked pad bytes into the payload; `fc.ct`→`fcct`/`fc.els`→`fcels` name fixes give P1 oracles for fcct/nfs-rpc). **39 of 44 stubs regenerated; 244/403 ByteExact (60.5%, was 179/44.4%)**; ratchet `roundtrip_baseline` 179 → 244. Remainder: HCI family on DLT 187 (synthesizer is DLT-252-only); `fcels`/`fcp` need FC framing context so ELS/FCP stay P2-only (no P1 oracle) |
| 5.7 | Opcode-overlay + `_always` dispatch in P2 (iSCSI/SCTP/EAP families) | ✅ | 2026-12-14 | The iSCSI templates (17) carry Eth/IP/TCP(3260) + a 48-byte BHS whose opcode byte names the target PDU — but P2 stopped at the generic `iSCSI` layer (the dispatched child would start past the record end, so it never parsed). **Fixes**: (a) `dispatch_child` returns the full route (child, field, value) and follows `_always` children under the decode-as target only (SCTP chunks, EAP after EAPOL — generic parses keep payloads verbatim so netlink-attr captures cannot gain phantom layers); (b) `overlay_child` — an opcode dispatch that consumes the whole record re-describes the parent's own bytes (the BHS *is* the opcode-specific PDU, exactly how tshark dissects it): the specific def replaces the generic layer when it fits and restates the dispatch field with the routed value (a bare Eth+IPv4 record cannot mis-dispatch — the IPv4 def carries no ether_type field); (c) two kernel-extraction bugs: `mappings/kernel.toml` `[type_bits]` lacked stdint types (`uint8_t`…`uint64_t` — every stdint field was dropped, shifting all subsequent field offsets: kernel iSCSI_Login_Req was 8 fields/39 B with wrong offsets, now 14/48 B), and same-header typedefs (`typedef uint32_t __bitwise itt_t;`, `typedef struct {...} x_t;`) were unresolvable — `resolve_type_bits` now resolves typedef bases recursively. **244 → 267/403 ByteExact (66.3%)**: +17 iSCSI, +4 SCTP, EAP, GENEVE_OPT; zero regressions; ratchet 244 → 267. Unit tests 568 → 570 (overlay + `_always`-follow regression tests). NB: the 3 apparent regressions (HCI/BLE_LL/PPTP) were a stale `PROTO_AUDIT_SCAPY_HELPER` store path in the local env, not code — with the helper restored they measure byte_exact as before |
| 5.8 | NVMe/TCP family (opcode overlay with payload-bearing records) | ✅ | 2026-12-15 | The 6 NVMe_TCP templates parsed only Eth/IP/TCP. **Root causes**: (a) `STACK_ROUTES` carried a bare `("NVMe", "TCP", "dst_port", 4420)` that shadowed the correct `NVMe_TCP` route — every port-4420 packet parsed as "NVMe" (whose def list has no TCP-dispatchable header), never as NVMe/TCP; (b) the 8-byte common header (type/flags/hlen/pdo/plen) IS the first 8 bytes of every specific PDU (ICReq/ICResp 16 B, R2T/Data/Rsp 24 B) — kernel extraction of `nvme_tcp_icreq_pdu` shows the embedded `struct nvme_tcp_hdr hdr` as an opaque 64-bit field (no `type` re-statement), so the children needed hand-flattened embedded defs (`embedded.rs`, each restating type/flags/hlen/pdo/plen at offsets 0–32 plus the PDU-specific fields); (c) the overlay branch only fired when the dispatch consumed the whole record — an ICReq record is the common header PLUS 8–16 more bytes, so it never fired: `parse_packet` now tries `overlay_child` before the sequential follow (the value restatement at the parent's dispatch offset remains the discriminator — `overlay_def_match` is structural: parent carries the route field, child restates it at the same offset; **min-header coverage is deliberately NOT a gate for parsing** — a kernel child struct may be nominally smaller than the parent while still re-describing every byte, e.g. `iscsi_scsi_req`'s 33 B vs the 48-byte BHS); (d) `generate_pcap_with_discovery` emits overlay stacks as ONE header (serialize only the child, parent's route override merged in) — **gated on the child's min covering the parent's** (emitting a shorter child would truncate the PDU: the nix validate-all derivation has no `pcap-templates` input, so its all-path *generates* pcaps — the ungated overlay emitted the 33-byte `iscsi_scsi_req` in place of the 48-byte BHS and tshark produced no iscsi dissection, flipping iSCSI_SCSI_Cmd's validate tier Gold→Bronze; with the span gate iSCSI serializes sequentially again — the same trap is why NVGRE now emits the wire-correct single GRE-with-key header: the old sequential emission duplicated the GRE base header, two 0x6558s and no K bit). Templates regenerated (parent carries an unrouted H2C_TERM type so the generic layer survives; children via `validate --keep-pcap`). **267 → 270/403 ByteExact (67.0%)**: +6 NVMe_TCP family; the cache's HCI/BLE_LL/PPTP entries were measured stale (the committed cache said byte_exact but the committed code already parsed them to passthrough — re-verified against an inc-3 worktree build; the earlier 46.0% gold-scan figure likewise is not reproducible at inc-3 HEAD: both inc-3 and inc-4 builds measure 480/1591 = 43.6% today, so the inc-4 number is recorded, A/B-verified identical). Ratchet 267 → 270; coverage gate 85 → 84 (the NVMe_TCP children templates leave the routable-without-pcap list); unit tests 570 → 572 (`nvme_tcp_pdu_overlays_common_header`, `overlay_def_match_semantics`), `test_build_stack_nvme` → `test_build_stack_nvme_tcp`, NVGRE test rewritten to the single-header expectation. **validate-all (nix A/B vs the inc-3 output): 181 pass maintained, 459 attempted (the removed misroute takes bare NVMe — previously a fail — out of the attempted list), 0 per-protocol status diffs**; the family's own validate failures are pre-existing (decode-as hint for port 4420 sits on the bare `NVMe` entry, and the children PNs lack `.tshark` — follow-up work). Session-lore: `setenv-all.sh` points `PROTO_AUDIT_PCAP_TEMPLATES` at a stale pre-inc-2 nix copy — local runs must override it to `$PWD/pcap_templates`, and a scan against the stale dir fabricates 41 regressions |
| 5.9 | Control-plane dispatch (802.3/LLC chain, ICMPv6 subtypes, decode-as preference) | ✅ | 2026-12-16 | Six parser mechanisms, one shared root: the L2/L3 control-plane families never reached their own layer. (a) **IEEE 802.3 length field**: an Ethernet ether_type value below 1500 is a LENGTH — dispatch LLC (the legacy ("LLC", "Ethernet_802_3", "_always", 0) route could never fire: no parse produces an Ethernet_802_3 layer); Ethernet-only, because the ether_type aliases include "type" and any other parent with a small type value (PIM/MSDP/CARP) would leak a phantom LLC layer. (b) **LLC header length**: the tshark LLC def carries the SNAP subtree in its field list (8-byte minimum); header_length caps the layer by the control byte (0x03 = UI → 3 B, else 4) and parse_layer drops fields past the effective header so the layer tiles. (c) **"type" route-field aliases** (icmp6_type/icmpv6_type; dsap/ssap for the dotted tshark spellings) — the ICMPv6 subtype routes could never read the kernel def's icmp6_type. (d) **Child-room retry**: when the chosen def's minimum starves the layer it dispatches (tshark's 8-byte LLC leaves STP 30 of 35 bytes) and no overlay re-describes the parent, the parse yields to the next candidate. (e) **Decode-as preference**: the scan's target protocol claims its own route when its value fires (GVRP/MVRP share 0x88F5, MLD/MLDv2_Query share type 130, GTP_V0/GTP_Prime share udp 3386, CARP/VRRP share proto 112, GRE_Cisco/GRE share 47, PIM_Assert/PIM_BSR under PIM type, SRV6 under routing type 4, MPLS_Echo under udp 3503). (f) **def-candidates dialect retry + cache poisoning**: a route child spelled "ISIS" extracts nothing and POISONED the route-key cache for the canonical "IS-IS"; when the exact spelling yields no fields, retry with the canonical name sharing the route key. Also: ICMPv6-subtype hand-flattened embedded defs (MLD, MLD_Report_v1, IPv6_ND, MLDv2_Query, MLDv2_Report — every extracted def buries or misnames the type byte; overlay restatement needs it plain), foreign-tree demotion (a def whose every field carries a foreign dissector prefix is another protocol's tree — tshark's SNAP def repeats the LLC subtree; demoted in ranking, rejected as overlay), new routes (IPv6→UDP/TCP next_header 17/6, AMQP tcp 5672, ENIP udp 44818), and three template repairs (icmpv6.pcap was a 4-byte truncated echo → 8-byte echo request 62 B; mgcp.pcap carried MGCP_NCS's port 2727 → 2427; enip.pcap truncated the 24-byte ListIdentity header by 2 bytes). **270 → 338/403 ByteExact (83.9%) — the 80% share gate passes for the first time**: +68, 0 regressions (40 of them collateral: the dialect/cache and retry fixes un-poisoned IGMPv3, NetFlow, RTP-payload, Slow-Protocol and VXLAN_GBP families the triage had written off as 0-field or missing-def). Ratchet 270 → 338; coverage 84 unchanged; unit tests 572 → 578 (stp_llc_chain_parses, cdp_snaps_through_llc, icmpv6_subtypes_overlay_common_header, decode_as_prefers_target_route, def_candidates_survive_dialect_spellings, foreign_tree_defs_demoted); test_fixup_ipv6_with_payload gained the NoTemplatesGuard (it asserted 58 = the OLD icmpv6.pcap frame length by coincidence — the regenerated 62-byte template exposed it). |

**Acceptance:** every curated protocol either (a) has ≥1 pcap passing
ByteExact/FieldExact round trip, or (b) appears on a documented exceptions
list with a reason. — ◐ 270 ByteExact of 403 measured; exceptions list below.

**Exceptions list (documented reasons, tracked work):**

| Bucket | Protocols | Reason | Path to ByteExact |
|---|---|---|---|
| Market-data payload (OMI) | EOBI_v3_*, ITCH v5 *, PITCH v2 *, SoupBinTCP_Login* (19) | real captures, arbitrary per-capture ports; no static port route | payload dispatch heuristics, or template-directed dissection |
| Netlink attrs (xtcp2) | NL_Diag_BBRInfo/DCTCPInfo/MemInfo/SkMemInfo/TCPInfo/VegasInfo (6) | capture parses only the Netlink layer; attrs are not layers | netlink-attr layer synthesis in P2 |
| OMI, no capture | EOBI_TradeReport, ITCH v5 BrokenTrade/StockDirectory, SoupBinTCP_LoginRejected/PacketHeader/SequencedData, SBE_MDP3_* (8) | no matching pcap in omi-data-packets | author/synthesize |
| Exported-PDU families | FC*/FCP*/SSP*/SRP*, NVMe_RDMA_CM, L2CAP, ATA FIS, SAS, SDP, BT ATT/SMP (43) | templates were preamble-only stubs; UpperPDU resolved the dissector but 0 protocol bytes followed | **Increment 2 closed 39**: synthesized fixtures + decode-as target + fits-aware defs (now ByteExact). Remainder: HCI family on DLT 187 (synthesizer is DLT-252-only), SDP (btsdp) etc. tracked below |
| Payload protocols, no route | iSCSI_* (16), NVMe_RDMA_CM_* (3), AMQP, CARP, GRE, CAN XL, CFLOW, CIFS, CNP, DHCP_Option, RTP variants, SCTP tunneled variants… (~100) | stack walk stops at the carrier (TCP/UDP/exported_pdu); no port/ethertype route reaches the target | add routes + defs per protocol (the crosscheck's 123 P2-missing is the same queue) |
| Non-routable UET cluster | UET-*/SUE-*/SUNH/Falcon-Base-Hdr (30) | no STACK_ROUTES path (needs IB GRH/BTH → UET encapsulation) | Phase 5.3 |

**Target-missing work queue** — the per-protocol state (target_layer flag,
per-record layers, first diffs) lives in `roundtrip_cache.json` and the
`--report` JSON; the crosscheck's `--gold-scan` report cross-references the
same protocols with P1's view.

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 5.1 | Wire OMI pcaps into manifest + roundtrip for 27 trading protocols | ◐ | 2026-12-14 | 19 of 27 have captures and join the scan; all Passthrough (arbitrary per-capture ports — payload dispatch or template-directed dissection needed; see exceptions) |
| 5.2 | Wire xtcp2 pcaps for 29 netlink protocols | ◐ | 2026-12-14 | 6 protocols resolve to netlink captures that round trip byte-exact but expose only the Netlink layer (attrs are not layers) — needs netlink-attr layer synthesis |
| 5.3 | Synthesize + freeze fixtures for `UET-*`/Falcon/SUNH from UE-spec IR | ⬜ | | Blocked: needs IB GRH/BTH → UET (RoCEv2) encapsulation routes first |
| 5.4 | Author templates for remaining singles (extend `helpers/gen_pcap_templates.py`) | ◐ | 2026-12-15 | Increments 5.6 (39 stub fixtures regenerated) + 5.7 (opcode-overlay dispatch) + 5.8 (NVMe/TCP family) brought ByteExact 179 → 270; 84 routable protocols still lack any pcap source |
| 5.5 | Exceptions list finalized (every non-passing protocol has a reason) | ◐ | 2026-12-14 | Market-data ports, netlink attrs, fcels/fcp FC framing, DLT-187 HCI documented; NFC/CAN-XL and friends still queued |

**Acceptance:** every curated protocol either passes ByteExact/FieldExact on ≥1
pcap or appears on the exceptions list. — ⬜

**Gap burn-down (fill in per milestone):**

| Date | Zero-pcap protocols | ByteExact | FieldExact | Fail | Exceptions |
|---|---|---|---|---|---|
| 2026-12-14 (inc 1) | 170 | 179 | 0 | 0 | 224 target-missing |
| 2026-12-14 (inc 2) | 170 | 244 | 0 | 0 | 159 passthrough (156 target-missing + 3 zero-field) |
| 2026-12-14 (inc 3) | 170 | 267 | 0 | 0 | 136 passthrough (133 target-missing + 3 zero-field) |
| 2026-12-15 (inc 4) | 165 | 270 | 0 | 0 | 133 passthrough (128 target-missing + 3 zero-field + 3 cache-drift corrections: HCI/BLE_LL/PPTP re-measured passthrough against inc-3 HEAD — the committed cache entries predate the final inc-3 cleanup) |

**Exceptions list (fill in as discovered):**

| Protocol | Reason | Disposition |
|---|---|---|
| | | |

## Phase 6 — CI gates & reports — ✅ 2026-12-16

| # | Item | Status | Completed | Notes |
|---|---|---|---|---|
| 6.1 | `proto-audit-pcap-roundtrip` derivation + in-repo baseline JSON | ✅ | 2026-12-16 | flake.nix: `roundtrip --proto all --tier curated --gate 80 --min-byte-exact $(roundtrip_baseline) --no-regressions --report $out/roundtrip.txt` under the wrapped binary (env: store templates incl. the committed pcap_templates/, OMI, xtcp2, the committed roundtrip_cache.json as baseline). First run: **403 measured, 345 ByteExact (85.6%) PASS**. The 7 initially "improving" protocols (BLE_LL, GTP-C, GTP-U, HCI, HomePlug-AV, LACP, PPTP) were NOT store-template wins — the template bytes are identical; the wrapper env resolves a fresh scapy helper while the session env pointed at a GC'd store path (silent zero scapy defs). Cache + ratchet refreshed to wrapper parity (345) — see the 6.1 follow-up history row |
| 6.2 | Regression gate: fail on regressions vs baseline; improvements update baseline | ✅ | 2026-12-16 | `roundtrip --no-regressions`: reads PROTO_AUDIT_ROUNDTRIP_CACHE BEFORE the scan (and before `--update-cache` can overwrite it), compares per-protocol tier ranks (byte_exact > field_exact > passthrough > fail), bails with the full regression list; a baseline protocol missing from the results is a regression ("unmeasured" — its pcap source vanished; caught live: a local run without PROTO_AUDIT_XTCP2_PCAPS flagged the six NL_Diag_* passthrough entries). Improvements print on stderr with a "commit the refreshed cache" hint |
| 6.3 | Roundtrip summary + manifest in `proto-audit-report` | ✅ | 2026-12-16 | informational re-runs (`--gate 0 --min-byte-exact 0`, no `--no-regressions`) of roundtrip + pcap-coverage via the wrapped binary — the gates stay in their own derivations |
| 6.4 | Unit tests in `roundtrip_tests.rs` for new path | ✅ | 2026-12-16 | `tier_rank_orders_severity`, `regression_report_detects_and_ranks_changes` (regression + improvement + unmeasured + new-protocol-ignored), `committed_roundtrip_cache_parses_and_is_self_consistent` (the baseline deserializes and self-compares clean); RoundtripCacheEntry gained Deserialize |
| 6.5 | Docs updated: validation.md (#5–#8 implemented marks), roadmap.md | ✅ | 2026-12-16 | validation.md: #6/#7/#8 **Implemented** with commands and proofs (338 local / 345 Nix, 403 measured); #5 stays honest "Not implemented" (generated-vs-corpus framing comparison — future work; the plan's #5–#8 letter is met except this one, noted in roadmap.md). Implementation Status Summary table gains the three rows |

**Acceptance:** deliberate byte-flip in the serializer turns the gate red;
reverting turns it green. — ✅ 2026-12-16: `serialize_packet_preserve` STP sabotage (one root-bridge bit flip) → exit 1 with `ROUNDTRIP REGRESSION GATE FAILED: 1 protocol(s) worse than the baseline cache: STP byte_exact -> fail`; revert → exit 0, `gate: 80.0% byte-exact — PASS`, 0 regressions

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
| 2026-12-14 | 0 | Phase 0 complete: `pcap-coverage` subcommand + checked-in `pcap_manifest.json`; shared template filename candidates (all 378 templates now match curated names); route-lookup dialect fix (routable 417→474); Nix gate `proto-audit-pcap-coverage` green at baseline 85. Unit tests 517 → 526. Verified no validate-all regressions: every code-path change is a strict superset for previously-matching names (exact route matches resolve to the same entries; no normalized-key collisions); the 7 UpperPDU dialect protocols affected by `is_upper_pdu_only` were all previously unroutable and absent from the validation cache. Fresh `validate-all`: 460 attempted (was ~403), 180 pass. |
| 2026-12-14 | 1 | Phase 1 complete: `pcapfile` module (all 4 classic magic variants + pcapng LE/BE, per-interface link types, `if_tsresol`, verbatim block re-emit); `packet_ir` instance layer (`HexBytes` serde); `roundtrip` command (`--stage parse`, `--write`, identity check); `parse_netlink_pcap` + `load_pcap_template` refactored onto pcapfile (xtcp2 scan + manifest unchanged: 6 matches, 417 with pcap, 85 gaps). 378/378 templates byte-identical read→write. Bugs caught by tests: BE magic written wrong (wrote swap_bytes through the wrong endianness — the magic *number* is constant, the file order writes it), pcapng SPB padding leaking into packet data, pcapng length fields read as LE before the SHB BOM could establish the order. Unit tests 526 → 538. |
| 2026-12-14 | 2 | Phase 2 complete: `parse_pdml_tree()` (value-preserving tree; legacy `parse_pdml` delegates with identical leaf view), `pdml_to_packet_ir()` (P1 oracle: layers with raw bytes, every wire-valued field a `FieldValue` — masked sub-fields keep unmasked bytes as `raw` + tshark extraction as `value`), `dissector_to_canonical()` reverse map, `pdml_name_alias` keys normalized (dialect fix; 130→130 keys verified). `roundtrip --scan-templates` / `--corpus-sample N` acceptance reports. Numbers: 378 templates → 1168 layers / 19,129 field values / 294 target layers found / 997-of-1416 IR fields covered (70.4%) / 95.1% bytes layered; corpus 300 files → 1765 layers / 31,667 values / 300/300. Bugs caught: hasty arm-normalization truncated multi-key grouped alias arms (RTP_H265/RTP_MPEG lost — regression test added), value-less wrappers (`tls.record`) dropped their whole subtree (TLS had 0 fields — fixed by descending), `fake-field-wrapper` pseudo-layer leaked in. validate-all: 182 pass (+2 from the alias dialect fix, no regressions). Unit tests 538 → 549. |
| 2026-12-14 | 3 | Phase 3 complete: P2 native IR parser (`packet_parser`) — bit-exact field extraction, dialect-tolerant STACK_ROUTES dispatch (synonym groups, bidirectional ports, ethertype inheritance, exported_pdu TLV), known length-field semantics (ihl×4 …). `crosscheck` command: single-file P1-vs-P2 agreement + `--gold-scan` acceptance (147 compared protocols, 50.0% agreement; every disagreement itemized: 16 layout mismatches, 271 gaps from 0-field defs, 171 def-layout gaps — the Phase 5 work queue). Bugs caught: kernel/scapy def dialects broke dispatch, scapy IPv4's 22-byte minimum shifted every UDP/TCP template 2 bytes, 0-field defs earned phantom coverage. Unit tests 549 → 558. |
| 2026-12-14 | 4 | Phase 4 complete: preserve-mode serializer (serialize_packet_preserve — layers must tile, fields re-packed from extracted values via pack_field, payload verbatim), roundtrip --stage serialize (per-record tiers, first-diff layer/field/bit + hexdiff, --write), roundtrip --proto all (rayon over every curated protocol with a template, --gate 80 default, roundtrip_cache.json persisted). Baseline: 378 templates → 335 ByteExact (88.6%), 43 Passthrough (exported_pdu families, Phase 5 queue), 0 Fail. Unit tests 558 → 563. |
| 2026-12-14 | 5.1 | Phase 5 increment 1: pcap resolution widened to template > OMI > xtcp2 (roundtrip --proto all measures 403: +19 OMI, +6 xtcp2); target-layer honesty gate (byte-exact files whose parse never produced the protocol's own layer are Passthrough — restates the Phase 4 baseline 88.6% → 44.4% honest, 179/403); --min-byte-exact ratchet with roundtrip_baseline; xtcp2 manifest paths made relative (absolute store paths removed); exceptions list opened (market-data ports arbitrary, netlink attrs not layers, 8 OMI protocols without captures). Unit tests 563 → 564. |
| 2026-12-14 | 5.6 | Phase 5 increment 2 (storage-family fixtures): diagnosed the 44 DLT-252 storage templates as preamble-only stubs (April 2026; zero protocol bytes → unparseable by any def, and tshark cannot dissect DLT-252 without the full preamble protocol); unblocked with (a) fits-aware ranked def candidates — build_rich_ir_candidates (etherparse's 13-field FC def demanded 28 bytes; kernel's 12-field def matches the 24-byte wire), (b) parse_packet_as target hint (decode-as semantics: the scan names the template's protocol; `fcels` covers eight ELS messages), (c) roundtrip --synthesize-fixtures: regenerates a stub as preamble + serialize_header(richest fitting def + SYNTH_FIELD_OVERRIDES command bytes), only when no candidate def fits any record (39 of 44 regenerated; 5 kept — their payloads already parse). Record-level honesty: a 0-field byte-equal emission is Passthrough per record too (file aggregate unchanged; the `failed` counter no longer counts Passthrough). exported_pdu preamble format corrected to Wireshark's (TLV values unpadded — padded names leaked pad bytes into the inner dissector's payload, verified via tshark handoff positions; fc.els→fcels, fc.ct→fcct per `-G dissectors`; 33 templates re-normalized); UPPER_PDU_DISSECTORS deduped (stale fc.els/fc.ct block); wrong-family (SDP→btsdp) entry dropped (SDP = Session Description, dissector `sdp`). P1 oracle gains: fcct, nfs→rpc+nfs, exact handoffs for btatt/btsmp/btle/wol; fcels/fcp/ata/sas/scsi-srp have no standalone oracle (need FC framing context / no dissector) — documented. Gold-scan re-measured: P1-missing 148→119, P2-missing 123→93, compared 147→176, mismatch 16→15; gate coverage 50.0%→45.8% (the 29 newly-compared families bring thin-P2-def gaps — same def-layout queue, more honestly measured). Test-flake fix: roundtrip_tests::pcap_generate_tcp_stack_correct's unrestored set_var raced the NoTemplatesGuard's drop (~1/8 runs) — shared NoTemplatesGuard (single ENV_MUTEX). Unit tests 564 → 568. 244/403 ByteExact (60.5%); roundtrip_baseline 179 → 244. |
| 2026-12-14 | 5.7 | Phase 5 increment 3 (opcode-overlay + `_always` dispatch): the 17 iSCSI templates (Eth/IP/TCP-3260 + a 48-byte BHS whose opcode byte names the target PDU) stopped at the generic iSCSI layer — the dispatched child would start past the record end, so the specific PDU never parsed. dispatch_child now returns the full route (child, field, value) and follows `_always` children only under the decode-as target (SCTP chunks after the common header, EAP after EAPOL; generic parses keep payloads verbatim so netlink-attr captures cannot gain phantom layers); overlay_child re-describes the parent's own bytes when the dispatch consumed the whole record (the BHS *is* the opcode-specific PDU, exactly how tshark dissects it — the specific def replaces the generic layer when it fits and restates the dispatch field with the routed value; a bare Eth+IPv4 record cannot mis-dispatch because the IPv4 def carries no ether_type field). Two kernel-extraction bugs fixed underneath: mappings/kernel.toml [type_bits] lacked stdint types (uint8_t..uint64_t — every stdint field was dropped, SHIFTING all subsequent field offsets: kernel iSCSI_Login_Req was 8 fields/39 B with wrong offsets, now 14 fields/48 B), and same-header typedefs (typedef uint32_t __bitwise itt_t) were unresolvable — resolve_type_bits resolves typedef bases recursively (incl. typedef struct {...} x_t). 244 → 267/403 ByteExact (66.3%): +17 iSCSI, +4 SCTP, +EAP, +GENEVE_OPT; zero regressions; roundtrip_baseline 244 → 267. Unit tests 568 → 570 (iscsi_login_req_overlays_bhs, sctp_chunk_follows_under_target — both skip without PROTO_AUDIT_* sources). The 3 apparent regressions (HCI/BLE_LL/PPTP) were a stale PROTO_AUDIT_SCAPY_HELPER store path in the local env, not code — with the helper restored (fresh nix build path) they measure byte_exact as before. Gold-scan after inc 3: 521/1591 (46.0%, was 45.8%) — the corrected kernel offsets add agreement; validate-all A/B (worktree at 14ba09e6 vs f1596be1): 181 pass both, 0 per-protocol diffs (the morning's one-off 182 was a transient dirty-tree artifact, not a committed-state change). |
| 2026-12-15 | 5.8 | Phase 5 increment 4 (NVMe/TCP family): the 6 NVMe_TCP templates parsed only Eth/IP/TCP — root causes: a bare ("NVMe", "TCP", "dst_port", 4420) STACK_ROUTE shadowed the correct NVMe_TCP route (removed; the bare NVMe protocol has no TCP-dispatchable def, and it leaves the validate-all attempted list — it was already failing there); kernel extraction shows nvme_tcp_icreq_pdu's embedded struct nvme_tcp_hdr hdr as one opaque 64-bit field (no type re-statement), so the children got hand-flattened embedded defs (type/flags/hlen/pdo/plen at 0–32 + PDU fields); the overlay branch only fired when the dispatch consumed the whole record — now parse_packet tries overlay_child before the sequential follow (value restatement at the parent's dispatch offset stays the discriminator; overlay_def_match is structural and deliberately does NOT gate on min-header coverage for parsing — kernel iscsi_scsi_req's 33 B vs the 48-byte BHS), while generate_pcap_with_discovery's overlay emission IS span-gated (child min ≥ parent min): the ungated version emitted the 33-byte iscsi_scsi_req in place of the 48-byte BHS and the nix validate-all derivation (no pcap-templates input — its all-path generates) lost the tshark oracle, flipping iSCSI_SCSI_Cmd Gold→Bronze. 267 → 270/403 ByteExact (67.0%, +6 NVMe family; HCI/BLE_LL/PPTP cache entries re-measured stale — the committed cache said byte_exact but the committed code already parsed them to passthrough, re-verified against an inc-3 worktree build); roundtrip_baseline 267 → 270; coverage gate 85 → 84; unit tests 570 → 572 (nvme_tcp_pdu_overlays_common_header, overlay_def_match_semantics). validate-all nix A/B: 181 pass maintained, 459 attempted (NVMe by-design absent), 0 per-protocol status diffs. Gold-scan re-measured 480/1591 (43.6%): NOT reproducible at inc-3 HEAD either (both builds measure identical numbers under today's env — the committed 46.0% came from a session state that no longer exists; recorded as env-drift, not a code regression). Session-lore: setenv-all.sh points PROTO_AUDIT_PCAP_TEMPLATES at a stale pre-inc-2 nix copy — always override to $PWD/pcap_templates; a scan against the stale dir fabricates 41 regressions. |
| 2026-12-16 | 5.9 | Phase 5 increment 5 (control-plane dispatch): 802.3 length field → LLC (Ethernet-only gate; the legacy Ethernet_802_3 route was dead code), LLC header capped by the control byte (tshark def's 8-byte minimum carries the SNAP subtree), "type"/dsap route-field aliases, child-room retry (a def that starves its dispatched child yields to the next candidate), decode-as preference (the target's own route beats a first-match generic that shares the value — GVRP/MVRP, MLD/MLDv2_Query, GTP_V0/GTP_Prime, CARP/VRRP, GRE_Cisco/GRE, PIM subtypes, SRV6, MPLS_Echo), def-candidates dialect retry (route child "ISIS" no longer poisons the cache for canonical "IS-IS"), foreign-tree demotion (tshark's SNAP = the LLC subtree), ICMPv6-subtype embedded defs, new routes (IPv6→UDP/TCP, AMQP 5672, ENIP udp 44818), template repairs (icmpv6 62 B echo request, mgcp port 2427, enip 24 B ListIdentity). 270 → 338/403 (83.9%, +68/0 regressions, 40 collateral flips from the cache/retry fixes); the 80% gate PASSES for the first time; ratchet → 338; coverage 84; tests 572 → 578. |
| 2026-12-16 | 6.1–6.5 | Phase 6 (CI gates & reports) wired and green: flake.nix `proto-audit-pcap-roundtrip` derivation (roundtrip --proto all --tier curated --gate 80 --min-byte-exact from roundtrip_baseline --no-regressions --report out), first build 403 measured / 345 ByteExact / 85.6% PASS (the store templates measure 7 protocols the local hand-template set cannot — improvement lines, not regressions); `--no-regressions` reads the baseline cache before the scan, ranks tiers byte_exact > field_exact > passthrough > fail, treats an unmeasured baseline entry as a regression (caught live: a local run missing PROTO_AUDIT_XTCP2_PCAPS flagged the six NL_Diag_* passthrough entries), bails listing every regression; proto-audit-report gains informational roundtrip + pcap-coverage re-runs; 3 unit tests pin tier_rank, the report semantics, and that the committed cache self-compares clean; validation.md #6–#8 → Implemented (338 local/345 Nix, 403 measured; #5 stays not-implemented, noted in roadmap.md). Acceptance verified: STP serializer sabotage (one root-bridge bit) → exit 1 with "STP byte_exact -> fail"; revert → exit 0 PASS. |
| 2026-12-16 | 6.1 (follow-up) | Wrapper-parity cache refresh: the nix gate's first run measured 345 ByteExact vs the local 338 and the 7-improvement list (BLE_LL, GTP-C, GTP-U, HCI, HomePlug-AV, LACP, PPTP — byte-identical template files) exposed the last stale-env ghost: setenv-all.sh's PROTO_AUDIT_SCAPY_HELPER pointed at a GC'd store path, so every local scan ran with silently ZERO scapy defs (the flake wrapper always resolves the fresh one). Root-cause chain: the helper path also explains inc-4's "HCI/BLE_LL/PPTP measured stale" mystery — those cache entries were written by a correct-helper run and my later scans under the GC'd path measured passthrough; the code was right all along. Fix: the session env now points at the repo's own helpers/scapy_dump.py (never stale) + the committed pcap_templates; full re-scan: 403 measured, 345 ByteExact, 58 passthrough, 0 regressions vs the old cache — cache + roundtrip_baseline ratchet refreshed 338 → 345, nix gate rebuilt green (403/345/85.6%, 0 improvements, 0 regressions: local, cache, and derivation now measure identically). |
| 2026-12-16 | inc 7 (Phase 6 follow-up) | NVMe/TCP P1 oracles + validate-all template alignment: the nix validate-all derivation never set PROTO_AUDIT_PCAP_TEMPLATES — its all-path SYNTHESIZED pcaps while the interactive validate was template-first, so the batch measured a different thing than local runs (and tshark rejected the synthesized zero-header PDUs: NVMe/TCP hlen=0 → no dissection, degenerate empty-oracle Bronze). Fix (a): regenerate the six NVMe/TCP templates as wire-valid PDUs (hlen=8, plen in BYTES — verified empirically against tshark; real field values: pfv=1/maxr2t=1, maxdata=0x1000, r2t_length=0x1000, data_length=0x400, cqe result/sq_head; parent = unrouted type 8 C2HData with an 8-byte body — types 2/3 TermReq/Resp stay Malformed under tshark 4.6, type 8 dissects clean; sport 0/dport 4420 like the originals). Fix (b): decode-as hints extended to the five NVMe_TCP children (the bare NVMe entry keeps its own). Fix (c): export PROTO_AUDIT_PCAP_TEMPLATES in the validate-all derivation — **181 → 307 pass / 150 fail / 2 error of 459 (126 fail→pass, 0 regressions)**: the batch gate now measures the same thing as local runs, and 126 protocols gain real tshark oracles. One template bug fixed along the way: amqp.pcap carried a misordered 0-9-1 header (00 00 09 01) and tshark's `amqp` dissector is 1.0-only anyway — the template now carries the AMQP 1.0 protocol header (AMQP 00 01 00 00), 5/5 field agreement, Gold. stp_llc_chain_parses no longer pins a field count (12 was the stale-env floor; 14+ under the wrapper-parity env — the invariant is STP's own header being described). Gates after: roundtrip 403/345/85.6% PASS; suites 581/0 both modes. |
| 2026-12-16 | inc 8 (validate-all fail triage) | Layer-recognition fixes for 48 of the 150 fails (every Bronze fail had 100% field agreement — the gate is tshark layer recognition, not field values): iSCSI×16 (opcode sanity gates decoded from packet-iscsi.c — Login_Req is 0x43 I-bit, routing 0x03→0x43, hint tcp.port==3260,iscsi); FC family×16 (FC-rooted DLT-224 templates with correct r_ctl/type — ELS 0x22/0x23, FCP 0x06/0x05/0x07/0x32, CT 0x02/0x20 — rerouted from UpperPDU to the FC parent); H323 (any decode-as preempts the q931_tcp heuristic → empty hint vector) and S7COMM (tcp.port==102,tpkt + s7comm alias) fixed both errors; IB×10 (UPPER_PDU_DISSECTORS → infiniband); EAP×5 + Zigbee×4 + SixLoWPAN templates (EAP methods are fields under eap; 802.15.4 CRC has no final XOR); GRE_WCCPv2/GVRP/IPv6_MobileIP/MPLS_PW_ETH/CNP name-fix aliases. **307 → 355 pass / 104 fail / 0 error of 459 (48 fail→pass, 0 regressions)**. Roundtrip gate unaffected (no route/template changes shared with the 403 measured set). |
| 2026-12-17 | inc 9 (validate-all fail triage, round 2) | **Root-cause found via the gate**: 41 new templates (eap/zigbee/sixlowpan/fcp/fcoe + the inc-9 batch) sat untracked — `.gitignore` line 17 (`*.pcap`) hides new template files, so every prior `git add` silently skipped them and the inc-8 nix build never saw them (local runs passed against $PWD/pcap_templates while the derivation measured its own store copy). Force-added with `git add -f`. Inc-9 batch (44 protocols → Gold, verified locally): templates verified byte-exact against tshark 4.6.4 (profinet DCP frame_id 0xFEFE, fcoe SOF 0x2F, fip 0x8914, enip ListIdentity, dnp3 CRC-16 poly 0x3D65/xorout 0xFFFF, dtls legacy-record 0xFEFD, diameter S6a, gtp/gtpprime 0x2E, hsrp dst 224.0.0.2, t38 IFP udp 4000, asterix CAT-001 port 8600, matter 0x05 header, websocket masked text, rtcp RR, finger, nfsv4 COMPOUND (rpc record-marking + PUTROOTFH), cmp RFC2510 TCP wrapper, h245 TPKT, x25 LLC DSAP 0x7E, nlattr/genetlink DLT-253 cooked, bssgp NS_UNITDATA, ieee802_11 beacon/data, 6in4/6to4 proto 41, ppi DLT-192, mctp SLL 0x00FA, can j1939/obd-ii/uds via can.subdissector, atm DLT-100, thread openthread udp 61631, doh/ocsp over http, pwe3 mpls+pwethcw, tplink XOR-autokey 0xAB, iser RoCE udp 4791, rdma_cm MPA "MPA ID Req Frame", pfc macc 0x8808/0x0101); route unlocks (BSSGP udp 23000, Thread udp 61631, iSER udp 4791, NFSv4 tcp 2049, PFC eth 0x8808, PWE3 via MPLS, CAN children under CAN by can_id, UDS 0x7E0, MCTP via SLL 0x00FA, RDMA_CM tcp 9874, X25 via LLC dsap 0x7E, TPLINK udp 9999, H245/DoH/WebSocket/OCSP under TCP, IEEE802_11 under IEEE802.11 frame_control, ATM/PPI as LINK_ROOTS with the UpperPDU template-skip exempted for link roots); name-table fixes (FCoE_Init fip, GTP_Prime gtpprime, PWE3 pwethcw, Thread openthread, PFC macc); 14 new decode-as hints + 11 aliases. **The gate caught three real bugs**: (1) the stale etherparse fc.patch overlay carried a tshark-GENERATED field (fc_reassembled, hide="yes") — its 13-field def outranked the correct 12-field kernel def by the field-count tiebreak, shifting every FC offset and killing the child dispatch (16 FC byte_exact → passthrough); fixed the patch layout AND filtered hide="yes" fields from to_protocol_def; (2) the bare iscsi.pcap BHS (Login 0x43) started dispatching to iSCSI_Login_Req when the route value was corrected 0x03→0x43 — the template is now a Snack (0x10, no child route); (3) T38's template port (6000) disagreed with the route (4000). fh_type route-field alias (kernel dialect). Roundtrip: **403 → 447 measured, 345 → 379 byte_exact (84.8%), 0 fail, 0 regressions, 3 improvements (DoH/NFSv4/TP-Link)**; cache + ratchet refreshed; suites 581/0 both modes. GenNetlink template renamed gennetlink.pcap (the slug rule is lowercase, not de-CamelCased). |
| 2026-12-17 | inc 10 (backlog round 3) | Eleven more validate passes (407 → 418: the nine above + HCI, whose template now carries a real H4 command, + XCP via its UAT) — every one an empty-table fix found by reading the wireshark dissector sources: TP-Link (the name table spelled the filter name with an underscore; tshark registers tplink-smarthome); BT RFCOMM/SDP/AVDTP (tshark dissectors bail on data==NULL under exported_pdu — the L2CAP connectionless channel CID 0x0002 carries a 2-byte PSM that btl2cap hands to the PSM table, so the templates carry the real H4 stack; AVDTP needs DLT 201 because dissect_btavdtp rejects p2p_dir UNKNOWN); SCSI (packet-fcp.c calls dissect_scsi_cdb — an FC-rooted FCP_CMND frame yields the scsi layer; template = fcp_cmnd bytes); STT (registers only as the stt_ip "ip" heuristic — needs -o ip.try_heuristic_first:TRUE, so decode_as_hints learned the o: prefix for tshark preference flags); R_GOOSE (CLTP LI=1 TPDU 0x40 over UDP → the r-goose session/APDU/BER-GOOSEpdu stack); ISUP (DLT 141 MTP3, SI=5 IAM); TCAP (DLT 142 SCCP with the 2020 type+class+3-pointer UDT format — pointers are relative to their own position — and SSN 146, gated behind the -o tcap.ssn:146 preference whose default range is EMPTY). Roundtrip side: the DLT-187 root renamed HCI → HCI_H4 (the "HCI" protocol def is the kernel 3-byte hci_command_hdr, which was consuming the 1-byte H4 type and mis-aligning every BT chain; with the root split out, the HCI family routes properly and HCI CMD/ACL/SCO/Event/ISO all reached byte_exact); the H4-with-phdr root (DLT 201) chains HCI_PHDR → HCI_H4; L2CAP_CL (the connectionless PSM layer) dispatches BT_RFCOMM/SDP/AVDTP; the parse follows _always routes for intermediate ancestors of the decode-as target (L2CAP under HCI_ACL could never fire before); route_field_value now honors little-endian defs (L2CAP cid read big-endian = 512, never 2). Roundtrip: **447 → 455 measured, 379 → 394 byte_exact (86.6%), 0 fail, 0 regressions, 8 new + 10 improvements (HCI family ×5, IEEE802_11_Beacon, NLAttr, Zigbee-APS/ZCL/ZDP)**; ratchet 394. XCP bonus: the XCP-on-UDP dissector has no fixed port — the XCP_Mapping_UDP_TCP UAT maps it (uat: entries reach UATs by FILENAME), so decode_as_hints carries o:uat:XCP_Mapping_UDP_TCP with port 5555; template = eth/ip/udp 5555 + the 4-byte XCPonUDP header ([len u16 LE][counter u16]) + a CONNECT CTO. Roundtrip: **447 → 456 measured, 379 → 395 byte_exact (86.6%), 0 fail, 0 regressions, 9 new + 10 improvements (HCI family ×5, IEEE802_11_Beacon, NLAttr, Zigbee-APS/ZCL/ZDP)**; ratchet 395. Remaining 42 fails are all no-dissector (SRP/SSP/SAS/ATA/Falcon×9/GUE/NATS/HTTP3/OPC_DA/RMON/ACME/EST/AIS/NETCONF/Phonet/DSA/EDSA — the tshark filter names srp/ssp name different protocols) or need the full RoCEv2 IB-MAD CM stack (NVMe_RDMA_CM_Req/Rep/Rej: the nvme-rdma CM heuristic requires infinibandinfo plus an established IB conversation). Suites 581/0 both modes. |
| 2026-12-17 | inc 11 (backlog round 4: the RoCEv2 IB-MAD CM stack) | The NVMe_RDMA_CM trio was said to need "the full RoCEv2 IB-MAD CM stack" — built it: an eth 0x8915 (RoCEv2) frame → GRH (next header 0x1B) → BTH (opcode 100 = UD send-only, dest QP 1) → DETH (src QP 1) → a 24-byte MAD header (class 0x07 = Communication Management in wireshark's numbering, attr 0x0010 REQ / 0x0013 REP / 0x0012 REJ) → the CM message → private data. The nvme-rdma heuristic (infiniband.mad.cm.private) fires on the private data only when a CM conversation exists: save_conversation_info registers one keyed on the REQ packet's exact 5-tuple (GRH GIDs + DETH src QP 1 + BTH dest QP 1) BEFORE the heuristic call, so a single REQ packet dissects; REP/REJ need the REQ first (they look the connection up by (TID, dst GID), and their find_ib_cm_conversation reverse-matches the REQ's conversation — so the Rep/Rej templates are two-packet files, and enforce_target_layer's `any` keeps both records byte_exact). The ServiceID must be the RDMA-IP-CM format 0x01061144 (ULP=1, proto=TCP, port 4420) or get_conversion_data rejects the conversation; that prefix also routes the REQ's private data through the 36-byte IP CM message first (NVMe private data at +36). P2 routes: Ethernet 0x8915 → IB_GRH, IB_GRH next_header 0x1B → IB_BTH, IB_MAD _always after IB_DETH, and attr_id 0x0010/13/12 → the three NVMe_CM defs; the IB_BTH→GRH route lists AFTER the LRH route so the synthesizer keeps the UpperPDU root for the IB family. **validate-all: 418 → 421 pass / 39 fail / 0 error of 460 (3 fail→pass, 0 regressions)**; roundtrip gate unchanged (456/395/86.6% PASS — the trio was already byte_exact via template parsing; this increment only fixed the tshark oracle side). Remaining 39 fails are all no-tshark-dissector (SRP/SSP/SAS/ATA/Falcon×9/GUE/NATS/HTTP3/OPC_DA/RMON/ACME/EST/AIS/NETCONF/Phonet/DSA/EDSA — the tshark filter names srp and ssp belong to other protocols, and Wireshark has no dissectors for the rest). Suites 581/0 both modes. |
| 2026-12-17 | inc 12 (validation approach #5: framing) | `proto-audit framing` — generated-vs-corpus framing comparison, the last not-yet-implemented validation approach: for every curated protocol with both a generated pcap (the same template-first path `validate` uses) and corpus captures containing its tshark layer, dissect both sides and compare the layer CHAIN (encapsulation framing, root → target) rather than values. Normalization: drop geninfo/_ws.*/fake-field-wrapper pseudo-layers (fake-field-wrapper is the synthetic tcp-reassembly encapsulation — without the filter all 17 iSCSI templates score diff against the only corpus capture, which carries it between TCP and iSCSI), map tshark names to canonical (eth==Ethernet, ip==IPv4). Tiers by best pair across generated records × corpus captures: exact / corpus_outer (generated is a corpus tail) / generated_outer / partial (shared suffix >=2) / diff (target only) / no_layer / no_corpus_layer. New --jobs N rayon pool (the serial run needs ~2h — the per-protocol cost is the rich-IR build; roundtrip_scan already runs build_rich_ir in parallel, so framing does too; the corpus PDML cache is shared behind a Mutex, one parse per capture). **212 of 460 candidates have corpus captures: 171 exact (80.7%), 18 partial, 17 diff, 4 no_layer, 2 no_corpus_layer.** The 17 diffs are two honest classes: 7 UpperPDU-only protocols (BLE_LL, H225, OCSP, RANAP, Radiotap, SMTP, WoL — exported_pdu vs the real stack) and 10 different-but-valid corpus framings (VRRP_IPv6's only capture is IPv4-framed, ESP's is AH-tunneled, BACnet's is Arcnet, RoCEv2's is ERF, DoH's is plain UDP DNS, PPP_CHAP's is PPPoE, SCCP's rides the full SS7 stack). Report only, no gate — the tier vocabulary is informational. Tests 581 → 587 (common-suffix, pair tiers, best-pair-wins, normalize, chain-to-target, tier labels). validation.md #5 → Implemented, roadmap + README updated. |
| 2026-12-17 | inc 12 (follow-up: layer resolution) | The framing scan's first pass resolved the compared layer from the name table only — but `validate` falls through to the decode-as hint tail when that layer never dissects (RTP_OPUS's "opus" needs SDP negotiation, so validate scores it Gold through the "rtp" hint tail; the name-table name "wccp" never appears for GRE_WCCPv2, "dns" never for DoT). framing now resolves the same way: layer_candidates (name table, hint tails, PDML alias, deduped) and resolve_layer picks the first candidate PRESENT in the generated PDML; the corpus labels follow the resolved layer. Result: **212 -> 246 comparable (34 protocols gain corpus captures through rtp/tls/gre/mpls layer matches), 171 -> 193 exact (78.5%), 4 no_layer -> 0** (RTP_OPUS/GRE_WCCPv2/DoT/MPLS_PW_ETH now exact), 6 no_corpus_layer (the gRPC family's grpc layer is listed in the corpus summary but absent from its 5-packet samples, like NTLMSSP/S7COMM/SDP), 29 diff — 12 InfiniBand family (the only IB corpus capture is ERF-framed), 7 UpperPDU, 10 different-but-valid corpus framings. Tests 587 -> 589 (layer_candidates order, resolve_layer first-present). |
| 2026-12-17 | inc 13 (framing-driven template fixes) | The framing report's actionable output: three UpperPDU-diff protocols get real-encapsulation templates replacing their exported_pdu stubs — SMTP (eth/ip/tcp dport 25 + "EHLO client.example.com\r\n", route TCP dst_port 25), OCSP (eth/ip/tcp dport 80 + HTTP POST with Content-Type: application/ocsp-request wrapping a minimal DER OCSPRequest `30 02 30 00`, route TCP dst_port 80 — the 4th port-80 route after HTTP/WebSocket/DoH, safe because dispatch_child uses the decode-as preference for the target's own route), Radiotap (DLT 127 root: 8-byte header ver 0/pad 0/len 8/present 0 + a 24-byte 802.11 data frame; LINK_ROOTS entry + embedded 8-byte def — test_all_link_roots_have_embedded_defs demanded one — with it_len/it_present little-endian). All three: framing diff → **exact** (196/246 exact, 79.7%); roundtrip **SMTP passthrough → byte_exact (396/456, 86.8%, 1 improvement, 0 regressions, ratchet 396)**, OCSP/Radiotap stay byte_exact through the new framings; SMTP's stack test updated UpperPDU → Ethernet/IPv4/TCP. Remaining 26 diffs: 12 IB family (the only IB corpus capture is ERF-framed), 4 UpperPDU (BLE_LL, H225, RANAP, WoL), 10 different-but-valid corpus framings. Tests 589/0 both modes. |
| 2026-12-18 | inc 14 (dissector framework + SRP pilot) | The no-dissector backlog, attacked at the source: the nix tshark has Lua support, and a Lua Proto registers in the same name registry that packet-exported_pdu.c resolves DISSECTOR_NAME tags against — probed end-to-end, Proto("scsi.srp") dissects our UpperPDU template with no wireshark rebuild. Framework: run_tshark_with_hints loads every lua/*.lua from PROTO_AUDIT_LUA_DIR (single choke point; the plain run_tshark delegates there), nix installs lua/ into the proto-audit output, and the wrapper + validate-all gate export the env. specs/ created per the plan: RFC 8555/7030/6241/6242/2819/9114 + draft-ietf-intarea-gue-06 vendored verbatim, curated srp.md (T10 r16a behind a click-through — our field summary cross-checked against kernel include/scsi/srp.h), specs/INDEX.md maps all 15 remaining families. Pilot: lua/scsi_srp.lua (all 12 opcodes, every struct layout incl. reserved fields) + .tshark("scsi.srp") on all 10 name-table entries (only Login_Req had it) — and the framework surfaced a real bug: synthesized UpperPDU payloads are all-zero (kernel structs carry no defaults), so every SRP protocol dissected as a Login Request and SRP_Login_Rsp FAILED the comparator on field overlaps — UPPER_PDU_FIELD_DEFAULTS now injects each protocol's opcode into the target layer, so each payload dissects as its own message variant (agreement: Login_Req 10/12, Login_Rsp 7/9, Login_Rej 6/7, Cmd 13/14, Rsp 10/12, TSK_Mgmt 10/11, I/T_Logout 2/3 + 4/5, Cred_Req/Rsp 4/5 + 2/3). **validate-all expected 421 → 431 pass / 29 fail / 0 error of 460**; roundtrip + framing unchanged (SRP templates byte_exact via UpperPDU parse; no corpus captures). Suites 590/0 both modes (new lua_script_args test). docs/dissectors.md documents the three registration patterns, the payload-defaults mechanism, and the family table. |
| 2026-12-19 | inc 15 (SSP/SAS/ATA family) | Second Lua family: SSP×5 + SAS_Identify + ATA×2 (8 protocols). SSP payloads are not self-identifying like SRP (a Command IU and a TMF IU share a wire shape), so lua/sas_ssp.lua registers six per-message Protos (ssp.frame_hdr, ssp.command_iu, ssp.response_iu, ssp.xfer_rdy_iu, ssp.tmf_iu, sas.identify) instead of one sniffer, UPPER_PDU_DISSECTORS moved from the generic "sas"/"ata" to those names, and UPPER_PDU_FIELD_DEFAULTS gained the SSP frame_type (0x06), SAS_Identify device type, and ATA FIS type (0x27 h2d / 0x34 d2h) bytes so synthesized payloads dissect as their own variant; lua/ata_fis.lua covers the two Register FIS layouts. specs/sas.md is our curated T10 SAS-3 / T13 Serial ATA field summary (both specs sit behind guest-access forms — not redistributable), offsets cross-checked against kernel include/scsi/sas.h. Validation then exposed two real kernel-extractor bugs (src/extractors/kernel.rs): fully-anonymous unions (`union { ... };` with no declarator) were dropped without advancing the offset cursor, shifting every later field early, and `__attribute__((packed))` was ignored, so cdb[16] after a bitfield byte was 64-bit natural-aligned to offset 128 instead of 96 — SSP_Command_IU and SAS_Identify FAILED on field overlaps until fixed (a synthetic __anon_union field now carries the union body and occupies wire space; packed structs skip bitfield-group alignment padding). Scope-checked: 1,350 anonymous unions exist kernel-wide but only 5 mapped structs have them and only 4 are packed+bitfield — all in sas.h, so the fixes touch this family alone. New regression test pins the full ssp_command_iu layout (lun@0, __anon_union@9, _r_b@10, _r_c/add_cdb_len@11, cdb@12). The def change also exposed a second-order issue the roundtrip gate caught: the ATA×2 + SAS_Identify stub templates were synthesized from the OLD buggy layout (payloads 16/22 bytes — shorter than the fixed defs' minimums), so the native parse found no fitting def and measured passthrough instead of byte_exact — roundtrip --synthesize-fixtures regenerated the 3 templates from the fixed defs (20/20/25-byte payloads, new per-message tags), restoring byte_exact with 17/17/11 field values and making tshark+Lua dissect the templates directly. All 8 PASS Gold (agreement: Cmd_IU 4/8, Rsp_IU 5/8, XFER_RDY 3/3, TMF_IU 6/6, SAS_Identify 2/14, H2D 13/17, D2H 12/17, Frame_Hdr 0/24 — reserved-bit fields have no name matches). **validate-all expected 431 → 439 pass / 21 fail / 0 error of 460**; roundtrip + framing unchanged. Suites 591/0 both modes. |
| 2026-12-19 | inc 16 (port-table trio GUE/NATS/NETCONF) | First port-table Lua family (registration pattern 2 of docs/dissectors.md): lua/gue.lua registers Proto("gue") on udp.port 6080, lua/nats.lua Proto("nats") on tcp.port 4222, lua/netconf.lua Proto("netconf") on tcp.port 830 — all three names already in the name-table .tshark() slots. Two lessons: (a) the old GUE decode-as hint `udp.port==6080,data` would have OVERRIDDEN the Lua port registration (decode-as replaces the port-table dissector) — removed, leaving the port table to own the dissection; NATS/NETCONF carry no hints; (b) tcp.port 4222 is stock-claimed by gsm_ipa — a Lua add takes the port back (last-registered wins, verified against wireshark-cli-4.6.4). NATS and NETCONF had no def in ANY source, so validate could not even build IR: they gained fixed-prefix embedded defs (embedded.rs — NATS "INFO " 5 B: op u32 BE + sep u8; NETCONF "SSH-2.0-" 8 B per RFC 6242 §5/RFC 4253 §4.2: ssh_magic + ssh_version u32 BE), the same fallback that feeds the audit's "kernel" column; the Lua dissectors name their trailing body fields nats.payload/netconf.payload — the PDML extractor blocklists .payload-suffixed fields, so P1 and P2 compare the fixed prefix while tshark still displays the whole message. specs/nats.md is our curated field summary of the wire protocol (nats-io/docs is Apache-2.0 but unreachable this session). All 3 PASS Gold (GUE 5 IR vs 3 tshark fields — the byte-granular PDML merges version/c_bit/hlen into gue.version, all splits covered; NATS 2/2; NETCONF 2/2). **validate-all expected 439 → 442 pass / 18 fail / 0 error of 460**; roundtrip unchanged (456/396 PASS, 0 regressions — NATS/NETCONF stay byte_exact with 33 → 35 field values each). Suites 591/0 both modes. |
| 2026-12-19 | inc 17 (Falcon transport family ×9) | The biggest no-dissector family, and the deepest dispatch so far. lua/falcon.lua registers one dispatcher on udp.port 7777 (FALCON_UDP_PORT_NUM) that adds falcon.version (1 B) → falcon.packet_type (8 B) → per-message layers (falcon.pull_request/pull_data/push_data/resync/base_ack/ext_ack/nack), each via Dissector.get(...):call — all 9 Falcon-* protocols validate against their own PDML layer from one capture. The falcon switch headers (falcon_version_switch_header, falcon_packet_type_switch_header) overlay the message's own bytes, so the stack [UDP → version-OV → packet-type-OV → message] now collapses to the bare message — matching the repo's real src/tools/packets/falcon/falcon.pcap format (the old templates were 9-byte dispatch preambles, byte-equal passthroughs). Two mechanism extensions: (a) the P2 overlay walk continues while the overlay itself dispatches a deeper overlay (packet_parser.rs — previously the first overlay was terminal); (b) the serializer prefers the deepest overlay pair (serialize.rs — the pairwise i+=2 consumed two layers at a time and would have orphaned the message). Two falcon.h bugs fixed in-tree (big-endian-only code the extractor reads via the first #if branch): the ptype switch header's BE branch put packet_type at byte 4 instead of byte 7 (contradicting the LE branch, falcon.py, and the real captures), and rue_info: 21 lacked its semicolon, dropping oo_wind_notify from the IR. The 7 message defs are hand-flattened in embedded.rs (the xdp2_headers extractor leaves nested base_hdr/base_ack as opaque blobs — same hand-flattening precedent as NVMe/TCP); all 7 templates regenerated as bare messages. Two lessons: (1) the embedded Falcon-Version-OV def had version in the LOW nibble (hand-written from a naive LE reading) while its own xdp2_headers source put it in the high nibble — the real wire format (falcon.py + falcon.pcap) settles such disputes; (2) the ACK family's structs restate bytes 0-15 inline and REPLACE psn/req_seqno with timestamps — a flattened "base + tail" helper must stop at byte 16, not 24. All 9 PASS Gold. **validate-all expected 442 → 451 pass / 9 fail / 0 error of 460**; roundtrip 396 → 403 byte_exact (falcon ×7 passthrough → byte_exact, 25 → 30-45 field values each), 0 regressions. Suites 591 → 594 / 0 both modes. |

---

## How to run

Commands land with their phases; until then only the existing tooling runs.

```bash
# Phase 0 (implemented)
nix build .#proto-audit-pcap-coverage && cat result/pcap-coverage.txt   # gate: baseline 85
# or interactively (all PROTO_AUDIT_* env vars set by the wrapper):
nix run .#proto-audit -- pcap-coverage
nix run .#proto-audit -- pcap-coverage --json | head -40
nix run .#proto-audit -- pcap-coverage --fail-on-missing --max-missing 85

# Phase 1 (implemented)
nix run .#proto-audit -- roundtrip --pcap pcap_templates/dns.pcap            # P1 dissection: layers + field values
nix run .#proto-audit -- roundtrip --pcap pcap_templates/dns.pcap --stage parse --json
nix run .#proto-audit -- roundtrip --pcap <file.pcapng> --write /tmp/re.pcap   # pcapng + identity check

# Phase 2 (implemented)
nix run .#proto-audit -- roundtrip --scan-templates --report /tmp/p1-scan.txt  # per-protocol field-value coverage
nix run .#proto-audit -- roundtrip --corpus-sample 300                         # corpus PDML → PacketIR

# Phase 3 (implemented)
nix run .#proto-audit -- crosscheck --pcap pcap_templates/dns.pcap            # P1 vs P2 agreement, one file
nix run .#proto-audit -- crosscheck --pcap <f> --protocol DNS                 # one protocol's target layer
nix run .#proto-audit -- crosscheck --gold-scan --report /tmp/p3.txt         # Gold-tier acceptance scan

# Phase 4 (implemented)
nix run .#proto-audit -- roundtrip --pcap pcap_templates/dns.pcap --stage serialize   # value-driven round trip
nix run .#proto-audit -- roundtrip --proto all --gate 80                              # acceptance gate

# Phase 5 increment 2 (implemented)
nix run .#proto-audit -- roundtrip --synthesize-fixtures --dry-run                  # which stub templates would be regenerated
nix run .#proto-audit -- roundtrip --synthesize-fixtures --output pcap_templates     # regenerate them in place
nix run .#proto-audit -- roundtrip --proto FC_ELS_FLOGI                            # decode-as round trip of one fixture

# Phase 3–4 (once implemented)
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
