# Validation Strategy

## Validation Approaches

Proto-audit has access to protocol definitions from 9 independent sources and
a PCAP corpus of 624 real-world packet captures. This creates a matrix of
validation approaches, from lightweight cross-source checks to full round-trip
wire-level verification. The table below enumerates all approaches, which are
implemented, and what each proves.

### Overview Matrix

| # | Approach | Direction | What it proves | Status |
|---|----------|-----------|---------------|--------|
| 1 | Cross-source field agreement | — | Multiple independent implementations agree on field layout | **Implemented** |
| 2 | Synthetic round-trip | IR → PCAP → tshark → IR | Generated wire bytes parse back to same IR (bit-level correctness) | **Implemented** |
| 3 | Corpus PDML extraction | corpus PCAP → tshark → IR | tshark's dissection of real traffic produces fields matching our IR | **Implemented** |
| 4 | Corpus cross-source parse | corpus PCAP → {tshark, scapy} → compare values | Multiple parsers agree on real traffic (strongest agreement signal) | **Implemented** |
| 5 | Generated vs corpus PCAP | IR → PCAP vs corpus PCAP | Our generated packets are structurally valid (same framing as real traffic) | **Implemented** |
| 6 | Corpus round-trip | corpus PCAP → IR → PCAP → compare | Real traffic survives IR round-trip (lossless representation) | **Implemented** |
| 7 | Per-source PCAP parse | corpus PCAP → source parser → verify | Each extractor correctly parses real packets (extractor fidelity) | **Implemented** (tshark + native P2) |
| 8 | Generated PCAP multi-parse | IR → PCAP → {tshark, scapy, ...} → IR | Generated packets are valid across multiple dissectors | **Implemented** (tshark + native P2 pair) |

### Approach Details

#### 1. Cross-Source Field Agreement (Implemented)

**Command:** `proto-audit audit --sources tshark,libpcap,kernel,scapy`

Extracts the same protocol from multiple independent sources and compares
field definitions by (offset, size). No PCAP needed — purely structural.

- **Structural match**: same bit offset + size (field position agreement)
- **Semantic match**: also same type and endianness
- **Split**: overlapping but different field boundaries
- **Missing**: field in one source but not another

See [Field Matching](field-matching.md) for details on the comparison algorithm.

**What it proves:** Independent implementations agree on where fields are.
When tshark, libpcap, and the kernel all place `src_port` at offset 0 with
16 bits, we have high confidence that's correct.

**Validation tier:** Silver (2+ sources agree on at least one field).

#### 2. Synthetic Round-Trip (Implemented)

**Command:** `proto-audit validate --proto TCP`

The strongest single-source validation. Generates a PCAP from the IR, feeds
it to tshark (an independent dissector), extracts the result back to IR,
and compares.

```
IR  ──→  serialize  ──→  PCAP file  ──→  tshark -T pdml  ──→  IR'
                                                                │
                          comparator  ←─────────────────────────┘
```

**What it proves:** Our IR field definitions are bit-level correct — the wire
encoding we produce is parsed identically by an independent implementation.

**Validation tier:** Gold (round-trip validated).

**Coverage:** all 497 curated protocols are routable and tshark dissects
every one of them: **436 pass, 57 fail, 4 uncompared** (measured by the
gate, below). HTTP3 and OPC_DA are decoded by our own Lua
dissectors loaded into every tshark invocation (`PROTO_AUDIT_LUA_DIR`,
see [Protocol Dissectors](dissectors.md) and `specs/INDEX.md`): 75
protocols across 17 families had no stock Wireshark 4.6 dissector for
their wire format, and all of them now round-trip through the Lua layer
(the SRP (10), SSP/SAS/ATA (8), port-table trio GUE/NATS/NETCONF (3),
Falcon (9), DSA/EDSA (2), the application family Phonet, AIS, ACME,
EST, RMON (5), and the namespaced HTTP3 + port-less OPC_DA pair).
Verdicts and the gate are described under [Verdicts](#verdicts).

**Gate:** `nix build .#proto-audit-validate-all` runs the same command
through the wrapper (the default environment every other gate sees) and
requires the non-passing set to equal the checked-in list
`samples/proto_audit/validation_failures`. A protocol that starts
failing fails the build; so does a list entry that passes or no longer
exists, which keeps the list exact.

See sections below for protocol stack construction, field defaults, and
limitations.

#### 3. Corpus PDML Extraction (Implemented)

**Command:** `proto-audit audit --sources tshark --tier curated`
(with `PROTO_AUDIT_PCAP_CORPUS` set)

Extracts protocol fields from real-world PCAPs via tshark PDML, then
compares against our IR from other sources.

```
corpus PCAP  ──→  tshark -T pdml  ──→  IR  ──→  compare with libpcap/kernel/scapy IR
```

**What it proves:** tshark's dissection of real traffic matches our
structural understanding from other sources.

**Current corpus:** 624 PCAPs (166 PacketLife + 458 Wireshark samples),
covering 305 unique dissectors. Pre-extracted to PDML XML at Nix build time.

**Fallback chain for curated tshark audit:**
1. `combo.pcap` PDML (generated test traffic — highest fidelity, limited protocols)
2. Corpus PDML (real traffic — broad coverage)
3. tshark registry (field metadata from `tshark -G fields` — approximate offsets)

#### 4. Corpus Cross-Source Parse (Implemented)

**Command:** `proto-audit corpus-parse --pcap <file.pcap>`

Parses the same PCAP through both tshark (PDML XML) and Scapy (`rdpcap()`),
then compares field values at the value level for each protocol layer.

```
corpus PCAP  ──→  tshark -T pdml  ──→  field values  ──┐
                                                        ├── compare_field_values()
corpus PCAP  ──→  scapy rdpcap   ──→  field values  ──┘
```

**What it proves:** Two independent dissectors agree on actual parsed values
from real traffic — the strongest cross-verification signal.

Value comparison uses normalization: hex values (0x prefix) are parsed to
integers, case is ignored, and integer representations are unified before
comparison. Reports per-layer agreement/disagreement.

**Validation tier:** Strengthens Silver confidence (2+ sources agree on values,
not just layout).

#### 5. Cross-Generator Round-Trip (Implemented)

**Command:** `proto-audit crossgen --proto TCP --target all`

Generates code from IR through each code generator, re-extracts from the
generated code through the corresponding extractor, and compares to the
original IR.

```
IR  ──→  generate_etherparse()  ──→  Rust struct  ──→  parse_etherparse_struct()  ──→  IR'
IR  ──→  generate_proto_def()   ──→  C header     ──→  parse_kernel_struct()      ──→  IR'
IR  ──→  generate_scapy()      ──→  Python class  ──→  scapy_dump.py --extra     ──→  IR'
                                                                                       │
                                         comparator  ←─────────────────────────────────┘
```

**What it proves:** Code generators produce output that parses back to the
same IR — verifying generator fidelity without external tools (for C and
etherparse targets).

Targets: `etherparse` (pure Rust, no runtime), `c` (pure text, no runtime),
`scapy` (requires Python), `pcap` (delegates to `validate`), `all`.

Batch mode: `crossgen --proto all` runs across all curated protocols.

#### 6. Corpus Round-Trip (Implemented)

**Command:** `proto-audit roundtrip --proto all --tier curated`
(CI gate: `nix build .#proto-audit-pcap-roundtrip`)

Real captures (hand templates, OMI market data, xtcp2 netlink captures) are
parsed by the native IR-driven parser (P2), re-serialized in preserve mode,
and compared byte-for-byte against the original file. Verdicts per protocol:
**ByteExact** (all records identical), FieldExact (all field values +
payload identical, undescribed framing bytes differ), Passthrough (byte
copy that never produced the target's own layer), Fail.

```
pcap ──→ P2 parse ──→ PacketIR layers ──→ preserve-serialize ──→ pcap'
                                                                │
                          byte-exact compare  ←─────────────────┘
```

**What it proves:** the IR representation is lossless for real traffic —
403 protocols measured, 338 ByteExact locally / 345 under the Nix gate
(the store's generated templates add protocol coverage), gated at 80%
plus a per-protocol no-regression check vs the checked-in
`roundtrip_cache.json` and a count ratchet (`roundtrip_baseline`).

#### 7. Per-Source PCAP Parse (Implemented: tshark + native P2)

**Command:** `proto-audit crosscheck --pcap FILE` (single capture,
`--protocol` filter) or `--gold-scan` (every Gold protocol's template;
`--gate 95` enforces the Phase 3 acceptance target)

Real captures are dissected by tshark (P1 oracle, PDML) and by the native
IR parser (P2); field values are joined on byte ranges and disagreements
reported. The gold-scan report ships in `nix build .#proto-audit-report`
(`crosscheck.txt` + `crosscheck.json`): ir-def-quality batch 12 — 557 Gold
protocols, 550 with templates, 315 compared both-sides-present,
1702/3108 field values agree (100.0% gate metric, gated by
`nix build .#proto-audit-crosscheck-gate`; up from 48.2% post-Phase 5,
59.6% batch 1, 74.3% batch 2, 79.0% batch 3, 99.6% batch 9, 100.0%
batch 10); 315 protocols fully explained, gaps 0, byte-mismatch 0,
sibling-covered 191, `per.*` framing 38, p2-only 189 (batch 12 gave
scapy's `ConditionalField` an IR model — `present_when`, a sequential
cursor layout in the walk — taking ICMPv4's union arms off the echo
template). `nix build .#proto-audit-variant-gate` adds the non-template
side: scapy rebuilds every conditional Gold template's layer once per
discriminator value (15 instances, 7 protocols) and each is crosschecked
the same way — 93/138 agree, gaps 0, gated at 100%. Batch 14 added a
second walk to the gold scan: the **targeted walk** names the row's
protocol as the walk's decode-as target (the counterpart of the decode-as
hints tshark already gets), so `_always` hops (UET-Entropy → PDS
prologue, EAPOL → EAP, HCI_ACL → L2CAP) and decode-as routes are
followed. The generic walk keeps the 100% gate; the targeted walk is
reported per row (`targeted` in `crosscheck.json`) and ratcheted by the
same gate — compared ≥ 508 rows (measured 509 of 550 templates; the
generic walk reaches 359), coverage ≥ 99.8% (shipped artifact 99.9%:
2892 agree, 2 gap fields, 0 byte mismatches), raising per batch until
it takes the gate. Batch 15 closed 385 of the 387 gap fields the
targeted walk started with (template-IR claims for the rows whose packet
the generic walk parses under another name, authored conditional walk
defs for 802.15.4 addressing / SCTP chunk bodies / the SRv6 segment
list, three routes, two templates — the plan's batch 15 row has the
measurements); the two survivors are QUIC Retry's token and integrity
tag, whose length is measured from the end of the packet.
`crosscheck --gold-scan --protocol P` measures one row. Debug aids:
`XCHECK_DEBUG=1` traces each packet's target-layer pairing on both walks,
`XCHECK_FIELDS=<canonical>` prints the paired layers' fields.
Scapy extraction over pcaps remains future work.

#### 8. Generated PCAP Multi-Parse (Implemented: tshark + native P2)

**Command:** `proto-audit validate --proto NAME` (generates, re-dissects
with tshark) plus `roundtrip --proto NAME` (re-parses with the native P2
parser and compares bytes)

Generated packets must survive both tshark's dissector and the native P2
parse→serialize path. Multi-source beyond the tshark+P2 pair (Scapy,
Kaitai) is future work.

#### 5. Generated vs Corpus PCAP (Implemented)

**Command:** `proto-audit framing [--proto NAME] [--tier curated] [--jobs N] [--output report.json]`

For every curated protocol with both a generated pcap (the same
template-first path `validate` uses) and corpus captures containing its
tshark layer, the `framing` command dissects both sides and compares the
**layer chain** — the encapsulation framing from the root to the target
layer. Value agreement is deliberately out of scope (approaches #1–#4
cover it): this approach measures structural validity, i.e. does our
generated packet ride the same encapsulation as real traffic.

Layer names are normalized before comparison: `geninfo`, `_ws.*`
pseudo-protocols and tshark's synthetic `fake-field-wrapper` are dropped,
and tshark names map to canonical where the name table knows them
(`eth` == `Ethernet`, `ip` == `IPv4`). The best pair across all generated
records × all corpus captures classifies the protocol:

| Tier | Meaning |
|------|---------|
| `exact` | the generated chain equals a corpus chain |
| `corpus_outer` | the generated chain is the tail of a corpus chain (real traffic adds outer encapsulation) |
| `generated_outer` | a corpus chain is the tail of the generated chain |
| `partial` | shared suffix of >= 2 layers (divergent middles) |
| `diff` | only the target layer itself agrees |
| `no_layer` | tshark did not dissect the target in our generated pcap |
| `no_corpus_layer` | the target never appears in the sampled corpus packets |

The compared layer is the first candidate actually present in the
generated PDML, in `validate`'s own resolution order (name-table entry,
decode-as tail, PDML alias) — so RTP_OPUS compares its rtp chain (the
opus payload layer needs SDP negotiation), GRE_WCCPv2 its gre chain,
DoT its tls chain and MPLS_PW_ETH its mpls chain.

Current baseline (corpus PDML 308 dissectors; 460 candidates, 246 with
corpus captures): **196 exact (79.7%), 18 partial, 26 diff, 0 no_layer,
6 no_corpus_layer**. The 26 diffs are three honest structural classes: 12
InfiniBand-family protocols whose only corpus capture uses the ERF link
type (our RoCEv2/ethernet framing is the standard deployment), 7
UpperPDU-only protocols (BLE_LL, H225, OCSP, RANAP, Radiotap, SMTP, WoL)
whose generated frames use the exported-pdu encapsulation while the
corpus captured the full real stack (SMTP, OCSP and Radiotap previously
belonged here; their templates are real encapsulations now — SMTP
eth/ip/tcp 25, OCSP HTTP-wrapped on 80, Radiotap DLT 127), and 10
protocols whose only corpus
capture uses a different (equally valid) framing (VRRP_IPv6's capture is
IPv4-framed, ESP's is AH-tunneled, BACnet's is Arcnet, DoH's is plain
UDP DNS, ATM's is Ethernet-LLC). The 18 partials share the target + >=1
real parent (FC family over the corpus's fabric framing, TCAP/ISUP
telephony stacks, SixLoWPAN/Zigbee-NWK radio stacks). The 6
no_corpus_layers are layers the summary lists but whose 5-packet samples
never contain (gRPC family, NTLMSSP, S7COMM, SDP). This is a report,
not a gate: framing differences are expected wherever a template wraps a
protocol in a convenient encapsulation.

---

## Implementation Status Summary

| Approach | Protocols | Tier | Quality |
|----------|-----------|------|---------|
| Cross-source agreement | 36 Silver-tier | Silver | High confidence on agreed fields |
| Synthetic round-trip | 497 curated (all routable, all dissected) | Gold (dissected) | 436 pass, 57 fail, 4 uncompared; gated against `validation_failures` |
| Corpus PDML (tshark) | 305 dissectors from 624 PCAPs | Silver | Real traffic, single parser |
| Corpus cross-source | tshark + Scapy value comparison | Silver+ | Real traffic, two parsers |
| Cross-generator round-trip | C, etherparse, Scapy, PCAP | Gold | Generator fidelity verified |
| Corpus round-trip | 403 protocols with pcaps | Gold (ByteExact) | 338/403 ByteExact locally, 345 under the Nix gate; ratcheted + regression-gated |
| Per-source PCAP parse | tshark + native P2 | Silver+ | Byte-range-joined value agreement on real captures |
| Generated PCAP multi-parse | tshark + native P2 | Silver | Generated bytes survive both dissectors |
| Generated vs corpus | 246 with corpus captures | 193 exact (78.5%) | Structural validity: framing matches real traffic |

---

## Validation Tiers

The system assigns a quality tier to each protocol based on the strongest
validation it has passed:

| Tier | Criteria | Count | Meaning |
|------|----------|-------|---------|
| **Gold** | `validate` ran and tshark dissected the generated packet (`validation_cache.json`) | 557 | Round-trip executed; see the status for whether fields agree |
| **Silver** | 2+ independent sources agree on field layout | 27 | Independent structural agreement |
| **Bronze** | Single source, self-consistent (offsets monotonic, no gaps) | 37 | Extractable but unverified |
| **Unvalidated** | No extractable fields yet | 13 + ~8,100 discovered | Discovered but not verified |

A protocol can hold multiple tiers simultaneously (e.g., Gold from round-trip
AND Silver from cross-source). The displayed tier is the highest achieved.

**Important distinction:** Gold says the round-trip was executed — a PCAP
was generated from the IR and tshark dissected the target layer. It does
not say the fields agree; that is the validation *status* (below). The
cache tier is never downgraded by a later run, so a protocol stays Gold
once dissected: DTLS is Gold with 0 of 20 fields agreeing.

---

## Synthetic Round-Trip Details

### Protocol Stack Construction

The `STACK_ROUTES` table and `LINK_ROOTS` define encapsulation paths for **205
protocols** across multiple link types and dispatch layers.

#### Link-Layer Roots (18 DLTs)

| Root | DLT | Protocols Rooted Here |
|------|-----|-----------------------|
| Ethernet | 1 | ~120 (L2/L3/L4/tunnel) |
| Ethernet_802_3 | 1 | LLC → STP, ISIS; SNAP → CDP |
| HCI | 187 | HCI_CMD, HCI_ACL → L2CAP → BT_ATT, BT_SMP |
| IB_LRH | 247 | IB_GRH, IB_BTH → DETH, RETH, AETH, RDETH, AtomicETH, ImmDt, MAD |
| CAN / CAN_FD / CAN_XL | 227 | Standalone leaf roots |
| IEEE802.11 | 105 | Standalone leaf root |
| IEEE802154 | 195 | Zigbee_NWK → Zigbee_APS |
| Netlink | 253 | GenNetlink → NLAttr |
| SLL / SLL2 | 113 / 276 | Standalone leaf roots |
| PPP / ATM / FC / ERF / MPEG_TS | 9/11/224/197/243 | Standalone leaf roots |
| UpperPDU | 252 | BT_RFCOMM, BT_BNEP, BT_SDP, BT_AVDTP, SCSI, iSER, NTLMSSP, OCSP, Phonet, MCTP, X25, DSA |

#### Verdicts

`validate` compares the IR with the definition tshark produces from the
generated packet. Every field of each side is placed at its bit offset
and size, and a field that overlaps fields of the other side without
matching any is a mismatch. A mismatch is *covered* when the two sides
describe the same bits with different boundaries — one side's field is
tiled exactly by fields of the other, or both cover the same region.

| Status | Meaning |
|--------|---------|
| `pass` | at least one field was compared and every mismatch is covered |
| `fail` | at least one mismatch is not covered |
| `uncompared` | the IR has no fields, so there is nothing to compare |
| `no_dissect` | the PCAP was generated but tshark did not produce the target layer |

`validate --proto all` and one process per protocol give identical
results for all 497 curated protocols. (`--proto all` used to run a
second, simpler comparison that reported every protocol as passing;
it runs the same code as the single-protocol path now.) The validator
is deterministic: repeated runs in one environment do not differ, and
the gate runs in the wrapper's environment so it measures what
`nix run .#proto-audit -- validate` measures.

Of the 436 passes, 336 match every compared field exactly and 100 pass
through covered splits (tshark and the IR draw different boundaries for
the same bits, as in the IPv6 traffic class and flow label: the kernel's
`struct ipv6hdr` splits the word into `priority` (4 bits) and
`flow_lbl` (24), tshark into `tclass` (8) and `flow` (20)).

**The 57 failures** (`samples/proto_audit/validation_failures`) are two
families:

- **34 protocols where tshark decodes less than the IR defines**, or
  decodes the layer under a different field structure: the iSCSI family
  (8), UET (4), the FC and IB families, GOOSE, RSVP, Modbus TCP, SNMP
  and others. In 35 of the 57 tshark reports fewer fields than the IR
  has; `fields_missing` in the JSON names them.
- **23 protocols whose IR is byte-coarse about bit-fields** (RTCP,
  gRPC, Cassandra, Zigbee, iSCSI, FCP and others). Their IR was built
  from a tshark template, where a sub-byte field is given the byte
  span tshark reports for it: `rtcp.version` is 2 bits but the IR says
  8. The round-trip side places the same field by its bit diagram, so
  the comparison now sees the difference. Making the IR bit-precise
  for template-derived protocols is open work.

**The 4 uncompared** (DTLS_13, DoT, Elasticsearch, NNTP) have a
zero-field IR: there is a definition but no fields to compare.

The causes of the 57 are written up, with what a patch would change,
in the [Discrepancy Log](discrepancies.md).

The JSON output of both paths carries, per protocol: `status`,
`fields_agree`, `total_fields`, `fields_mismatch`, `covered_splits`,
`uncovered_mismatches`, `ir_fields` and `tshark_fields`; the
single-protocol form adds `audit.field_comparisons` with each
mismatch and its side.

### Field Value Defaults

When serializing, fields are assigned values in priority order:

| Priority | Source | Example |
|----------|--------|---------|
| 1 | Stack route override | `ether_type=0x0800` for IPv4 child |
| 2 | `default_value` on FieldDef | `version=4` on IPv4 |
| 3 | Type-based default | `Ipv4Addr` src → `10.0.0.1`, dst → `10.0.0.2` |
| 4 | Type-based default | `MacAddr` src → `02:00:00:00:00:01`, dst → `02:00:00:00:00:02` |
| 5 | Type-based default | `Ipv6Addr` src → `fd00::1`, dst → `fd00::2` |
| 6 | Zero | All other fields |

### Embedded Protocol Definitions

The PCAP generator uses embedded `ProtocolDef` structs for encapsulation
protocols (Ethernet, IPv4, IPv6, UDP, TCP, GRE, etc.). These have field names
matching `STACK_ROUTES` dispatch field names (e.g., `ether_type` not `h_proto`).
Embedded protos take priority over extracted IR to ensure stack construction works.

### Limitations

- **Minimum fixed headers only** — variable-length options (TCP options,
  IPv4 options) are not generated; only the minimum header is serialized.
- **TCP/UDP checksums left at zero** — tshark still dissects the packet
  correctly; it flags the checksum as invalid but parses all fields.
- **Not all protocols have tshark dissectors** — if tshark cannot dissect
  the target layer, `validate` reports `no_dissect` rather than a false
  pass. None of the 497 curated protocols is in that state.
- **UpperPDU dissection quality varies** — protocols routed via DLT=252
  rely on Wireshark's Upper PDU TLV preamble; tshark may not dissect all
  fields as richly as it would from a native encapsulation.

---

## PCAP Corpus

The corpus is built at Nix evaluation time from hash-pinned sources:

| Source | Files | Protocols | Notes |
|--------|-------|-----------|-------|
| PacketLife.net | 166 | ~80 | Clean single-protocol captures |
| Wireshark SampleCaptures | 458 | ~250 | Community-curated from Wireshark wiki |
| **Total** | **624** | **305 unique** | Pre-extracted to PDML at build time |

Nix pinning ensures reproducibility: each source is fetched via
`fetchFromGitHub` with a commit hash and NAR hash. The corpus derivation
(`pcap-corpus`) runs `tshark -T pdml -c 5` on each file and stores the
XML output, plus a `corpus_summary.json` index.

---

## Usage

```bash
# Synthetic round-trip validate a single protocol
nix run .#proto-audit -- validate --proto TCP

# Round-trip validate all 497 curated protocols
nix run .#proto-audit -- validate --proto all

# The gate: fails unless the non-passing set equals validation_failures
nix build .#proto-audit-validate-all

# Keep the generated PCAP for inspection
nix run .#proto-audit -- validate --proto IPv4 --keep-pcap /tmp/ipv4.pcap

# Cross-source audit (uses corpus PDML + registry fallback)
nix run .#proto-audit -- audit --sources tshark,libpcap --tier curated --compact

# Generate a PCAP file directly (without round-trip)
nix run .#proto-audit -- generate --proto TCP --target pcap -o tcp.pcap

# Preview packet hex dump
nix run .#proto-audit -- generate --proto TCP --target pcap --dry-run

# Machine-readable JSON output
nix run .#proto-audit -- validate --proto UDP --json

# Cross-generator round-trip verification
nix run .#proto-audit -- crossgen --proto IPv4 --target all
nix run .#proto-audit -- crossgen --proto all --target etherparse

# Corpus cross-source parsing (tshark vs Scapy)
nix run .#proto-audit -- corpus-parse --pcap templates/dns.pcap
```

## Further Reading

- [Code Generation](code-generation.md) — all four generator targets (C, Rust, Scapy, PCAP)
- [Architecture](architecture.md) — system overview and data flow
- [Extractors](extractors.md) — tshark extractor that powers the round-trip
- [Field Matching](field-matching.md) — comparison algorithm details
