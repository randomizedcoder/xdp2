# Discrepancy log

Findings from measuring the tools against each other, kept so that each one
can be patched without re-discovering it. Every entry states how it was
reproduced, where the cause is, and what the patch would change. Figures are
from the gate environment on the commit that added the entry.

## Open

### D1. `crosscheck --gold-scan` gives different figures on every run

**Symptom.** The same binary in the same environment reports different
agreement totals run to run. Three consecutive runs of
`proto-audit crosscheck --gold-scan`: generic walk agree 2022, 2024 and
2028 of 3577 fields; targeted walk agree 2896, 2888 and 2902; the
`IB LRH` row alternates between 4 and 8 agreeing fields, `HCI_ACL`
between 2 and 4. The gate
`proto-audit-crosscheck-gate` passes each time, but its "compared ≥ 508"
floor was met with 509, one row of margin.

**It is not the binary.** `main`'s own binary reproduces it, and a scan run
with one worker (`PROTO_AUDIT_WORKERS=1`) is stable — and reports *more*
agreement than any parallel run (`HCI ACL` and `HCI_ACL`: 8 of 8 fields,
against 6 or 4 of 8 in parallel). The published crosscheck figures are
single samples of a wobbling measurement, and all of them are low.

**Cause 1 — the def memo is keyed by routing key, the build by spelling.**
`P2Context::def_candidates` (`src/packet_parser.rs`) memoises IR
candidates under `route_key`. Every source resolves by exact name, so the
two spellings of one protocol build different sets: `HCI_ACL` finds the
kernel def (2 fields), `HCI ACL` finds a 4-field def. Two rows sharing a
template run on parallel threads and both build the same key; the thread
that builds the poorer set still uses it for its own row (the existing
"richest wins" guard protects only the cache). With one worker the
canonical spelling is always processed first (it sorts first), so the
poorer build is never used.

**Cause 2 — a name comparison depends on which spelling won the race.**
`decode_as_fallback` (`src/packet_parser.rs`) tries the target's
candidate defs and skips any whose `name` equals the current layer's
name, compared as exact strings. The memo returns whichever spelling's
def objects were stored first, so the current layer's name is decided by
scheduling. For `IB LRH` the list is an 8-field def and a 4-field def:
when the current layer carries the 8-field def's name, that def is
skipped and the row gets 4; otherwise it is tried and the row gets 8.
The walk already compares by routing key elsewhere for this reason
(`parse_packet_as`, "the target arrives in the table's spelling").

**Reproduce.** `PROTO_AUDIT_WORKERS=16 proto-audit crosscheck --gold-scan
--protocol "HCI ACL"` six times: the total alternates between 6/8 and
4/8. With `PROTO_AUDIT_WORKERS=1` it is 8/8 every time.

**Patch direction.** Build the table's canonical candidates as well as
the requested spelling's in `def_candidates`, and compare by routing key
in `decode_as_fallback`. A prototype of both changes
(`/tmp/b18-crosscheck-race-prototype.diff`) made four full local runs
identical (generic 1623/2783, targeted 2148, no row differences).

**Decision the patch needs.** The second change removes a richer decoding
that only ever arose from two sibling defs having different spellings:
`IB LRH` settles at 4 agreeing fields (the kernel def) rather than 8 (a
sibling def), and the local scan at 1623 rather than 1627. Whether the
walk should deliberately choose the richer def for a target layer is a
walk-quality question; it should be decided in the patch, not left to
scheduling. Re-measure every figure quoted from the gold scan afterwards.

### D2. Twenty-three IR definitions are byte-coarse about bit-fields

**Symptom.** `validate` fails 23 protocols whose IR came from a tshark
template: `AVTP`, `Cassandra`, `DSA`, `EDSA`, `FCP`, `HCI ISO`,
`RTCP_RR`, `RTCP_SR`, `RTP_OPUS`, `SSP_Frame_Hdr`,
`UET-PDS-RUD-ROD-Request`, `UET-SES-Rendezvous-Ext`, `Zigbee-APS`,
`Zigbee_ZCL`, `gRPC`, `iSCSI_Data_In`, `iSCSI_Login_Req`,
`iSCSI_Login_Rsp`, `iSCSI_Logout`, `iSCSI_Logout_Rsp`, `iSCSI_Reject`,
`iSCSI_SCSI_Rsp`, `iSCSI_TMF_Rsp`.

**Cause.** `to_protocol_def_with` (`src/extractors/tshark.rs`) gives
every field the byte span tshark reports for it. A sub-byte field then
claims a whole byte or word: `rtcp.version` is 2 bits but the IR says 8;
`rtp.version` likewise; DSA's `tag_hi` is 16 bits in the IR where tshark
has `cmd` (2), `tagged` (1), `dev` (5), `port` (5), `trunk` (1), `code`
(2). The round-trip side is now placed by its bit diagram
(`to_protocol_def_roundtrip`), so the comparison sees the difference;
before, both sides carried the same coarse span and the row passed.

**Patch direction.** Build template-derived IR with the diagram placement
(`to_protocol_def_mode(.., true)` in the IR-building path). It changes the
IR of every template-derived protocol that has a sub-byte field, so
generated C headers, Scapy classes and every gate baseline must be
re-measured in the same change.

### D3. Thirty-four IR definitions disagree with what tshark decodes

**Symptom.** `validate` fails 34 protocols for reasons other than D2:
`CAN_TP`, `FCOE`, `FC_NS_GPN_FT_Rsp`, `GENEVE_OPT`, `GOOSE`, `GVRP`,
`HCI`, `IB MAD`, `IB RDETH`, `IKEv2`, `M2PA`, `Modbus TCP`, `NVMe_TCP`,
`NVMe_TCP_R2T`, `RSVP`, `RTSP`, `SCTP_Chunk`, `SNMP`, `SRV6`, `STT`,
`UET-PDS-NACK-CCX`, `UET-PDS-RUD-ROD-Request-CC`,
`UET-SES-Request-Small`, `UET-SES-Request-Standard`, `WPA_EAPOL_Key`,
`iSCSI_Async`, `iSCSI_Data_Out`, `iSCSI_NOP_In`, `iSCSI_NOP_Out`,
`iSCSI_R2T`, `iSCSI_TMF`, `iSCSI_Text`, `iSCSI_Text_Rsp`, `iSER`.

**What is known.** In most of them tshark reports fewer fields than the
IR defines: `GOOSE` (IR 21 fields, tshark 5, 10 uncovered mismatches),
`GENEVE_OPT` (10 and 4), `RSVP` (10 and 6), `WPA_EAPOL_Key` (10 and 13,
20 uncovered). Why tshark stops short — the generated packet lacking the
structure a field needs, or the IR describing more than the fixed header
— was not investigated per protocol. `validate --proto NAME --json` lists
each uncovered mismatch under `audit.field_comparisons`.

**Patch direction.** Per protocol, one of two things once the cause is
known: a template whose packet exercises the fields the IR defines, or an
IR narrowed to the fixed header the wire format guarantees. Start with
`WPA_EAPOL_Key`, `UET-PDS-RUD-ROD-Request-CC` and `GOOSE`, which have
the most uncovered mismatches (20, 11 and 10).

### D4. IPv6: the kernel and tshark split one word differently

**Symptom.** `validate --proto IPv6` compares 10 fields; 5 agree exactly
and the traffic class (`priority` 4 bits against `ipv6.tclass` 8) and
flow label (`flow_lbl` 24 bits against `ipv6.flow` 20) do not. The row
passes only through covered splits.

**Cause.** The IR comes from the kernel's `struct ipv6hdr`, which splits
the first 32-bit word into `version` (4 bits), `priority` (4) and
`flow_lbl` (24 — it includes the ECN nibble). tshark follows RFC 2460:
`version` (4), `tclass` (8), `flow` (20). Neither tiles the other. Both
are deliberate descriptions of the same bytes.

**Decision.** Whether the IR should keep the kernel's split (it is what C
code under Linux sees) or the RFC's (what every other dissector uses) is
a source-preference choice, not a bug. Until it is made, the row's pass
should be read as "the bytes round-trip", not "the fields agree".

### D5. The validation cache's Gold tier does not mean the fields agree

**Symptom.** `validation_cache.json` holds `DTLS` as Gold with 0 of 20
fields agreeing and `WPA_EAPOL_Key` as Gold with 0 of 22.

**Cause.** `validate` writes the tier as Gold whenever tshark dissected
the layer, and `save_validation_result` (`src/commands/helpers.rs`)
never lowers a tier. The gold-scan and the report select rows by that
tier, so a failing row is still scanned — which is what the scan is for.

**Decision.** Leave the tier meaning "round-trip dissected" and say so
(`docs/validation.md` now does), or make it follow the status and accept
that the crosscheck gates scan fewer rows. The second needs the gate
floors re-measured. Not changed here.

## Resolved

- **Two validators.** `validate --proto all` ran a simpler comparison
  than `validate --proto NAME` and reported 497 of 497 passing where
  one process per protocol reported 35 failures. Both paths now share
  one implementation and agree on all 497. The "per-routing-key state"
  suspected in #74 was this.
- **The validate gate could not fail.** `proto-audit-validate-all`
  ignored its result and ran the bare binary with two environment
  variables, disagreeing with the wrapper's environment on 19 protocols.
  It now runs through the wrapper and fails unless the non-passing set
  equals `validation_failures`.
