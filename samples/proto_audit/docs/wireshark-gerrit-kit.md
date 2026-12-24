# Wireshark submission kit (Phase 2 close-out)

Status: **all nine ported families are gated locally** (34 of 39
plugin-pack protocols — see
[wireshark-upstream-plan.md](wireshark-upstream-plan.md) Phase 2).
This page consolidates, per packet, everything a submission needs so
the upstream process is a checklist rather than archaeology.

**Upstream re-check 2026-12-24** (master, the 4.7-dev tree — our
audit pins 4.6.4): three of the nine were landed upstream AFTER our
4.6.4 pin, so their MRs are dead — the kit's remaining scope is six
families:

| family | upstream status (master) |
|---|---|
| GUE | **taken** — `packet-gue.c` added 2026-08-19 (variant handling, Linux private flags, REMCSUM; ships in 4.8) |
| NATS | **taken** — `packet-nats.c` added 2025-11-17 (full wire protocol, 47 KB — far past our INFO-banner scope) |
| DSA/EDSA | **taken** — `packet-dsa.c` added 2026-11-18 (both DSA and EDSA via new `WTAP_ENCAP_DSA`/`WTAP_ENCAP_EDSA` — exactly the wtap-encap registration our discussion point speculated about) |
| NETCONF, Phonet, AIS, SRP, SAS/ATA, Falcon | still gaps — the six MRs below |

First-steps item 3 (the gsm_ipa/4222 port-squat question) is moot:
upstream NATS on 4222 resolves it.

## Submission mechanics

Wireshark moved from Gerrit to **GitLab merge requests**
(<https://gitlab.com/wireshark/wireshark>, `master` branch) — the
plan's older "Gerrit" language means that. Per submission:

1. Account on <https://gitlab.com> + the
   [developer docs](https://www.wireshark.org/docs/wsdg_html_chunked/)
   build environment (`tools/prepare.py` / cmake).
2. Fork or branch, place the dissector in `epan/dissectors/`, add it
   to `epan/dissectors/CMakeLists.txt` (and the registrar
   registration `register_dissect_foo`/`proto_register_foo` /
   `proto_handoff_foo` trio via `make-dissector-reg.py` or the
   CMake macro, per current tree style).
3. **Adapt, don't copy blind:** our `wireshark-c/packet-*.c` files
   are written to compile as both in-tree dissectors (all functions
   and headers per `doc/README.dissector`) and plugin glue
   (`*-plugin.c` — never submit the glue; upstream gets only
   `packet-*.c` + CMakeLists entry).
4. Attach a **sample capture** to the
   [Sample Captures wiki](https://gitlab.com/wireshark/wireshark/-/wikis/SampleCaptures)
   and reference it in the MR description.
5. MR description notes: registration facts (port/encap/name),
   spec + licensing, and the discussion points below.

The §3 acceptance gate (`nix build .#proto-audit-<family>-plugin`,
[nix/proto-audit-c-plugin.nix](../../nix/proto-audit-c-plugin.nix))
stays our pre-submission check: validate Gold, roundtrip byte_exact
where template-backed, PDML byte-identical to the Lua reference.

## Suggested submission order

Least to most contentious — each MR de-risks the next
(re-ordered 2026-12-24 after the upstream re-check; the taken
families are struck through):

1. **NETCONF** (RFC, IANA port — package prepared in
   [upstream/wireshark/netconf/](../upstream/wireshark/netconf/))
2. **Phonet** (kernel-specified format; encap question)
3. **AIS** (encap/naming question)
4. ~~**GUE** (RFC, IANA port, clean fit)~~ — taken upstream 2026-08-19
5. ~~**NATS** (takes port 4222 back from gsm_ipa)~~ — taken upstream
   2025-11-17 (and the gsm_ipa squat question with it)
6. ~~**DSA/EDSA** (ethertype + name registration)~~ — taken upstream
   2026-11-18
7. **SRP** (dotted `scsi.srp` name, T10 implement-not-copy)
8. **SAS SSP/ATA FIS** (biggest single file; T10/T13)
9. **Falcon** (biggest family, unassigned port, non-standard
   registration — submit last with the most complete evidence)

Re-run the gap check before each submission — this list went stale in
under a year (`git ls-tree origin/master epan/dissectors/` or the
GitHub mirror contents API); anything new on master kills an MR as
fast as a reviewer finding it.

## Per-packet kit

### 1. GUE — ~~`packet-gue.c` → `epan/dissectors/packet-gue.c`~~

**TAKEN UPSTREAM 2026-08-19** (`packet-gue.c` on master; variant
handling, Linux private flags, REMCSUM). Kept for the record.

- **Registration**: `dissector_add_uint("udp.port", 6080, …)` —
  RFC-assigned; inner dispatch via `ip.proto`.
- **Spec**: RFC 8926 (vendored notes in [specs/gue.md](../specs/gue.md));
  Linux `include/net/gue.h` cross-check.
- **Capture**: `wireshark-plugin/captures/gue.pcap` (no roundtrip
  template — no_template in the baseline; PDML gate runs on this one).
- **Commit message**: `GUE: add dissector for Generic UDP Encapsulation
  (RFC 8926)`.
- **Discussion points**: none significant — RFC text, IANA port.

### 2. NETCONF — `packet-netconf.c` → `epan/dissectors/packet-netconf.c`

**Next up (first MR)** — full package prepared in
[upstream/wireshark/netconf/](../upstream/wireshark/netconf/)
(SUBMIT.md = the GitLab step-by-step, MR-DESCRIPTION.md = the MR
text, the banner capture, and the dissector file).

- **Registration**: `dissector_add_uint("tcp.port", 830, …)`.
- **Spec**: RFC 6242 (vendored in [specs/](../specs/INDEX.md)).
- **Capture**: `pcap_templates/netconf.pcap` (SSH banner frame).
- **Commit message**: `NETCONF: add dissector for the SSH transport
  banner (RFC 6242 §5)`.
- **Discussion points**: a real submission should grow base:1.0 EOM
  (`]]>]]>`) and chunked-framing dissection beyond the banner — ours
  models the banner prefix only (say so in the MR; scope it honestly).

### 3. Phonet — `packet-phonet.c` → `epan/dissectors/packet-phonet.c`

- **Registration**: name only (`register_dissector("phonet", …)`) —
  stock has no wtap encap either.
- **Spec**: Linux `include/uapi/linux/phonet.h` (GPL-2.0 — attribute;
  Wireshark GPLv2-compatible).
- **Capture**: `pcap_templates/phonet.pcap` (Exported PDU).
- **Commit message**: `Phonet: add dissector for the Nokia PaHo
  protocol`.
- **Discussion points**: should stock add a LINKTYPE/wtap encap for
  raw Phonet (check libpcap's linktype registry), and does upstream
  want the payload sub-tree kept conditional as ours is?

### 4. AIS — `packet-ais.c` → `epan/dissectors/packet-ais.c`

- **Registration**: name only — verified stock 4.6 registers no `ais`
  protocol (AIVDM/AIVDO sentence dissectors live under other names).
- **Spec**: ITU-R M.1371-5, Annex 2 (implement-not-copy; cite, don't
  quote).
- **Capture**: `pcap_templates/ais.pcap` (Exported PDU).
- **Commit message**: `AIS: add dissector for the raw M.1371 Message 1
  position report`.
- **Discussion points**: whether the raw payload belongs behind
  `ais.m1371` (dotted, next to the sentence dissectors) or a new
  encap; stock reviewers may also want the message 2/3 variants we
  don't model.

### 5. NATS — ~~`packet-nats.c` → `epan/dissectors/packet-nats.c`~~

**TAKEN UPSTREAM 2025-11-17** (full wire protocol, 47 KB — our
INFO-banner scope is subsumed). Kept for the record; the gsm_ipa
4222 squat question is resolved by it.

- **Registration**: `dissector_add_uint("tcp.port", 4222, …)` — IANA
  assigns 4222 to NATS; the plugin registers after the built-ins and
  takes the port back from gsm_ipa (A-bis over IP), which squats it
  (ip.access never registered 4222).
- **Spec**: NATS wire spec (<https://nats.io> — public).
- **Capture**: `pcap_templates/nats.pcap` (server INFO greeting).
- **Commit message**: `NATS: add dissector for the NATS wire protocol`.
- **Discussion points**: file the gsm_ipa squat separately
  (first-steps item 3) — MR reviewers will find it; the Info-column
  fallback for unknown ops is deliberately simple.

### 6. DSA/EDSA — ~~`packet-dsa_edsa.c` → `epan/dissectors/packet-dsa_edsa.c`~~

**TAKEN UPSTREAM 2026-11-18** (`packet-dsa.c`: both DSA and EDSA on
new `WTAP_ENCAP_DSA`/`WTAP_ENCAP_EDSA` — the wtap-encap registration
this section's discussion point speculated about). Kept for the
record.

- **Registration**: EDSA on `ethertype` 0xDADA; DSA by exported_pdu
  name only (original-mode DSA frames have no ethertype — the tag
  occupies the slot).
- **Spec**: Linux `net/dsa/tag_dsa.c` (GPL-2.0 — attribute) and
  Marvell documentation; our 10-byte model vs the kernel's 8-byte EDSA
  documented in [specs/dsa.md](../specs/dsa.md).
- **Captures**: `pcap_templates/dsa.pcap`, `pcap_templates/edsa.pcap`.
- **Commit message**: `DSA: add dissectors for the Marvell DSA and
  EDSA tags`.
- **Discussion points**: whether upstream wants a dedicated wtap
  encap for tag-at-L2 DSA (a real DSA frame is DLT-less), and the
  model-length delta vs the kernel's EDSA.

### 7. SRP — `packet-srp.c` → `epan/dissectors/packet-srp.c`

- **Registration**: `register_dissector("scsi.srp", …)` — dotted name
  per Wireshark's SCSI sub-protocol convention; short name `SCSI RDMA`
  (stock "SRP" is the H.324 SRP); column text "SRP" via `col_set_str`.
- **Spec**: T10 SRP r16a (not redistributable — implement-not-copy,
  like the existing Wireshark T10 dissectors).
- **Captures**: `pcap_templates/srp_*.pcap` (all ten IU layouts —
  the strongest single-family evidence set in the kit).
- **Commit message**: `SRP: add SCSI RDMA Protocol dissector
  (scsi.srp)`.
- **Discussion points**: the short-name collision itself (drop/keep
  H.324 SRP's short name); whether the guarded-add truncation
  semantics (silent drop, matching Linux's early bail) is what
  upstream wants or expert-info guards.

### 8. SAS SSP/ATA FIS — `packet-sas_ata.c` → `epan/dissectors/packet-sas_ata.c`

- **Registration**: name only (exported_pdu); short names avoid the
  stock "SSP" (Scripting Service Protocol) — no field collision
  (stock's are `ssp.message_*`).
- **Spec**: T10 SAS-3 + T13 Serial ATA (implement-not-copy).
- **Captures**: `pcap_templates/ssp_*.pcap`, `sas_identify.pcap`,
  `ata_h2d_fis.pcap`, `ata_d2h_fis.pcap`.
- **Commit message**: `SAS: add SSP IU and ATA FIS dissectors`.
- **Discussion points**: whether the ATA FIS types split into a revived
  `packet-ata.c` (the plan's original note) instead of living in
  `packet-sas_ata.c`; Linux `include/scsi/sas.h` attribution
  (GPLv2-compatible).

### 9. Falcon — `packet-falcon.c` → `epan/dissectors/packet-falcon.c`

- **Registration**: `dissector_add_uint_with_preference` on udp 7777
  (changeable preference — IANA has not assigned it; cite the OCP-NET
  Falcon Rev 0.9 doc), plus per-message sub-layer dispatch.
- **Spec**: OCP-NET Falcon Rev 0.9 (public).
- **Captures**: `pcap_templates/falcon_*.pcap` (7 templates) +
  `wireshark-plugin/captures/falcon_*_ov.pcap` (2 degenerate cases).
- **Commit message**: `Falcon: add dissector for the OCP-NET Falcon
  RDMA transport`.
- **Discussion points**: port 7777 unassigned (decode-as-only vs
  preference — preference is what our gate asserts); layer
  granularity for the sub-message types.

## Post-submission

- Every reviewer request lands back here as a Lua/C change first
  (the §3 gate re-runs), then a patchset update — the repo keeps
  being the source of truth.
- `dissectors.md` rows move from "Lua + gated C" to "upstreamed"
  as MRs merge.
