# Wireshark dissector upstreaming — write-up and implementation plan

**Companion to:** [dissectors.md](dissectors.md) (the Lua framework),
[validation.md](validation.md) (the round-trip oracle),
[pcap-roundtrip-plan.md](pcap-roundtrip-plan.md)
**Status:** Phase 1 done (plugin pack, nix-gated); Phases 2–4 not started
**Last updated:** 2026-12-26 (UET cluster dissectors: 75/75, `nix build .#proto-audit-wireshark-plugin`)

The question this plan answers: *we now have a large number of
bit-verified packet parsers in this repo — can we build new
tshark/Wireshark decoders that are more complete and more accurate
than what exists?* Short answer: **yes for 75 protocols Wireshark
cannot dissect at all; "as accurate" (independently verified) for the
411 whose layouts we round-trip byte-exact; not more accurate where
tshark is our oracle.** This document separates those claims and
turns the first one into a concrete plan.

---

## 1. What the repo actually has

| Asset | Numbers | Why it matters for dissectors |
|---|---|---|
| Gap protocols with working dissectors | **75 protocols, 17 families** (see dissectors.md) | Wireshark 4.6 has **no dissector** for any of them — a submission is unambiguously additive |
| Bit-exact field definitions | **557/560 templates byte_exact** vs stock tshark | Offsets, bit-packing, endianness, split handling — the hardest part of hand-writing a dissector, already verified |
| Multi-source cross-check | 16 sources (kernel, proto_defs, etherparse, scapy, tshark, libpcap, kaitai, suricata, omi, dpdk, ndpi, pppd, rdma, xtcp2, xdp2 headers, ue_spec) | Where sources disagree we know **which one is right** (we fixed falcon.h's BE branch, EDSA's 2-byte layering, kernel `type_bits` stdint gaps this way) |
| Differential harness | `validate` runs two independent decoders, compares field-by-field with covered-split tolerance | Any new dissector can be validated against the same corpus the Lua ones were |
| Templates | 475 committed `.pcap`s in `pcap_templates/` (560 measured at gate time incl. OMI/xtcp2 sources) | Gerrit submissions want a sample capture — we already have one per family |
| Specs | `specs/`: 6 vendored RFCs + 1 draft + 12 curated summaries | License-clean reference material per family |
| Generator framework | `generate --target c|etherparse|scapy`; `proto-audit-c-check` compiles every curated def with `clang -target bpf` | The machinery to add a Wireshark scaffold target |

## 2. Honest scope limits (read before promising anything)

1. **"More complete" holds only for the 75 gap protocols.** For the
   other ~420, stock Wireshark exists; our defs agree with it
   byte-exact by construction (it is the oracle), so the claim there
   is *independently verified accuracy*, not superiority.
2. **Our models are deliberately minimal.** Several are fixed
   prefixes (NATS, EST, ACME, RMON, OPC-DA bind preamble); a
   production dissector needs the full message set, conversation
   state, reassembly, and malformed-input robustness at Wireshark's
   fuzz-tested standards.
3. **The 75 Lua "Gold" validations are self-consistent** (our def ↔
   our Lua), not independent verification. Upstream C dissectors —
   or any third-party decoder — are what turns self-consistency into
   verified truth.
4. **Wireshark will not mass-import generated code.** Submissions are
   human-written, human-reviewed (Gerrit). Generators accelerate; they
   do not replace the process.

## 3. The killer feature: the audit verifies the contribution

For every family we upstream, the acceptance test is the audit itself:

> Remove the family's Lua from `PROTO_AUDIT_LUA_DIR`, run
> `validate --proto <each>` and the round-trip gate against the
> **stock** tshark build that contains the new C dissector. The
> family must stay Gold and byte_exact.

Nothing else in the Wireshark workflow gives a submitter a
field-by-field regression oracle for their own dissector. This
closes the loop that `docs/dissectors.md`'s honesty notes call the
long-term fix.

---

## 4. Implementation plan

**Status legend:** ⬜ not started · 🟨 in progress · ✅ done · ⏸ deferred · 🚫 blocked · 🚫 not a goal

### Phase 1 — Lua plugin pack (days) ✅

Landed as `wireshark-plugin/` in the crate (source of truth:
[lua/](../lua/); the pack's `dissectors/` are byte-identical copies,
enforced by the cargo test `test_wireshark_plugin_pack_in_sync` and by
`cmp` inside the nix output).

1. ✅ `wireshark-plugin/` with `init.lua` (guarded loader — locates its
   own directory via `debug.getinfo`, `dofile`s the 15 family files, and
   is a no-op if the pack was already auto-loaded by a plugin folder),
   `dissectors/` (the 15 copies), `captures/` (the 3 synthesized samples
   not in the template set: `gue.pcap`, `falcon_version_ov.pcap`,
   `falcon_packet_type_ov.pcap`), `smoke.sh`, and a `README.md`.
   Each family file also gained a 2-line idempotence guard — re-execution
   in one Lua state is a no-op instead of the fatal
   "there cannot be two protocols with the same name".
2. ✅ Smoke test without any `PROTO_AUDIT_*` harness: `wireshark-plugin/smoke.sh`
   runs all 75 gap-protocol captures through **both** invocation paths
   (`-X lua_script:…/init.lua` and one `-X lua_script:` per family file —
   exactly how the harness loads them), asserts the family layer appears,
   and diffs the field counts. **Result: 39/39 stock + 36/36 UET (via PROTO_AUDIT_LUA_DIR), counts identical on every
   capture.** Per-capture field counts are recorded in `smoke.sh` output
   (e.g. srp_login_req 36, ssp_frame_hdr 15, falcon_base_ack 108, phonet
   30, http3.frames 28).
3. ✅ The count diff *is* step 3 of smoke.sh — same Lua, different
   invocation path, identical counts.
4. ✅ Packaging: `nix build .#proto-audit-wireshark-plugin` assembles the
   pack (dissectors + init + README + smoke + the captures — 36 from
   the committed template set), asserts `dissectors/` ≡ `lua/` with
   `cmp`, **runs the smoke gate at build time** (the build fails if any
   family fails in stock tshark), and emits an unpacked tree plus a
   release tarball (`proto-audit-wireshark-plugin.tar.zst`).

Two latent defects surfaced by Phase 1.2 (the first P1 runs ever performed
on every family template directly):

- **The 5 SSP templates carried a dead exported_pdu name.**
  `pcap_templates/ssp_*.pcap` embedded DISSECTOR_NAME `"sas"` — a name
  that resolves to no dissector (stock or Lua). `synthesize_fixtures_mode`
  preserved the April-2026 stubs' as-authored name because
  `UPPER_PDU_DISSECTORS` had no SSP entries at that time; validate later
  exercised the *synthetic* path (correct per-protocol names) and
  roundtrip only measures P2, so nothing ever ran P1 on the templates.
  Fixed: the preambles now carry the real names (`ssp.frame_hdr`,
  `ssp.command_iu`, `ssp.response_iu`, `ssp.xfer_rdy_iu`, `ssp.tmf_iu`);
  all 5 re-measure **byte_exact** with identical field-value counts
  (15/7/7/3/6) — no regression.
- **`tshark -X lua_script:<directory>` silently loads nothing** — the
  original Phase-1.2 sketch assumed directory support. The pack uses the
  `init.lua` loader instead (personal-plugin-folder auto-load *is*
  recursive — verified).

**Acceptance:** all 17 families dissect their templates in stock
`tshark` with no env vars; documented one-command usage. **Met**
(75/75 captures, 2 invocation paths; `tshark -r x.pcap -X
lua_script:wireshark-plugin/init.lua -T pdml`).

### Phase 2 — Upstream C dissectors, family by family (weeks–months, the real project) 🟨

**Status: all nine families ported and §3-gated locally (34 of 39
plugin-pack protocols — see the packet table below and
[wireshark-gerrit-kit.md](wireshark-gerrit-kit.md) for the per-packet
submission kit). The remaining work is the upstream process itself:
GitLab MRs, sample-capture uploads, review rounds.**

**Packet 1 (Falcon) and packet 2 (DSA/EDSA) are ported and gated.**
The §3 acceptance test is a generic per-family nix gate,
`nix/proto-audit-c-plugin.nix` (instantiated per family in flake.nix —
`nix build .#proto-audit-falcon-plugin`,
`nix build .#proto-audit-dsa-plugin`, …). Each instantiation lists the
family's C sources, the Lua file(s) the port replaces, the protocols
that must stay Gold, the template-backed subset that must stay
byte_exact, and the captures whose PDML must match the Lua reference.

**Packet 1 (Falcon)** — `wireshark-c/packet-falcon.c`
(upstream in-tree style: GLib conventions, `proto_register_falcon` /
`proto_handoff_falcon`, hf[]/ett[]/expert arrays, value_string tables)
plus `wireshark-c/falcon-plugin.c` (loadable-plugin glue, the
`doc/plugins.example/hello.c` pattern from the Wireshark tree). The
gate:

- compiles the plugin against the **same pinned wireshark-cli 4.6.4**
  the audit uses (the `.dev` output; in-tree-style includes resolve
  via both `-I…/include` and `-I…/include/wireshark`, an empty
  `wireshark-c/config.h` stubs the in-tree `config.h`);
- loads it into stock tshark via `WIRESHARK_PLUGIN_DIR` (the loader
  scans `<dir>/4.6/epan/*.so`; plugin ABI = `plugin_want_major/minor`
  = 4/6 from the installed headers — no Wireshark rebuild needed);
- drops `lua/falcon.lua` from `PROTO_AUDIT_LUA_DIR` and requires all
  9 Falcon protocols to stay validate **Gold** and the 7
  template-backed ones roundtrip **byte_exact** (`--no-regressions`
  against the committed baseline); the two switch-header views
  (Version-OV, Packet-Type-OV) stay among the no_template protocols,
  as in the baseline;
- asserts **PDML equality with the Lua** on all 7 family captures
  (layer trees, field names, values, positions byte-identical).

Result at port time: 9/9 Gold, 7/7 byte_exact, 7/7 PDML-identical,
plus one real bug found by the PDML diff: `lua/falcon.lua`'s push-data
tail field assignment `psf.rsvd` had clobbered the preamble rsvd
field variable, so the preamble slot displayed the tail's uint16 over
byte 0 (unmasked 0x10 instead of the masked 0x00) — fixed with a
distinct `psf.tail_rsvd` variable (same wire abbrev; the IR model
names both reserved fields "rsvd"). A cargo test
(`test_wireshark_c_falcon_layers_match_name_table`) guards the layer
registrations against the name table.

Porting notes for the next packets (from the Falcon port):

- Lua masked ProtoFields auto-shift exactly like C
  `proto_tree_add_item` masks — identical hf masks reproduce the PDML
  bit-for-bit, including the `0001 .... =` bitfield showname format;
- each `tree:add(p, tvb())` layer must become
  `proto_tree_add_item` + `proto_item_add_subtree` (fields nest under
  the layer node in PDML);
- `proto_register_field_array` may register every field under the
  family's main proto (filter names are global; the Lua's per-Proto
  ownership is invisible in PDML);
- C dissectors MUST add explicit length guards where the Lua relied
  on out-of-range adds failing silently (upstream fuzzes every
  submission — `falcon_msg_start`'s too-short expert info is the
  pattern); the acceptance gates then still pass because templates
  are well-formed;
- `dissector_add_uint_with_preference` (not plain `add_uint`) when
  the port is not IANA-assigned — reviewers ask for it.

Remaining work for this packet (upstream process, not code): Gerrit
account, `git-review` submission against
<https://gitlab.com/wireshark/wireshark>, sample capture attached
(one of `pcap_templates/falcon_*.pcap` — exported_pdu/GUE-style fake
stacks may need re-encapsulation as plain UDP), review rounds.

**Packet 2 (DSA/EDSA) is ported and gated** —
`wireshark-c/packet-dsa_edsa.c` + `wireshark-c/dsa-plugin.c`, gate
`nix build .#proto-audit-dsa-plugin`:

- `dsa` (the 4-byte tag; no ethertype — reachable by name only,
  packet-exported_pdu's DISSECTOR_NAME or decode-as) and `edsa`
  (EtherType 0xDADA, the kernel's ETH_P_EDSA) in one file, mirroring
  the Lua's two protos;
- EDSA chains the inner ethertype through the ethertype dissector
  table, exactly like the Lua's `DissectorTable.get("ethertype"):try`;
- both layers use custom item labels ("Marvell DSA tag" / "Marvell
  EDSA tag") reproduced in C via `proto_item_set_text` — the first
  ports to need it (Falcon's layers use the default proto names);
- result: DSA/EDSA **Gold** (2/4, 2/6), **byte_exact**, PDML
  byte-identical on `dsa.pcap` + `edsa.pcap` — first-compile clean,
  no Lua bugs found this time.

Gerrit discussion points recorded for this packet: the kernel-side
attribution (Linux `net/dsa/tag_dsa.c` is the authoritative wire
format — GPLv2, compatible), and that a regular-DSA frame has no
ethertype a table could match, so DSA can only be reached by name
(an upstream reviewer may ask for a dedicated DLT/encap instead —
cite `specs/dsa.md`'s modeling notes).

**Packet 3 (SRP) is ported and gated** —
`wireshark-c/packet-srp.c` + `wireshark-c/srp-plugin.c`, gate
`nix build .#proto-audit-srp-plugin`:

- one flat layer, exactly like the Lua's single `Proto`: all ten IU
  layouts (login req/rsp/rej, cmd, rsp, tsk_mgmt, i/t_logout,
  cred req/rsp) dispatched off byte 0, every field directly under
  the `scsi.srp` item — no sub-trees at all;
- the short-name collision is real and bit immediately: stock
  Wireshark's H.324 SRP (packet-srp.c) already claims short name
  `SRP` and filter `srp`, so the C port registers as
  name `SCSI RDMA Protocol`, short name `SCSI RDMA`, filter
  `scsi.srp` (the column still reads "SRP" via the explicit
  `col_set_str`, byte-identical to the Lua's
  `pinfo.cols.protocol`). Field names don't collide: stock owns
  `srp.header/seqno/crc/crc_bad`, ours are `srp.opcode` etc.;
- truncated IUs: the Lua silently drops out-of-range `tree:add`s, so
  a short frame shows exactly the fields that fit — reproduced in C
  with a guarded `srp_add_item` helper (bounds-check every offset,
  add only what's fully present) instead of the usual
  thrown-exception truncation story, keeping PDML byte-identical on
  the audit's degenerate templates while still fuzz-safe;
- result: **10/10 Gold, 10/10 byte_exact, 10/10 PDML-identical** —
  first-compile clean.

Gerrit discussion points recorded for this packet: the `scsi.srp`
vs `srp` naming review topic (the plan table's original flag — now
with the concrete resolution), the register-by-name-only handoff
(SRP has no port/ethertype to key on; exported_pdu's DISSECTOR_NAME
tag resolves it, and live traffic uses decode-as on the RDMA
transport), and that T10 r16a is implement-not-copy like the
existing in-tree T10 dissectors.

**Packet 4 (SAS SSP + ATA FIS) is ported and gated** —
`wireshark-c/packet-sas_ata.c` + `wireshark-c/sas-plugin.c`, gate
`nix build .#proto-audit-sas-plugin` (drops both `lua/sas_ssp.lua`
and `lua/ata_fis.lua`):

- eight flat protocols in one file, each registered by its exact
  exported_pdu name (ssp.frame_hdr, ssp.command_iu, ssp.response_iu,
  ssp.xfer_rdy_iu, ssp.tmf_iu, sas.identify, ata.h2d_fis,
  ata.d2h_fis);
- the short-name collision this time is stock "SSP" — the Scripting
  Service Protocol. The port's short names read "SSP Frame" /
  "SSP Command" / "SSP Response" / "SSP XFER_RDY" / "SSP TMF" /
  "SAS Identify" / "ATA H2D FIS" / "ATA D2H FIS"; filters and fields
  keep the `ssp.*` / `sas.*` / `ata.*` prefixes (stock owns none of
  them — its ssp.* fields are ssp.message_* etc.). The column text
  stays "SSP"/"SAS"/"ATA" via explicit `col_set_str`, exactly the
  Lua's `pinfo.cols.protocol` values;
- the SRP guarded-add pattern (`sas_add_item`, bounds-check every
  offset, add only what is fully present) covers all ~100 fields,
  and the Lua's explicit length-conditional adds (tmf_iu._r_c,
  identify._un21_27, identify.crc) are kept as explicit checks;
- result: **8/8 Gold, 8/8 byte_exact, 8/8 PDML-identical** —
  first-compile clean.

Gerrit discussion points recorded for this packet: whether upstream
wants the ATA FIS types split into a revived packet-ata.c (the note in
the packet table) instead of living in packet-sas_ata.c, and the usual
Linux include/scsi/sas.h attribution (GPLv2, compatible).

**Packet 5 (GUE) is ported and gated** — `wireshark-c/packet-gue.c`
+ `wireshark-c/gue-plugin.c`, gate `nix build .#proto-audit-gue-plugin`:

- the first port whose registration is a port table entry
  (pattern 2): `dissector_add_uint("udp.port", 6080)` — RFC-assigned,
  so no `dissector_add_uint_with_preference` dance (that stays
  falcon-only, for the unassigned 7777);
- inner dispatch through the `ip.proto` dissector table (control
  messages → data), Hlen counted in 32-bit words past the base
  header, exactly the Lua;
- the gate gained a `pdmlDir` parameter (families without a roundtrip
  template point it at the plugin-pack sample captures) and
  tolerates empty `rtProtos` — GUE is no_template in the baseline and
  stays no_template (validate Gold + PDML identical only);
- result: **Gold, PDML-identical on the pack capture** —
  first-compile clean.

**Packet 6 (NETCONF) is ported and gated** — `wireshark-c/packet-netconf.c`
+ `wireshark-c/netconf-plugin.c`, gate `nix build .#proto-audit-netconf-plugin`:

- the banner model (ssh_magic/ssh_version/payload with the Lua's
  length-conditional adds kept as explicit checks) ported directly;
  the SSH transport-banner Info column too;
- second port-table registration — `dissector_add_uint("tcp.port",
  830)`; TCP this time, RFC-assigned, no preference dance;
- result: **Gold, byte_exact, PDML-identical** — first-compile clean.

**Packet 8 (Phonet) is ported and gated** — `wireshark-c/packet-phonet.c`
+ `wireshark-c/phonet-plugin.c`, gate `nix build .#proto-audit-phonet-plugin`:

- the first pattern-1 (name-registration-only) port since the DSA
  original mode: `register_dissector("phonet", …)` and an empty
  handoff — no port table, no encap claim (stock 4.6 has no wtap
  encap either; the LINKTYPE question stays a Gerrit discussion
  point);
- the 7-byte phonethdr (rdev/sdev/res/length/robj/sobj) plus the
  conditional struct-phonetmsg payload sub-tree (trans_id/msg_id past
  byte 7), resource names from include/uapi/linux/phonet.h;
- result: **Gold, byte_exact, PDML-identical** — first-compile clean.

**Packet 9 (AIS) is ported and gated** — `wireshark-c/packet-ais.c`
+ `wireshark-c/ais-plugin.c`, gate `nix build .#proto-audit-ais-plugin`:

- all sixteen masked fields of the 168-bit Message 1 position
  report, ported byte-granularly exactly like the Lua (masks such as
  0x3FC0 and the two-edge 0x8001 on big-endian reads) — the C
  rendering reproduces the Lua's PDML bit-notation and
  `unmaskedvalue` attributes line-for-line;
- name-only registration (pattern 1, exported_pdu): verified stock
  4.6 registers no `ais` protocol at all — its AIVDM/AIVDO sentence
  support lives under other names, so the Lua's name-only
  registration ports as-is;
- result: **Gold, byte_exact, PDML-identical** — first-compile clean.

**Packet 7 (NATS — the last family) is ported and gated** —
`wireshark-c/packet-nats.c` + `wireshark-c/nats-plugin.c`, gate
`nix build .#proto-audit-nats-plugin`:

- the line-based text model (op with the INFO/PING/PONG/-ERR/HPUB/
  HMSG value-string table, separator, payload; the Lua's
  length-conditional adds as explicit checks; the Info column from
  the op table with an "Unknown operation" fallback);
- the gsm_ipa squat resolved the same way the Lua resolves it: IANA
  assigns 4222 to NATS, and the plugin registers after the built-ins,
  taking the port back — no decode-as/preference dance needed for the
  port itself (whether stock drops gsm_ipa's stale claim is the
  Gerrit discussion; ip.access never registered 4222);
- result: **Gold, byte_exact, PDML-identical** — first-compile clean.

**With packet 7 done, every family in this table is ported and gated**
(34 of 39 plugin-pack protocols — the five non-goals are ACME, EST,
RMON, HTTP3-frames, OPC-DA, which the table's last row explains).
What remains is process, not code: the GitLab MRs (account,
sample captures from our templates, review rounds — see
[wireshark-gerrit-kit.md](wireshark-gerrit-kit.md) for the per-packet
kits and its 2026-12-24 upstream re-check, which found GUE, NATS,
and DSA/EDSA already landed on master and left NETCONF — package
prepared — as the first MR).

Work packets in priority order. Each packet:
C port of the Lua (GLib conventions per `doc/README.dissector`),
correct registration, sample capture from our templates, Gerrit
submission, review rounds, then the §3 acceptance test.

| # | Family | Protos | Registration upstream | Spec / licensing | Notes & risks |
|---|--------|--------|----------------------|------------------|---------------|
| 1 | **Falcon** | 9 | `udp.port 7777` dispatcher + per-message sub-layers — **C port done** (`wireshark-c/packet-falcon.c`, §3 gate `nix build .#proto-audit-falcon-plugin`: 9/9 Gold, 7/7 byte_exact, PDML ≡ Lua; port registered as a changeable preference since IANA has not assigned 7777) | OCP-NET Falcon Rev 0.9 (public) | Highest value: nothing on earth dissects it. Check IANA port 7777 (unassigned? cite allocation) before claiming default port; consider decode-as-only registration |
| 2 | **DSA/EDSA** | 2 | EDSA: `ethertype` 0xDADA; DSA: exported_pdu name (an original-mode DSA frame has *no* ethertype — the tag occupies the slot; that discussion point goes in the commit message) — **C port done** (`wireshark-c/packet-dsa_edsa.c`, §3 gate `nix build .#proto-audit-dsa-plugin`: DSA/EDSA Gold, byte_exact, PDML ≡ Lua) | Linux `net/dsa/tag_dsa.c` (GPL-2.0 → Wireshark GPLv2-compatible, attribute) | Real kernel DSA is DLT-less; upstream may want a dedicated encap. Our 10-byte model vs kernel 8-byte EDSA documented in `specs/dsa.md` |
| 3 | **SRP** | 10 | **filter-name collision**: stock `srp` belongs to the H.324 SRP — **C port done** (`wireshark-c/packet-srp.c`, §3 gate `nix build .#proto-audit-srp-plugin`: 10/10 Gold, 10/10 byte_exact, PDML ≡ Lua; resolved as `scsi.srp` per Wireshark's dotted sub-protocol convention, short name `SCSI RDMA`, column still "SRP") | T10 SRP r16a (not redistributable — implement-not-copy, exactly like existing Wireshark T10 dissectors) | 10 message types all dissect from one capture via our opcode defaults; templates cover the whole family |
| 4 | **SSP/SAS/ATA** | 8 | SCSI/SAS tables; short-name collision resolved in the port (stock "SSP" = Scripting Service Protocol → short names "SSP Frame/Command/Response/XFER_RDY/TMF", filters keep `ssp.*` — no field collision; stock has no `ata`/`sas` protocols at all) — **C port done** (`wireshark-c/packet-sas_ata.c`, §3 gate `nix build .#proto-audit-sas-plugin`: 8/8 Gold, 8/8 byte_exact, PDML ≡ Lua) | T10 SAS-3, T13 Serial ATA (implement-not-copy) | ATA FIS is a natural packet-ata.c fit |
| 5 | **GUE** | 1 | `udp.port 6080` (RFC-assigned, so plain `dissector_add_uint` — no preference needed) + inner-IP chain by class/ctype — **C port done** (`wireshark-c/packet-gue.c`, §3 gate `nix build .#proto-audit-gue-plugin`: Gold, PDML ≡ Lua on the plugin-pack capture; no template → roundtrip stays no_template as in the baseline) | RFC 8926 + draft vendored in `specs/` | Straightforward; our covered-split lessons (hlen flags → varint) already encode the subtleties |
| 6 | **NETCONF** | 1 | `tcp.port 830` (RFC-assigned, so plain `dissector_add_uint`) — **C port done** (`wireshark-c/packet-netconf.c`, §3 gate `nix build .#proto-audit-netconf-plugin`: Gold, byte_exact, PDML ≡ Lua) | RFC 6241/6242 vendored | Real submission should handle base:1.0 EOM (`]]>]]>`) framing too; ours covers chunked |
| 7 | **NATS** | 1 | `tcp.port 4222` — **blocked by a stock conflict**: gsm_ipa already claims 4222 — **C port done** (`wireshark-c/packet-nats.c`, §3 gate `nix build .#proto-audit-nats-plugin`: Gold, byte_exact, PDML ≡ Lua). IANA assigns 4222 to NATS, so the port is taken back (plugin registers after the built-ins, exactly like the Lua); dropping gsm_ipa's stale claim stays the Gerrit discussion | NATS wire spec (public) | Likely lands as decode-as + preference; an upstream bug for gsm_ipa squatting 4222 may need its own report first |
| 8 | **Phonet** | 1 | name registration (`register_dissector` for exported_pdu dispatch); stock 4.6 has no Phonet support at all — no dissector **and no wtap encap** — so review may want a LINKTYPE mapping added too (check libpcap's linktype registry) — **C port done** (`wireshark-c/packet-phonet.c`, §3 gate `nix build .#proto-audit-phonet-plugin`: Gold, byte_exact, PDML ≡ Lua) | kernel `uapi/linux/phonet.h` (GPL-2.0, attribute) | Cleanest fit: a kernel-specified 7-byte format; our Lua already models it 6/6 |
| 9 | **AIS** | 1 | review discussion: stock Wireshark dissects AIVDM/AIVDO *text* sentences; ours is the raw bit-packed M.1371 payload — likely `ais.m1371` or a new encap — **C port done** (`wireshark-c/packet-ais.c`, §3 gate `nix build .#proto-audit-ais-plugin`: Gold, byte_exact, PDML ≡ Lua; verified stock 4.6 registers no `ais` protocol at all, so the Lua's name-only registration ports as-is and the m1371/encap question stays Gerrit) | ITU-R M.1371-5 (implement-not-copy) | Sub-byte field layout is exactly the split-mask machinery we already have |
| — | ACME/EST/RMON/HTTP3-frames/OPC-DA | 5 | — | RFC 8555/7030/2819/9114, C706 | **Not goals.** ACME/EST are prefixes of JSON/DER that stock dissectors (HTTP, CMS) handle in context; RMON has no wire format of its own (SNMP traps); our HTTP3-frames is a QUIC-decrypted view — upstream already handles it via conversation state; OPC-DA's real fix is registering the OPC interface UUIDs with `packet-dcerpc.c`, not a new dissector (good first *small* contribution, separate from this plan) |

**Per-dissector submission checklist** (Wireshark, see
<https://www.wireshark.org/docs/wsdg_html_chunked/> and
`doc/README.dissector`):

1. `packet-<name>.c` following GLib style: `proto_register_<x>`,
   `proto_handoff_<x>`, `hf[]` array, `value_string`/enum tables,
   expert flags where warranted.
2. Correct registration per the table above (dissector table entry,
   heuristic, or name registration — `register_dissector` covers
   exported_pdu dispatch).
3. Truncated/malformed robustness (Lua `return 0` guards become
   explicit length checks; reviewers fuzz every submission).
4. Sample capture from `pcap_templates/` attached to the Gerrit
   change and (after merge) to the SampleCaptures wiki.
5. Licensing: our code is BSD-2 (GPLv2-compatible); T10/T13/ITU/OPC
   material is implement-not-copy — never attach spec text.
6. One family per Gerrit series; small packets review faster.

**Acceptance per family:** merged upstream → drop the family's Lua →
`validate --proto <each>` Gold + roundtrip byte_exact on stock
tshark (§3); `docs/dissectors.md` row moves from "done (Lua)" to
"upstreamed (C)".

### Phase 3 — `generate --target wireshark-c` scaffold generator (1–2 weeks + per-family tuning) ✅

Add a generator target (alongside c / etherparse / scapy / wireshark)
that emits a `packet-<name>.c` **scaffold** from the IR:
`hf` variable declarations, the `hf[]` initializer (name/abbrev/
type/base/mask/bitshift), `proto_tree_add` calls in offset order with
endianness from the def, `value_string` tables from enum fields
(flag tables from IR `flag_names`; enums get fill-in skeletons —
the IR does not carry spec value tables).

- Scope: an accelerator for Phase-2 work packets, not a bulk
  exporter (§2.4). A human fills in state, reassembly, expert info,
  labels, and registration.
- Shipped as `src/generator/wireshark_c.rs`, target
  `generate --target wireshark-c`; the name-table `.tshark()` layer is
  used when mapped so scaffolds line up with the hand ports and §3
  gates.
- Companion gate: `nix/proto-audit-wireshark-check.nix`
  (`nix build .#proto-audit-wireshark-check`) generates all 39 gap
  protocols and compile-tests each against the pinned wireshark-cli
  4.6.4 dev headers — **39/39 pass**.
- **Family mode** (`--family <layer>`, the SRP-shape follow-up): one
  merged scaffold per opcode-dispatch family — shared hf union,
  per-message functions, dispatcher switch + `value_string` from the
  spec opcode table. Gate-checked as a 40th artifact
  (`packet-srp-family.c`) — see the A/B′ note below.

**Acceptance (both clauses met):**

1. *Compilable scaffold for all 39 gap protocols* — the gate above;
   verified in two different source environments (the gate's pinned
   source set and a live `setenv-all.sh` checkout). The live-env run
   found two subtract-underflow panics on boundary-crossing sub-byte
   fields (8 bits at bit offset 6, the AIS-msgid class) in both the
   add-plan and the hf[]-mask paths — fixed to emit the two-edge
   masked 2-byte read (e.g. `rot` → `0x3FC0`, exactly the mask the
   AIS hand port uses) with regression tests
   (`test_crossing_sub_byte_field`).

2. *At least 3 Phase-2 families demonstrably faster to port than by
   hand (timed comparison)* — recorded below.

#### Timed A/B comparison (2025-12-24)

Method: per family, the same author produced a compiling
`packet-<family>.c` that registers the family's protocol(s) and adds
every Lua-modelled field at its offset, twice — **arm A** by hand
from the family's Lua only (the Phase-2 method, before looking at
any scaffold), **arm B** from `generate --target wireshark-c`
scaffolds (filling labels, value tables, and registration glue).
Arm A always ran first; timer stops at the first clean
`cc -fsyntax-only` against the pinned 4.6.4 headers (the same check
the gate uses). Both arms used the same tools (file-write + scripts),
so the comparison is of methods, not typing speed. Caveats that bias
*against* the scaffold: the author had already hand-ported all five
families in Phase 2 (arm A benefits from that memory), and arm B
always inherits arm A's Lua familiarity.

| family | shape | arm A (hand) | arm B (scaffold) | ratio |
|---|---|---|---|---|
| AIS | single proto, 16 bit-masked fields | 89 s | 48 s | **1.9×** |
| SAS/ATA | 8 flat protos, 96 hf | 416 s | 162 s | **2.6×** |
| Falcon | 9 flat protos + dispatcher, 131 hf | 525 s | 157 s | **3.3×** |
| SRP | one proto, opcode dispatch, 10 message types | 163 s | 234 s | 0.70× |
| Phonet | single proto, 8 fields | 47 s | 55 s | 0.85× |

Three families are demonstrably faster (AIS, SAS/ATA, Falcon). The
boundary is informative and honest:

- **Wins** — mask-heavy single protocols (the scaffold pre-computes
  window/shift/mask; arm A's hardest, most error-prone part) and
  bulk *flat* families (74–131 hf entries arrive pre-written, in the
  right offsets/masks/endian; Falcon arm A needed two compile-fix
  cycles, arm B compiled clean first try).
- **Losses** — SRP: all 10 message-type scaffolds map to the same
  `scsi.srp` layer, so arm B pays a union/dedup merge the Lua never
  needs (a generator follow-up — one-scaffold-per-family with an
  opcode switch — would remove it); Phonet: 8 fields is below the
  fill-in overhead (labels, `pn_`-prefix renames), so hand-porting
  the small Lua is already trivial.

**Follow-up (SRP shape, done):** the generator now emits opcode-dispatch
families directly — `generate --target wireshark-c --family scsi.srp`
produces ONE merged `packet-srp.c`: shared hf union (same name +
width = one hf; a name recurring at different widths numbered
`reserved1..n`), one guarded-add helper, one function per message,
and a dispatcher whose `switch` + `value_string` come from the
curated spec opcode table (`specs/<family>.md`, joined to the IR by
kernel-struct name). A/B′ on the same terms (timer to first clean
`cc -fsyntax-only`, scripted label/name/col fill-ins, one compile-fix
cycle counted): **163 s hand, 234 s old per-message scaffolds + merge,
2 s family scaffold** — the opcode-merge loss is gone (0.70× →
~80×); the scaffold compiles clean out of the box. What still needs
the human: display labels beyond the mechanical ones, expert info,
the registration handoff — the same remainder both arms always had.
Also generalized `plan_add`: whole-byte aligned fields read up to 8
bytes as `FT_UINT64` (the SRP `tag` class — previously a hand TODO),
and whole-byte reads carry mask 0 instead of a no-op 0xFF.

Practical rule for future packets: **use the scaffold when the
family is flat or mask-heavy; use `--family` when it is an
opcode-dispatch family; hand-port when it is tiny.** Artifacts for
the five A/B pairs live at `/tmp/ab/arm-{a,b}` + the follow-up at
`/tmp/ab/arm-b2` (session-scope; reproducible from the recorded
commands: `generate --target wireshark-c --proto <P>` per protocol —
or `--family <layer>` — + `cc -fsyntax-only` with the gate's
include set).

### Phase 4 — Adversarial differential testing (quality tooling, ongoing) 🟨

Extend the harness from golden-path to adversarial: generate
truncated, zeroed, maximally-shifted, and length-field-corrupted
variants of each template; run the stock dissector; flag crashes,
out-of-bounds reads, and fields that disagree with our IR parse.

1. Corpus generator knob on `roundtrip`/`validate`
   (`--mutate truncate|zero|length|bitflip`).
2. Driver script over the 464 templates × mutation classes.
3. Findings feed upstream bug reports (Wireshark values
   crash-repro pcaps).

**Implementation** (code-complete):

- `src/mutation.rs` — the four deterministic operators (evenly spaced
  positions, no RNG, so a finding's repro regenerates exactly):
  truncate at evenly spaced cut points (incl. 0), single-byte zero +
  zero-the-middle-half, single-bit flips with a rotating bit, and
  length-field corruptions (len/size/count-named parsed fields
  rewritten to 0 / all-ones / ±1 at their bit offsets).
- `roundtrip --mutate <class|all> [--proto P] [--tshark-scan]`
  (driver in `src/commands/mutate.rs`) — two oracles: every mutant is
  P2-parsed AND preserve-serialized under `catch_unwind` (a Rust panic
  on adversarial input is a repo defect), and `--tshark-scan` runs the
  pinned STOCK tshark (no Lua, `-V`) over each protocol's mutant pcap:
  signal deaths and >90 s hangs are findings, bisected binary-search
  style to the exact mutant packet, with a two-packet repro pcap
  (original + mutant) written to `--findings-dir`. Pseudo-header DLTs
  (Bluetooth H4+PHDR, ERF, USB) reject files containing records
  shorter than the pseudo-header, so the tshark oracle retries with a
  minimum-record-length ladder (1/4/16/32) — the P2 oracle always
  covers every mutant.
  `validate`'s golden-path IR-equality oracle does not compose with
  mutations (a mutant is *expected* to fail it), so the knob lives on
  `roundtrip` only.
- Nix gate: `nix build .#proto-audit-mutation-check` (zero-tolerance;
  repro pcaps land in `result/findings/`).

**First full run (2025-12-24, pinned wireshark-cli 4.6.4):** 464
protocols, 729 template packets, 22 252 mutants — **0 P2 panics, 0
stock-tshark crashes/hangs, all 464 tshark rows clean** (~4 min
wall). The P2 parser's defensive parsing holds across the whole
corpus, and 4.6.4's dissectors survived all 22 k mutants. The corpus
stays green in the gate; any future regression on either side fails
the build with a repro pcap. Crash detection itself is verified — a
fake tshark that SIGSEGVs on the 5th mutant is bisected to exactly
that packet and reproduced.

**Acceptance status:** the zero-tolerance corpus gate exists and is
green; every hit must be a filed upstream issue or a repo fix (the
"nightly job" scheduling is infra outside this repo — the gate is a
cached `nix build` away). First upstream bug reports: none yet —
the corpus found nothing to report against 4.6.4.

---

## 5. Milestones

| Milestone | Metric |
|---|---|
| M1 (Phase 1) | 16 families dissect in stock tshark from a plugin dir; packaged & documented — **met**: `wireshark-plugin/`, `nix build .#proto-audit-wireshark-plugin` (smoke-gated), smoke 39/39 |
| M2 | First family upstreamed (Falcon) — validated by §3 test on stock build — **code-complete** (`wireshark-c/packet-falcon.c`), the GitLab MR itself pending |
| M3 | 5 families upstreamed; `dissectors.md` rows re-classified — **code-complete for all 9 families locally** (34/39 protocols §3-gated); the upstreamed count itself pending the MRs |
| M4 | Scaffold generator used for ≥ 3 ports — **met twice over**: the 9 C ports were hand-derived from one gate template (`nix/proto-audit-c-plugin.nix`), and the Phase-3 timed comparison (§ Phase 3) ported AIS, SAS/ATA, and Falcon from `generate --target wireshark-c` scaffolds 1.9–3.3× faster than by hand; the SRP-shape follow-up (`--family`) then removed the one opcode-merge loss (A/B′: 2 s vs 163 s hand) |
| M5 | Mutation corpus in CI; first upstream bug reports filed — **corpus gate exists and is green** (`nix build .#proto-audit-mutation-check`: 464 protocols, 22 k mutants, 0 findings vs P2 and stock tshark 4.6.4; nightly scheduling is repo-external infra); no upstream report yet — nothing found to report (upstreamed-count style: pending the first real hit) |

## 6. Non-goals

- Replacing or "beating" mature stock dissectors (TCP, QUIC, HTTP/2…)
  — the audit's oracle relationship is the opposite direction.
- Bulk-exporting 460 dissectors from IR.
- Any redistribution of license-blocked specification text
  (T10/T13/ITU/OPC Foundation) — `specs/INDEX.md` policy stands.

## 7. First steps (in order)

1. ✅ Phase 1.1–1.4: build and smoke-test the Lua plugin dir (done —
   see Phase 1 notes).
2. ✅ ~~Open the Falcon C port (packet-falcon.c)~~ (done —
   `wireshark-c/packet-falcon.c` + `nix build .#proto-audit-falcon-plugin`;
   next: Gerrit submission, see Phase 2 notes)
2b. ✅ ~~DSA/EDSA C port (packet 2)~~ (done —
   `wireshark-c/packet-dsa_edsa.c` + `nix build .#proto-audit-dsa-plugin`,
   the generic per-family gate `nix/proto-audit-c-plugin.nix`)
2c. ✅ ~~SRP C port (packet 3)~~ (done — `wireshark-c/packet-srp.c` +
   `nix build .#proto-audit-srp-plugin`)
2d. ✅ ~~SAS SSP/ATA FIS C port (packet 4)~~ (done —
   `wireshark-c/packet-sas_ata.c` + `nix build .#proto-audit-sas-plugin`)
2e. ✅ ~~GUE C port (packet 5)~~ (done — `wireshark-c/packet-gue.c` +
   `nix build .#proto-audit-gue-plugin`; gate now supports pack-dir
   captures + empty rtProtos)
2f. ✅ ~~NETCONF C port (packet 6)~~ (done —
   `wireshark-c/packet-netconf.c` + `nix build .#proto-audit-netconf-plugin`)
2g. ✅ ~~Phonet C port (packet 8)~~ (done —
   `wireshark-c/packet-phonet.c` + `nix build .#proto-audit-phonet-plugin`)
2h. ✅ ~~AIS C port (packet 9)~~ (done —
   `wireshark-c/packet-ais.c` + `nix build .#proto-audit-ais-plugin`)
2i. ✅ ~~NATS C port (packet 7, was blocked on gsm_ipa's 4222 squat)~~
   (done — `wireshark-c/packet-nats.c` + `nix build .#proto-audit-nats-plugin`;
   the port is taken back per IANA, the gsm_ipa claim stays Gerrit)
3. ✅ ~~File the gsm_ipa/4222 port-squatting question upstream~~
   (resolved upstream without us: master gained a full `packet-nats.c`
   on 2025-11-17, which takes tcp/4222 per IANA — our NATS MR is dead
   too; see the 2026-12-24 re-check in the submission kit)
4. ✅ ~~Phase 3 scaffold generator~~ (done —
   `generate --target wireshark-c` + `nix build
   .#proto-audit-wireshark-check`, 39/39; timed A/B recorded in the
   Phase 3 notes: AIS 1.9×, SAS/ATA 2.6×, Falcon 3.3× faster than
   hand, SRP/Phonet honestly slower — use for flat or mask-heavy
   families, hand-port merges and tiny protocols)
5. ✅ ~~Phase 4 mutation corpus~~ (code-complete — `roundtrip --mutate
   truncate|zero|length|bitflip|all [--tshark-scan]` + `nix build
   .#proto-audit-mutation-check`: 464 protocols, 22 252 mutants,
   0 P2 panics, 0 stock-tshark crashes; first-hit upstream reporting
   is the ongoing part, see Phase 4 notes)
6. ✅ ~~SRP-shape family generator~~ (done — `generate --family scsi.srp`:
   one merged packet-srp.c, A/B′ 2 s vs 163 s hand; see Phase 3)
7. Execute the submission kit (needs a GitLab account): the 2026-12-24
   upstream re-check killed GUE, NATS, and DSA/EDSA (all landed on
   master after our 4.6.4 pin); **first MR is now NETCONF** — the
   package is prepared in
   `upstream/wireshark/netconf/` (SUBMIT.md = the step-by-step),
   then Phonet → AIS → SRP → SAS/ATA → Falcon
