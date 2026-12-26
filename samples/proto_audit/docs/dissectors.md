# Protocol dissectors (Lua)

All 496 curated protocols now have a dissector — 75 of them across
17 families had none in stock Wireshark 4.6, so this project ships
its own Lua dissectors for them (loaded into every tshark invocation
via `PROTO_AUDIT_LUA_DIR`, so `validate --proto all` can reach Gold
for every protocol). The families:

| Family | Protocols | Spec | Dissector |
|--------|-----------|------|-----------|
| SRP | SRP_Login_Req/Rsp/Rej, SRP_Cmd, SRP_Rsp, SRP_TSK_Mgmt, SRP_I/T_Logout, SRP_Cred_Req/Rsp (10) | T10 SRP r16a | **done** — `lua/scsi_srp.lua` |
| SSP | SSP_Frame_Hdr, SSP_Command_IU, SSP_TMF_IU, SSP_XFER_RDY, SSP_Response_IU (5) | T10 SAS-3 SSP | **done** — `lua/sas_ssp.lua` |
| SAS | SAS_Identify (1) | T10 SAS-3 | **done** — `lua/sas_ssp.lua` |
| ATA FIS | ATA_H2D_FIS, ATA_D2H_FIS (2) | T13 Serial ATA | **done** — `lua/ata_fis.lua` |
| Falcon | Falcon-Base-ACK, Falcon-Base-Hdr, Falcon-Ext-ACK, Falcon-NACK, Falcon-Packet-Type-OV, Falcon-Pull-Data, Falcon-Pull-Request, Falcon-Push-Data, Falcon-Resync, Falcon-Version-OV (10) | OCP-NET Falcon Rev 0.9 + our falcon.h (BSD-2) | **done** — `lua/falcon.lua` (udp.port 7777) |
| UET | UET-Entropy, UET-PDS ×14, UET-SES ×17, SUE-Version-OV, SUE-Opcode-OV, SUE-Reliability-Header, SUNH (36) | UET spec Tables 3-8..3-13, 3-31..3-42 (the embedded ue_spec specs) | **done** — `lua/uet.lua` (udp.port 4793, udp.port 3333, ethertype 0x885B) |
| GUE | GUE (1) | RFC 8926 | **done** — `lua/gue.lua` (udp.port 6080). *Upstream: master gained `packet-gue.c` 2026-08-19 (post-4.6.4) — MR not needed* |
| NATS | NATS (1) | NATS wire protocol | **done** — `lua/nats.lua` (tcp.port 4222). *Upstream: master gained a full `packet-nats.c` 2025-11-17 — MR not needed* |
| NETCONF | NETCONF (1) | RFC 6241/6242 | **done** — `lua/netconf.lua` (tcp.port 830). *First MR package prepared: `upstream/wireshark/netconf/`* |
| DSA/EDSA | DSA, EDSA (2) | Linux net/dsa/tag_dsa.c | **done** — `lua/dsa_edsa.lua` (dsa: name; edsa: ethertype 0xDADA). *Upstream: master gained `packet-dsa.c` (both modes, wtap encap) 2026-11-18 — MR not needed* |
| Phonet | Phonet (1) | kernel uapi/linux/phonet.h | **done** — `lua/phonet.lua` (exported_pdu name; 6/6 agreement) |
| RMON | RMON (1) | RFC 2819 | **done** — `lua/rmon.lua` (exported_pdu name) |
| ACME | ACME (1) | RFC 8555 | **done** — `lua/acme.lua` (exported_pdu name) |
| EST | EST (1) | RFC 7030 | **done** — `lua/est.lua` (exported_pdu name) |
| AIS | AIS (1) | ITU-R M.1371-5 | **done** — `lua/ais.lua` (exported_pdu name) |
| OPC_DA | OPC_DA (1) | DCE 1.1 RPC C706 §12.5.1 (OPC spec license-blocked) | **done** — `lua/opc_da.lua` (exported_pdu name "opc-da") |
| HTTP3 | HTTP3 (1) | RFC 9114 + RFC 9000 §16 varints | **done** — `lua/http3.lua` (exported_pdu name "http3.frames") |

Specification texts live in `specs/` (IETF RFCs and drafts vendored
verbatim; T10/T13/ITU/OPC specs are not redistributable, so those
entries carry our BSD-licensed curated field summaries instead) — see
`specs/INDEX.md`.

## How it works

The nix tshark build has Lua support, so `run_tshark_with_hints`
(`src/extractors/tshark.rs`) loads every `*.lua` in
`PROTO_AUDIT_LUA_DIR` as `-X lua_script:` arguments — a single choke
point covering validate, framing, crosscheck, and the batch gates. The
nix build installs `lua/` into the proto-audit output and the wrapper
plus the validate-all gate export the variable.

The same 15 dissectors also ship as a **standalone plugin pack** —
[wireshark-plugin/](../wireshark-plugin/) with a guarded `init.lua`
loader, byte-identical `dissectors/` copies (cargo-test enforced), and
all 39 family sample captures. Drop-in copy into a personal plugin
directory or one-shot via `-X lua_script:…/init.lua`; the smoke gate
(`wireshark-plugin/smoke.sh`, also run inside
`nix build .#proto-audit-wireshark-plugin`) asserts every family
dissects in stock tshark with no harness env vars. See
[wireshark-upstream-plan.md](wireshark-upstream-plan.md) Phase 1.

**All ten ported families have progressed to C** — Falcon, DSA/EDSA,
SRP, SAS SSP/ATA FIS, GUE, NETCONF, Phonet, AIS, and NATS: the
families' Lua is ported to C in upstream in-tree style
([wireshark-c/packet-falcon.c](../wireshark-c/packet-falcon.c),
[wireshark-c/packet-dsa_edsa.c](../wireshark-c/packet-dsa_edsa.c),
[wireshark-c/packet-srp.c](../wireshark-c/packet-srp.c),
[wireshark-c/packet-sas_ata.c](../wireshark-c/packet-sas_ata.c),
[wireshark-c/packet-gue.c](../wireshark-c/packet-gue.c),
[wireshark-c/packet-netconf.c](../wireshark-c/packet-netconf.c),
[wireshark-c/packet-phonet.c](../wireshark-c/packet-phonet.c),
[wireshark-c/packet-ais.c](../wireshark-c/packet-ais.c),
[wireshark-c/packet-nats.c](../wireshark-c/packet-nats.c)) and
shippable as loadable 4.6 plugins via the generic per-family gate
`nix/proto-audit-c-plugin.nix` (flake outputs
`proto-audit-falcon-plugin`, `proto-audit-dsa-plugin`,
`proto-audit-srp-plugin`, `proto-audit-sas-plugin`,
`proto-audit-gue-plugin`, `proto-audit-netconf-plugin`,
`proto-audit-phonet-plugin`, `proto-audit-ais-plugin`,
`proto-audit-nats-plugin`), which also runs the plan's §3
acceptance test at build time: with the family's Lua dropped, every
family protocol stays validate Gold, the template-backed ones
roundtrip byte_exact, and the PDML is byte-identical to the Lua's.
Upstream submission is the remaining step — see
[wireshark-upstream-plan.md](wireshark-upstream-plan.md) Phase 2 and
[wireshark-gerrit-kit.md](wireshark-gerrit-kit.md) for the
per-packet submission kit (GitLab MRs — Wireshark moved off Gerrit).

Three registration patterns cover all families:

1. **exported_pdu name** — UpperPDU templates and synthesized captures
   carry a `DISSECTOR_NAME` tag (0x000C) whose value Wireshark resolves
   via `find_dissector()` (packet-exported_pdu.c). A Lua
   `Proto("scsi.srp", ...)` registers in that same name registry, so
   naming the Proto exactly as `UPPER_PDU_DISSECTORS` (and the
   name-table `.tshark(...)`) spells it makes tshark dissect the
   layer. This is the pattern for every UpperPDU-routed protocol.
2. **port tables** — protocols with a real stack route register in
   `DissectorTable.get("udp.port")` / `("tcp.port")` (GUE on 6080,
   NATS on 4222, NETCONF on 830). A Lua `add` overrides an earlier
   stock registration of the same port (4222 is claimed by gsm_ipa,
   last-registered wins — verified against wireshark-cli-4.6.4).
3. **ethertype table** — EDSA registers in `DissectorTable.get("ethertype")`
   on 0xDADA (`lua/dsa_edsa.lua`, the first pattern-3 family; the
   registration is a plain `ethertype:add(0xDADA, p)` — same shape as
   the port-table adds, and the inner ethertype chains back into the
   table via `ethertype:try`). DSA itself cannot use this pattern: a
   regular (non-extended) DSA frame carries no ethertype at all — the
   4-byte tag occupies the ethertype slot — so DSA stays UpperPDU-routed
   (pattern 1, dissector name `dsa`).

For UpperPDU-routed families there is a further split: **one sniffing
Proto** when the payload is self-identifying (SRP — opcode at byte 0
routes every message), or **one Proto per message** when it is not
(SSP — a Command IU and a TMF IU are indistinguishable without
context, so `lua/sas_ssp.lua` registers `ssp.command_iu`, `ssp.tmf_iu`,
etc., and `UPPER_PDU_DISSECTORS` points each protocol at its own
message Proto).

Port-table families (GUE/NATS/NETCONF) come with three of their own
rules:

- **No decode-as hint**: `decode_as_hints` (src/extractors/tshark.rs)
  must not carry the port — a `-d udp.port==6080,...` hint *replaces*
  the port-table dissector, overriding the Lua registration (GUE's
  old `data` hint did exactly that).
- **Variable remainder as `.payload`**: the IR def models the fixed
  prefix only; the Lua dissector names its trailing body field
  `nats.payload` / `netconf.payload` — the tshark PDML extractor
  blocklists `.payload`-suffixed fields, so P1 and P2 compare just the
  fixed header while tshark still displays the body.
- **Defs where none existed**: NATS and NETCONF had no def in *any*
  source, so validate could not even build IR — their fixed-prefix defs
  live in `embedded_proto` (src/generator/pcap/embedded.rs, the same
  fallback that feeds "kernel" in the audit when no C struct maps).

Falcon extends pattern 2 with **overlay-chain dispatch** — the deepest
variant so far:

- **One dispatcher, nine layer Protos**: `lua/falcon.lua` registers a
  bare dispatcher on udp.port 7777 that adds a `falcon.version` layer
  (1 byte), a `falcon.packet_type` layer (8 bytes) and then the
  per-message layer (`falcon.pull_request` …), each via
  `Dissector.get(name):call(...)` — every Falcon-* protocol validates
  against its own PDML layer, all from one capture.
- **Switch headers overlay the message**: falcon.h's
  `falcon_version_switch_header` / `falcon_packet_type_switch_header`
  re-describe the message's own bytes (version nibble, packet_type at
  byte 7 bits 4-1), so the stack [UDP → version-OV → packet-type-OV →
  message] collapses to the bare message in both the serializer
  (deepest-overlay preference, serialize.rs) and the P2 parser (the
  overlay walk continues while the overlay itself dispatches a deeper
  overlay, packet_parser.rs) — the synthesized captures match the real
  `src/tools/packets/falcon/falcon.pcap` format.
- **Hand-flattened embedded defs**: the xdp2_headers extractor leaves
  nested structs (`falcon_pull_req_pkt`'s `base_hdr`) as an opaque
  blob, so every message def is hand-flattened in embedded.rs,
  mirroring the falcon.h field layout bit-for-bit (the same
  hand-flattening precedent as NVMe/TCP and ICMPv6 overlays).
- **Two falcon.h bugs fixed in-tree** (both in big-endian-only code,
  invisible to x86 builds but visible to the extractor, which reads
  the first `#if` branch): the packet-type switch header's BE branch
  placed `packet_type` at byte 4 instead of byte 7, and
  `rue_info: 21` was missing its semicolon, dropping
  `oo_wind_notify` from the IR.

## Synthesized payload defaults

The kernel structs these IR definitions are extracted from carry no
default values, so a synthesized UpperPDU payload would be all zeros —
dissecting as the zero-value message variant (every SRP protocol used
to validate as a Login Request, and SRP_Login_Rsp actually failed the
comparator on the resulting field-overlap mismatches).
`UPPER_PDU_FIELD_DEFAULTS` (in `src/generator/pcap/routing.rs`) injects
each protocol's own opcode into the target layer of UpperPDU-rooted
stacks, so the generated capture dissects as the message the protocol
name claims.

## Adding a family

1. Save or write the spec under `specs/` (see the license rules in
   `specs/INDEX.md`).
2. Write `lua/<family>.lua`: one `Proto` per dissector name, field
   layout per the spec, tolerant of truncated payloads (our synthesized
   pcaps carry only the fixed header).
3. For UpperPDU-routed protocols: the `Proto` name must equal the
   `UPPER_PDU_DISSECTORS` entry, and every protocol entry in
   `src/name_mapping/table.rs` needs `.tshark("<that name>")` for the
   validate layer match.
4. If the synthesized payload needs an opcode/type byte to dissect as
   the right variant, add an `UPPER_PDU_FIELD_DEFAULTS` entry.
5. `validate --proto <each>` → Gold; run the gates; add the family row
   above and a progress-doc entry. If the family's IR defs changed
   (e.g. a kernel-extractor fix), regenerate its stub templates too
   (`roundtrip --synthesize-fixtures`) — a template synthesized from a
   stale layout no longer fits the def and measures passthrough.

## Honesty notes

- These are **our** oracle dissectors, not upstream Wireshark C
  dissectors: tshark with our scripts loaded genuinely dissects the
  bytes (the fields, values, and structure follow the specs), but the
  `find_dissector` match only exists when `PROTO_AUDIT_LUA_DIR` is set.
  Upstreaming the implementations as C dissectors is the long-term fix.
- HTTP3 cannot reuse its stock name: Wireshark's http3 dissector only
  runs with QUIC decryption (a conversation state our captures cannot
  establish, and exported_pdu dispatch yields no layer at all), while
  a Lua `Proto("http3")` is fatal — "there cannot be two protocols
  with the same name" — so the dissector is namespaced
  `http3.frames` (pattern 1) and the `UPPER_PDU_DISSECTORS` entry plus
  the name-table `.tshark()` slot use that name instead.
- OPC_DA has no stock dissector at all (Wireshark's DCE-RPC
  dissector registers only in TCP-135 conversations, never by name)
  and the OPC Foundation specification is license-blocked, so the IR
  def models the C706 §12.5.1 bind preamble with a curated summary
  (`specs/opc_da.md`) — the honest boundary of what a wire spec we
  may keep lets us model.
- The 17 iSCSI-family `fake-field-wrapper` chains taught us tshark's
  tcp-reassembly wrapper also shows up in exported_pdu dissection; the
  framing comparison filters it as a pseudo-layer.
