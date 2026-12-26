# proto-audit Wireshark Lua plugin pack

Standalone Wireshark/tshark Lua dissectors for **39 network protocols,
in 16 families, that stock Wireshark 4.6 has no dissector for at all**
(verified against `tshark -G dissectors`). Byte-exact field layouts are
cross-verified against the proto-audit differential harness (411 of 464
audited templates round trip byte-exact; see the
[pcap round-trip plan](../docs/pcap-roundtrip-plan.md)).

## What it dissects

| Family | Protocols | Registration | Spec / reference |
|---|---|---|---|
| SRP (SCSI RDMA Protocol) | 10 message types | `scsi.srp` (name; exported_pdu) | T10 SRP r16a — see [specs/srp.md](../specs/srp.md) |
| SSP (Serial Attached SCSI) | frame hdr, command/response/TMF IU, XFER_RDY | `ssp.*` (name) | T10 SAS-3 — [specs/sas.md](../specs/sas.md) |
| SAS | identify frame | `sas.identify` (name) | T10 SAS-3 |
| ATA FIS | H2D, D2H | `ata.h2d_fis`, `ata.d2h_fis` (name) | T13 Serial ATA |
| Falcon (OCP-NET transport) | 10 message types + 2 switch headers (incl. the packet_type-1 reserved base header) | `falcon.*`, UDP port 7777 | [specs/falcon.md](../specs/falcon.md) |
| UET (Ultra Ethernet Transport) | 36: UET-Entropy, UET-PDS ×14, UET-SES ×17, SUE ×3, SUNH | `uet.*`, `ueses.*`, `sue.*`, `sunh`; UDP 4793, UDP 3333, EtherType 0x885B | UET spec Tables 3-8..3-13, 3-31..3-42 (the embedded ue_spec specs) |
| GUE | 1 | UDP port 6080 | RFC 8926 |
| NATS | 1 | TCP port 4222 | NATS wire protocol |
| NETCONF (chunked, RFC 6242) | 1 | TCP port 830 | RFC 6241/6242 (vendored) |
| DSA / EDSA | 2 | `dsa` (name), EtherType 0xDADA | Linux `net/dsa/tag_dsa.c` — [specs/dsa.md](../specs/dsa.md) |
| Phonet | 1 | `phonet` (name) | kernel `include/uapi/linux/phonet.h` — [specs/phonet.md](../specs/phonet.md) |
| AIS | 1 (raw M.1371 payload, bit-packed) | `ais` (name) | ITU-R M.1371-5 — [specs/ais.md](../specs/ais.md) |
| RMON | 1 | `rmon` (name) | RFC 2819 (vendored) |
| ACME | 1 | `acme` (name) | RFC 8555 (vendored) |
| EST | 1 | `est` (name) | RFC 7030 (vendored) |
| OPC-DA (DCE RPC bind preamble) | 1 | `opc-da` (name) | DCE 1.1 RPC C706 §12.5.1 — [specs/opc_da.md](../specs/opc_da.md) |
| HTTP/3 frames (QUIC-decrypted view) | 1 | `http3.frames` (name) | RFC 9114 / RFC 9000 §16 — [specs/http3.md](../specs/http3.md) |

*(name) = registered by `Proto` name only — used by `exported_pdu`
dispatch (`pcap` LinkType 252) and available to
`Decode As → exported_pdu` in the GUI. This is also how every capture in
`captures/` and the proto-audit templates is encapsulated.*

Every family file carries an idempotence guard, so installing the pack
**and** loading it explicitly in the same session is a no-op rather than
the fatal "two protocols with the same name" error.

## Usage

### Drop-in (recommended)

Copy the dissectors into Wireshark's personal Lua plugin directory —
they are loaded recursively at startup, no installation step:

```sh
# Linux (Wireshark 4.6): ~/.local/lib/wireshark/plugins/
mkdir -p ~/.local/lib/wireshark/plugins/proto-audit
cp dissectors/*.lua ~/.local/lib/wireshark/plugins/proto-audit/
```

(Windows: `%APPDATA%\Wireshark\plugins\proto-audit\`; macOS:
`~/.local/lib/wireshark/plugins/proto-audit/` as of 4.6.)

### One-shot from a capture

Without installing anything (works from any working directory):

```sh
tshark -r captures/phonet.pcap \
    -X lua_script:/path/to/wireshark-plugin/init.lua -T pdml
```

### Smoke test

`smoke.sh` runs all 39 captures through both invocation paths (pack
loader and one `-X lua_script:` per family file, the way the proto-audit
harness loads them), asserts each family layer appears with its fields,
and diffs the field counts (they must match — same Lua, different
invocation):

```sh
./smoke.sh [TSHARK_BIN] [TEMPLATES_DIR]
# e.g.
./smoke.sh tshark ../pcap_templates
```

Expected: `smoke: 39/39 gap-protocol captures dissected`.

## Captures

`captures/` holds the three sample captures that are not part of the
proto-audit committed template set (GUE and the two Falcon switch-header
messages, synthesized from the audited field definitions). The other 36
family captures live in [../pcap_templates/](../pcap_templates/) — one
per protocol, byte-verified round-trip fixtures.

## License

BSD-2-Clause (same as the rest of proto-audit). Specification texts are
referenced, never copied, from the Lua sources; see
[specs/INDEX.md](../specs/INDEX.md) for the per-family licensing policy
(IETF texts vendored verbatim; T10/T13/ITU/OPC Foundation material is
implement-not-copy).

## Provenance

Generated as part of the proto-audit pcap round-trip project:
[docs/wireshark-upstream-plan.md](../docs/wireshark-upstream-plan.md)
(Phase 1). The C-port upstreaming plan (Phase 2) starts from these
files, one family at a time.
