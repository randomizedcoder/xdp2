# NATS — NATS wire protocol (curated field reference)

Authoritative spec: the NATS protocol reference
<https://docs.nats.io/reference/reference-protocols/nats-protocol>,
maintained under Apache-2.0 in the nats-io/docs repository
(protocol.md). This file is our BSD-licensed field summary.

NATS is a **line-based text protocol**: every message is
`OP <arguments>\r\n`. proto-audit's IR definition models the fixed
prefix every message starts with — the 4-byte operation and the
separator space — and treats the remainder as variable payload.

## Fixed prefix (the modeled IR def, `embedded_proto("NATS")`)

| Offset | Width | Field  | Notes |
|-------:|------:|--------|-------|
| 0 | 4 B | `op` | ASCII operation, big-endian u32 ("INFO" = 0x494E464F) |
| 4 | 1 B | `sep` | Separator space (0x20) |
| 5 | … | *(payload)* | Arguments / JSON body, `\r\n`-terminated |

## Operations

| Operation | Direction | Meaning |
|-----------|-----------|---------|
| `INFO` | S→C | Connection greeting: JSON server description |
| `CONNECT` | C→S | Connection setup: JSON client options |
| `PING` | C↔S | Keepalive |
| `PONG` | C↔S | Keepalive reply (server requires `PING` → `PONG`) |
| `PUB` | C→S | Publish (subject [reply] payload-size) |
| `HPUB` | C→S | Publish with headers (subject [reply] hdr-size total-size) |
| `SUB` | C→S | Subscribe (subject [queue-group] sid) |
| `UNSUB` | C→S | Unsubscribe (sid [max-msgs]) |
| `MSG` | S→C | Message delivery (subject sid [reply] size) |
| `HMSG` | S→C | Message delivery with headers |
| `+OK` | S→C | Acknowledgement (verbose mode only) |
| `-ERR` | S→C | Server error |

## INFO JSON body (server greeting)

The committed template `pcap_templates/nats.pcap` carries:

```json
INFO {"server_id":"test","version":"2.0.0","proto":1,"max_payload":1048576}\r\n
```

Notable keys (all optional depending on server build/options):
`server_id`, `server_name`, `version`, `proto` (1 = current protocol
version), `go` (server runtime version), `host`, `port` (client-facing
cluster port), `headers` (header support), `max_payload`, `jetstream`,
`client_id`, `client_ip`, `nonce` (SIG cookie, when `auth_required`),
`cluster`, `xkey` (v2.10 curve25519 header encryption key exchange).

## Dissector

`lua/nats.lua` — registered on TCP port 4222 (the NATS default client
port; `STACK_ROUTES` routes the target layer over it). Stock Wireshark
4.6 has no NATS dissector (4222 defaults to gsm_ipa; the Lua
registration takes the port back). PDML field layout mirrors the IR def:
`nats.op` (u32), `nats.sep` (u8), then `nats.payload` (bytes,
blocklisted from the P1 comparison as variable payload).

## NETCONF cross-reference

NETCONF over SSH (`lua/netconf.lua`, TCP 830) uses the same
fixed-prefix pattern for the SSH transport banner
`SSH-<proto>-<software> <comments>\r\n` of RFC 4253 §4.2 (RFC 6242 §5
carries the NETCONF transport); see `rfc6242.txt`.
