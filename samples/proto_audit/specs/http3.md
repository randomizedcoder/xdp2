# HTTP/3 — field reference (SETTINGS frame model)

Authoritative specs: RFC 9114 (vendored verbatim at `specs/rfc9114.txt`)
for the frame layer, RFC 9000 §16 (QUIC variable-length integers)
for the varint encoding.

## proto-audit model (embedded def, `src/generator/pcap/embedded.rs`)

A bare HTTP/3 payload is a sequence of frames; the first frame on a
control stream is always SETTINGS (RFC 9114 §7.2.4). The def models
the 7-byte prefix of a SETTINGS frame carrying one setting:

```
04 05 06 80 01 86 A0
```

| Offset | Size | Field | Value |
|-------:|-----:|-------|-------|
| 0 | 1 | `frame_type` | 4 (SETTINGS) |
| 1 | 1 | `frame_length` | 5 |
| 2 | 1 | `setting_id` | 6 (max header list size) |
| 3 | 1 | `setting_value_marker` | 0x80 (4-byte varint form) |
| 4 | 3 | `setting_value` | 100000 (0x0186A0, big-endian) |

`setting_value_marker` + `setting_value` together form one RFC 9000
§16 4-byte-form QUIC varint (0x80 marker + 30-bit value); the IR keeps
them split so the Lua (whose `ProtoField.uint32` covers bytes 3–6)
is compared against two covered sub-fields rather than an uncovered
overlap.

## Dissector

Custom Lua: `lua/http3.lua`, registered by name (pattern 1,
exported_pdu) under the **namespaced** name `http3.frames`. Stock
Wireshark 4.6 ships an `http3` dissector that only runs inside a
decrypted QUIC conversation (exported_pdu dispatch produces no layer
at all), and a Lua `Proto("http3")` is fatal — "there cannot be two
protocols with the same name" — so the `UPPER_PDU_DISSECTORS` entry
and the name-table `.tshark()` slot use `http3.frames` instead.
Template: `pcap_templates/http3.pcap`.
