# Falcon — Falcon Transport Protocol (curated field reference)

Authoritative spec: OCP-NET *Falcon Transport Protocol Specification
Revision 0.9* (2024-March-04)
<https://github.com/opencomputeproject/OCP-NET-Falcon/blob/main/OCP%20Specification_%20Falcon%20Transport%20Protocol_Rev0.9%202024-March-04.pdf>.
This file is our BSD-licensed field summary; every offset below was
cross-checked byte-for-byte against this repo's own
`src/include/falcon/falcon.h` (BSD-2-Clause, the header proto-audit's
`xdp2_headers` extractor uses for the `Falcon-*` IR definitions — see
`name_mapping/table.rs`, `.xdp2_hdr("...", "falcon/falcon.h")`), the
sample builder `src/tools/packets/falcon/falcon.py`, and the sample
captures in `src/tools/packets/falcon/falcon.pcap`.
Project documentation: `documentation/protocol/falcon.md`. Userspace
reference implementation: <https://github.com/google/falcon>.

There is no IANA/UDP assignment yet; the port is a local constant
(`FALCON_UDP_PORT_NUM`, default 7777, overridable via configure).

The wire format is an MSB-first bit stream (bit 0 = the most significant
bit of byte 0), matching `falcon.py`'s `ctypes.BigEndianStructure`
definitions. `falcon.h` declares the same layout with dual
big-/little-endian C bitfield branches.

## Common base header (`falcon_base_hdr`, 24 bytes)

```
byte 0       version(4) | rsvd(4)          version = 1 (FALCON_PROTO_VERSION)
bytes 1-3    dest_cid (24)
bytes 4-6    dest_function (24)
byte 7       protocol_type(3) | packet_type(4) | ack_req(1)
bytes 8-11   ack_data_psn                 __be32
bytes 12-15  ack_req_psn                  __be32
bytes 16-19  psn                          __be32   (ACK family: timestamp_t1)
bytes 20-23  req_seqno                    __be32   (ACK family: timestamp_t2)
```

The ACK/NACK family (`falcon_base_ack_pkt`, `falcon_nack_pkt`) restates
bytes 0-15 inline and replaces the last two words with `timestamp_t1` /
`timestamp_t2`; data-bearing packets keep `psn` / `req_seqno`.

## Packet types (`enum falcon_pkt_type`, byte 7 bits 4-1)

| Type | Message | Structure | Size |
|-----:|---------|-----------|-----:|
| 0 | Pull Request | `falcon_pull_req_pkt` | 32 B |
| 3 | Pull Data | `falcon_pull_data_pkt` | 24 B + payload |
| 5 | Push Data | `falcon_push_data_pkt` | 28 B + payload |
| 6 | Resync | `falcon_resync_pkt` | 32 B |
| 8 | NACK | `falcon_nack_pkt` | 40 B |
| 9 | Base ACK | `falcon_base_ack_pkt` | 32 B |
| 10 | Extended ACK | `falcon_ext_ack_pkt` | 72 B |

## Protocol types (`enum falcon_protocol_type`, byte 7 bits 7-5)

| Type | ULP |
|-----:|-----|
| 2 | RDMA |
| 3 | NVMe |

## Message tails

```
falcon_pull_req_pkt:  base_hdr | rsvd1(16) | req_length(16) | rsvd2(32)
falcon_push_data_pkt: base_hdr | rsvd(16) | req_length(16) | payload[]
falcon_resync_pkt:    base_hdr | resync_code(8) | resync_pkt_type(4) |
                      rsvd1(4) | rsvd2(16) | vendor_defined(32)
falcon_base_ack_pkt:  base[0:16] | timestamps | telemetry (below)
falcon_nack_pkt:      base[0:16] | timestamps | telemetry | nack tail
falcon_ext_ack_pkt:   base_ack | data_ack_bitmap[16] | data_rx_bitmap[16] |
                      req_ack_bitmap[8]
```

Resync codes (`enum falcon_resync_code`), NACK codes (`enum
falcon_nack_code`) and the RNR NACK timeout table are in `falcon.h`
(`falcon_rnr_nack_field_val_to_timeout`; timestamps in units of 1/131072
s, `FALCON_TIMESTAMP_UNITS`).

## Telemetry group (bytes 24-31 of the ACK/NACK family)

MSB-first, per the spec's contiguous layout (which `falcon.h`'s
big-endian branch mirrors; its little-endian branch splits `rue_info`
into `rue_info1/2/3` pieces around the reserved bits — same wire
positions, different field spelling):

```
byte 24      hop_count(4) | rx_buffer_occ(5) | ecn_rx_pkt_cnt(1 of 14)
byte 25      ecn_rx_pkt_cnt(13 of 14) | rx_buffer_occ cont.
byte 26      ecn_rx_pkt_cnt cont. | rsvd5(1)
byte 27      rsvd6(8)
byte 28      rsvd7(8)
bytes 29-31  rsvd8(1) | rue_info(21) | oo_wind_notify(2)   [base ACK]
             rsvd8(1) | rue_info(23)                      [NACK]
```

## Switch-header overlays

`falcon_version_switch_header` (1 byte: `version(4) | rsvd(4)`) and
`falcon_packet_type_switch_header` (8 bytes: `rsvd1(32) |
rsvd2(24) | rsvd3(3) | packet_type(4) | rsvd4(1)`) are parse-time
views that overlay the message's own bytes 0 and 0-7 — they carry no
wire bytes of their own. proto-audit models the dispatch stack as
`[UDP(7777) → Falcon-Version-OV → Falcon-Packet-Type-OV → message]`
and collapses it to the bare message via the overlay mechanism
(`src/generator/pcap/embedded.rs`, `src/packet_parser.rs`), matching the
real `falcon.pcap` format.

## Known falcon.h quirks (fixed in-tree)

The big-endian bitfield branch of `falcon_packet_type_switch_header`
originally declared `rsvd2:1 / packet_type:4 / rsvd3:27`, placing
`packet_type` at byte 4 instead of byte 7 (the little-endian branch,
`falcon.py`, and the real captures all agree on byte 7 bits 4-1); and
the `rue_info: 21` declaration was missing its semicolon, which also
made `oo_wind_notify` unparseable. Both are fixed in-tree (dead code on
little-endian builds, but proto-audit's extractor reads the first
`#if` branch, so the fixes keep every source in agreement).
