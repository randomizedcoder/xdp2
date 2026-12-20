# Phonet — Nokia PaHo packet protocol (curated field reference)

Authoritative spec: Linux `include/uapi/linux/phonet.h`
(`struct phonethdr`, GPL-2.0 kernel source — redistributable) and the
kernel's `Documentation/networking/phonet.rst`
(<https://docs.kernel.org/networking/phonet.html>). Phonet is the
packet protocol of the Nokia PaHo / lemmi world: the A-link
(data-overlay) family used inside Nokia hardware, surfaced in Linux by
the `phonet` module. This file is our BSD-licensed field summary; the
IR defs proto-audit extracts come from that same kernel header
(`name_mapping/table.rs`, `.kernel("phonethdr", "linux/phonet.h")`).

## The Phonet header (`struct phonethdr`, 7 bytes)

```
 0        1        2        3        4
 +--------+--------+--------+--------+--------+--------+--------+
 | pn_rdev| pn_sdev| pn_res |  pn_length (BE16) | pn_robj| pn_sobj|
 +--------+--------+--------+--------+--------+--------+--------+
```

| Offset | Size | Field | Meaning |
|-------:|-----:|-------|---------|
| 0 | 1 | `pn_rdev` | destination device (bits 2..7: PN address, bits 0..1: object port high bits) |
| 1 | 1 | `pn_sdev` | source device |
| 2 | 1 | `pn_res` | resource identifier, 0 for ordinary data (0xD9 software update, 0xF0 `PN_COMMGR` common message) |
| 3 | 2 | `pn_length` | total message length **including** this header, big-endian |
| 5 | 1 | `pn_robj` | destination object |
| 6 | 1 | `pn_sobj` | source object |

Device/object decomposition helpers (`pn_addr`, `pn_port` in the same
header): a `sockaddr_pn` holds `(family, obj, dev, resource)`; the PC
side address is `PN_DEV_PC` (0x10), and `PN_COMMGR` (0x10) is the
object of the common-message manager. Messages carrying payload start
with `struct phonetmsg` (`pn_trans_id`, `pn_msg_id`).

## proto-audit modeling

UpperPDU-routed (dissector name `phonet`, `lua/phonet.lua`): stock
Wireshark 4.6 has no Phonet dissector at all (`-G dissectors` finds no
"phonet" entry). The template `pcap_templates/phonet.pcap` carries a
common-message probe: rdev `PN_DEV_PC`, sdev 0x11, res 0xF0
(`PN_COMMON_MESSAGE`), length 7 (header only), robj/sobj `PN_COMMGR`.
All six IR fields agree 6/6 with the Lua dissection — the only family
with a perfect direct-slot agreement so far.

The Phonet family also covers the **Ulpi** device-access variant on
Linux (`phonet` netdev children); proto-audit tracks it under the same
canonical.
