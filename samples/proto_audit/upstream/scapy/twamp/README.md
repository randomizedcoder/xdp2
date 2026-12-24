# scapy upstream: TWAMP contribution kit

Third upstream submission from the scapy-generation-plan Phase 4.3 gap
set (after eCPRI and sFlow). Everything needed to open the PR against
[secdev/scapy](https://github.com/secdev/scapy) is in this directory.

**Status: submitted —
[secdev/scapy#5367](https://github.com/secdev/scapy/pull/5367)**
(fork branch `contrib-twamp`; commits carry their `AI-Assisted`
disclosure tag per their CONTRIBUTING.md).

## Contents

| File | Lands in the PR as |
|---|---|
| `twamp.py` | `scapy/contrib/twamp.py` |
| `test/contrib/twamp.uts` | `test/contrib/twamp.uts` |
| `run_uts.py` | kit-only driver (not submitted) |

## Scope

TWAMP (Two-Way Active Measurement Protocol, RFC 5357), absent from
scapy while its sibling STAMP (RFC 8762) has `scapy/contrib/stamp.py`
and tshark dissects both the control (`twamp.control`) and test
(`twamp.test`, `owamp.test`) protocols:

- TWAMP-Test Session-Sender packet (RFC 5357 §4.1.1) — also the
  OWAMP-Test packet format of RFC 4656 §4.1.2 (`OWAMPTest` alias)
- TWAMP-Test Session-Reflector packet (RFC 5357 §4.2.1) — the sender
  packet plus the 27-octet reflector extension
- the error estimate of RFC 4656 §4.1.2 with the S/Z/Scale/Multiplier
  bit layout, Z selecting the timestamp format of RFC 8186
- all eight TWAMP-Control messages (RFC 5357 §3, formats from RFC 4656
  §3): Server-Greeting, Set-Response, Server-Start,
  Request-TW-Session, Accept-Session, Start-Sessions,
  Start-Sessions ACK, Stop-Sessions
- the 16-octet Request-TW-Session address slots: IPv6 address, or
  IPv4 address in the first four octets followed by 12 MBZ octets,
  per the IPVN nibble (RFC 4656 §3.5)
- TCP port 862 bound to the Server-Greeting (always the first message
  of a control connection, RFC 5357 §3.1)

## Design notes

- **TWAMP-Control has no per-message type field**: the message carried
  by a TCP segment is determined by its position in the conversation
  (the Wireshark dissector tracks the state machine). Each message is
  therefore its own class; only the greeting, which is always first,
  is bound to the port. Later messages dissect with the explicit
  class of the message at hand.
- **Timestamps stay raw.** `TWAMPTimeStampField` keeps the 64-bit
  wire value in every direction (build, dissection, attribute access)
  and only switches the rendering with the Z bit: NTP 64-bit when
  clear, truncated PTP of RFC 8186 when set — the same rule tshark
  applies. This avoids the field-order hazard that
  `MultipleTypeField`-based timestamp switching has: building
  `scapy.contrib.stamp` STAMP packets with a raw Z=1 timestamp raises
  (the value is shifted by the NTP `any2i` while the Z bit is still
  at its default, then overflows the 64-bit pack).
- **Receive vs sender timestamp Z bits**: the reflector's receive
  timestamp format follows the reflector's own error estimate, the
  echoed sender timestamp follows the echoed sender error estimate —
  matching the tshark dissector's offsets exactly.
- The Command Number field is named `command_number` because a field
  named `command` is shadowed by the `Packet.command()` method on
  attribute reads.
- The Set-Response Key ID is 80 octets per RFC 4656 §3.1; the
  Wireshark dissector only displays the first 40 octets
  (`twamp.control.keyid` is registered with a 40-octet `add_item`
  call), a quirk kept out of the module.

## Verification (all run against this tree)

1. **UTscapy**: `python3 run_uts.py` — 45/45 pass (golden byte
   equality for every message, dissection/rebuild round-trips, IPv4
   and IPv6 request addresses, the IPVN nibble split, Z-bit rendering
   of NTP and truncated-PTP timestamps, kwargs-order independence,
   TCP port 862 binding). In-tree against current master:
   `python -m scapy.tools.UTscapy -t test/contrib/twamp.uts` — 45/45;
   flake8 clean with the repo config.
2. **Golden bytes vs Wireshark's own generator**: every message was
   byte-compared against the output of Wireshark's
   `test/captures/generators/twamp/mktwamp.py` (the reference
   generator of `twamp_coverage.pcap`), all forms agreeing.
3. **Cross-dissection vs Wireshark/tshark 4.6**: the complete 52-frame
   `twamp_coverage.pcap` conversation set (five TCP control
   conversations including the reassembled greeting and IPv6 control,
   all eight message types, every accept error value, IPv4/IPv6/zero
   request addresses, sender and reflector test packets with and
   without the Z bit over IPv4 and IPv6, and the three OWAMP-Test
   packets) was rebuilt with this module and dissected by tshark
   alongside the original capture: **all 49 `twamp.*`/`owamp.*`
   fields agree in all 52 frames** (state-machine message identity,
   field values, NTP/PTP timestamp renderings).

Reproduce (3) with `mktwamp.py` from the Wireshark tree, a builder
using this module, and

    tshark -r mine.pcap -d udp.port==8760,owamp.test -T fields \
        -e twamp.control.<...> -e twamp.test.<...> ...

per frame.
