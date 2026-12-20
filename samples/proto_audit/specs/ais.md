# AIS — Automatic Identification System (curated field reference)

Authoritative spec: ITU-R M.1371-5, *Technical characteristics for an
automatic identification system using time-division multiple access in
the VHF maritime mobile frequency band* (Annex 2) — copyright ITU, not
freely redistributable; see
<https://www.itu.int/rec/R-REC-M.1371> (purchase) and the USCG
navigation pages for open summaries. This file is our BSD-licensed
field summary of the broadcast "Position Report Class A" (Message 1,
168 bits) — the layout proto-audit models as the protocol's canonical
message (embedded def in `src/generator/pcap/embedded.rs`; custom Lua
dissector `lua/ais.lua` — stock Wireshark 4.6 has no "ais" dissector,
the DSC/other maritime dissectors are separate protocols).

## Message 1 (Position Report Class A) — 168 bits, MSB first

| Bits | Size | Field |
|-----:|-----:|-------|
| 0 | 6 | `msg_id` (= 1) |
| 6 | 2 | `repeat` (0-3) |
| 8 | 30 | `mmsi` (user ID) |
| 38 | 4 | `nav_status` (0 = under way using engine) |
| 42 | 8 | `rot` (rate of turn, encoded: 128 = n/a, 0 = 0°/min, ±125 max) |
| 50 | 10 | `sog` (speed over ground, ×10 knots; 1023 = n/a) |
| 60 | 1 | `pos_acc` (1 = DGPS) |
| 61 | 28 | `longitude` (1/10000 min, signed; 0x6D1=181° = n/a) |
| 89 | 27 | `latitude` (1/10000 min, signed; 0x1A8384=91° = n/a) |
| 116 | 12 | `cog` (course over ground, ×10°; 3600 = n/a) |
| 128 | 9 | `true_heading` (degrees; 511 = n/a) |
| 137 | 6 | `timestamp` (UTC seconds, 60 = n/a, 61-63 = manual) |
| 143 | 2 | `special_manoeuvre` (0 = not, 1 = special) |
| 145 | 3 | `spare` |
| 148 | 1 | `raim` |
| 149 | 19 | `comm_state` (SOTDMA) |

The 16 fields tile the 168 bits exactly; the Lua dissector splits them
byte-granularly with masks (the audit's split-aware comparison covers
the granularity difference — the GUE pattern). The template
`pcap_templates/ais.pcap` carries message 1, MMSI 235009898, DGPS, 5.1
knots, 175° — see the embedded defaults.

The last 8 bits of a real AIS VHF burst carry the frame-check sequence
and end flags; over network transports (UDP 2947 style feeds) messages
appear as the bare 168-bit payload modeled here, or wrapped in
NMEA 0183 AIVDM sentences (a different, text-level encapsulation
proto-audit does not model).
