# DSA / EDSA — Marvell Distributed Switch Architecture tags (curated field reference)

Authoritative spec: Linux `net/dsa/tag_dsa.c` (GPL-2.0+ kernel source,
Copyright 2008-2009 Marvell Semiconductor — the header comment carries the
authoritative wire-format diagrams this file summarizes), plus the Marvell
Link Street (mv88e6xxx) data sheets for the register-level semantics. The
OCP-NET ecosystem overview lives at
<https://github.com/opencomputeproject/OCP-NET-Falcon> for the adjacent
Falcon protocol; the DSA framework itself is documented in the kernel's
`Documentation/networking/dsa/dsa.rst` and
<https://docs.kernel.org/networking/dsa/dsa.html>.

DSA tags are what a Marvell switch prepends to frames it sends up its
CPU port (and what the CPU prepends to inject frames back into the
switch): the tag carries the command (from-CPU / to-CPU / forward), the
source or destination switch device index (0-31), the port (0-31), and
for FROM_CPU traffic the 802.1Q VLAN id to forward under.

This file is our BSD-licensed field summary; every offset below was
cross-checked byte-for-byte against `net/dsa/tag_dsa.c` (kernel 7.0) —
specifically `dsa_xmit_ll` / `dsa_rcv_ll` / `edsa_xmit` / `edsa_rcv` and
the `DSA_HLEN` / `EDSA_HLEN` accounting in `net/dsa/tag.h`.

## Wire formats (kernel tag_dsa.c header diagram)

Regular (non-extended) DSA — the 4-byte tag occupies the frame's
ethertype slot (for 802.1Q-tagged input the outermost .1Q tag is
converted into a DSA tag in place):

```
| DA(6) | SA(6) | DSA tag(4) | inner ET(2) | payload... |
```

EDSA (extended) — a proper ethertype (ETH_P_EDSA 0xDADA) followed by two
zero bytes and the same 4-byte tag. EDSA_HLEN is 8 because the kernel
counts the ethertype bytes as part of the tag header:

```
| DA(6) | SA(6) | 0xDADA(2) | 0x0000(2) | DSA tag(4) | inner ET(2) | payload... |
```

Note: `dsa_etype_header_pos_tx/rx` treat the ethertype as part of the tag
("the EtherType is the first 2 bytes of the DSA header").

## The 4-byte DSA tag (MSB-first bit numbering)

```
byte 0: cmd(2) | tagged(1) | dev(5)
byte 1: port(5) | trunk/code[2](1) | code[1]/rsvd(1) | cfi(1)
byte 2: rsvd(3) | code[0]/cfi(1) | vid[11:8](4)
byte 3: vid[7:0]
```

| Field | Bits | Meaning |
|-------|------|---------|
| `cmd` | 0-1 | `enum dsa_cmd`: 0 TO_CPU, 1 FROM_CPU, 2 TO_SNIFFER, 3 FORWARD |
| `tagged` | 2 | the original frame was 802.1Q-tagged (rcv converts the tag back to a .1Q tag; xmit moves CFI from byte 2 to byte 1 bit 0) |
| `dev` | 3-7 | switch device index in the tree (0-31) |
| `port` | 8-12 | port number (0-31); TO_CPU: source port; FROM_CPU: destination port |
| `trunk` | 13 | FORWARD: source is a LAG (trunk); TO_CPU: bit 2 of the 3-bit code (see below) |
| `code[2:1]` | 13-14 | TO_CPU only: `enum dsa_code` (mgmt trap, frame2reg, IGMP/MLD trap, policy trap, ARP mirror, policy mirror) |
| `cfi` | 15 | copied from the 802.1Q TCI in tagged conversions |
| `code[0]` | 19 | TO_CPU only: LSB of the 3-bit code — the kernel reads `code = (t[1] & 0x6) \| ((t[2] >> 4) & 1)` |
| `vid` | 20-31 | 12-bit 802.1Q VLAN id used on FROM_CPU injection (MV88E6XXX_VID_BRIDGED/STANDALONE defaults) |

The cmd-dependent aliases (bit 13 = trunk or code[2], bit 19 = code[0]
or the .1Q CFI) are why a static field layout can only model the
common superset — proto-audit's IR defs (the `kernel`-column fallback in
`src/generator/pcap/embedded.rs`) model the tag as the two 16-bit words
`tag_hi` / `tag_lo`, and the Lua dissector splits them byte-granularly
(cmd/tagged/dev/port/vid — the split comparison in `src/comparator.rs`
tolerates the different granularity).

## proto-audit modeling

- **DSA** is UpperPDU-routed (a bare regular-DSA frame has no ethertype
  a dissector table could match): the 4-byte tag is an exported_pdu
  payload, dissector name `dsa` (registration pattern 1,
  `lua/dsa_edsa.lua`).
- **EDSA** is routed via EtherType 0xDADA (the kernel's ETH_P_EDSA) —
  the first ethertype-table Lua registration in the audit (pattern 3).
  The EDSA IR def follows the kernel layering exactly: `rsvd` (the two
  zero bytes), then the tag words, then the inner ethertype (chainable —
  `edsa_hdr`'s `etype` dispatches the encapsulated protocol).
- One xdp2 quirk worth noting: `src/include/xdp2/proto_defs/ethernet/
  proto_edsa.h` models the EDSA header as `__u8 tag[8]` + inner
  ethertype — 10 bytes after the frame ethertype, two bytes longer than
  the kernel's `[0x0000][tag 4][inner ET]` (the kernel's EDSA_HLEN 8
  already includes the ethertype bytes). The proto-audit xdp2_headers
  extractor cannot read the fixed-array struct either (no C struct
  fields to extract), so the embedded kernel-fallback def is the
  reference the audit reports for this family.
