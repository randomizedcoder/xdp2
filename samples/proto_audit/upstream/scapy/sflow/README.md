# scapy upstream: sFlow contribution kit

Second upstream submission from the scapy-generation-plan Phase 4.3 gap
set (after eCPRI). Everything needed to open the PR against
[secdev/scapy](https://github.com/secdev/scapy) is in this directory.

**Status: submitted —
[secdev/scapy#5366](https://github.com/secdev/scapy/pull/5366)**
(fork branch `contrib-sflow`; commits carry their `AI-Assisted`
disclosure tag per their CONTRIBUTING.md).

## Contents

| File | Lands in the PR as |
|---|---|
| `sflow.py` | `scapy/contrib/sflow.py` |
| `test/contrib/sflow.uts` | `test/contrib/sflow.uts` |
| `netflow-port-fix.patch` | applied to `scapy/layers/netflow.py` (see below) |
| `run_uts.py` | kit-only driver (not submitted) |

## Scope

The sFlow v5 datagram (RFC 3176, InMon's sampling protocol — the
monitoring protocol carried on UDP port 6343, absent from scapy):

- datagram: version, agent address (IPv4/IPv6), sub-agent id, sequence
  number, uptime, sample count (derived on build)
- sample dispatch per data format tag (20-bit enterprise + 12-bit
  format): flow sample, counters sample, expanded flow sample,
  expanded counters sample; sample lengths and record counts derived
  on build
- heterogeneous record lists via `PacketListField(next_cls_cb=...)` —
  elements bound by the announced sample/record lengths, records
  advancing by roundup4(length) with an explicit alignment pad field
- covered flow records: raw packet header (header length derived),
  ethernet frame (MACs padded to 4-byte boundaries), extended switch,
  extended router (IPv4/IPv6 next hop)
- covered counters records: generic interface counters (admin/oper
  status flags), ethernet interface counters (13 dot3Stats counters),
  VLAN counters
- unknown/enterprise records and samples dissect as raw data

Deliberately out of scope for this PR (follow-ups if wanted): IPv4/IPv6
data records, extended gateway/user/URL/MPLS/NAT records, token ring /
100baseVG / 802.11 / LAG / processor / radio counters records, sFlow
v2/v4 datagrams.

## The netflow port fix (part of the PR)

scapy's `netflow.py` claimed UDP 6343 as a "classic NetFlow port",
which shadows the sFlow binding (the sFlow layer is unusable for
dissection while netflow wins the payload guess). 6343 is
IANA-assigned to sFlow (NetFlow's classic collector ports are
2055/2056/9995/9996 — 2055 is IANA's NetFlow port), and Wireshark
dissects 6343 as sFlow. The PR drops 6343 from netflow's bind list
(`netflow-port-fix.patch`); NetFlow on 2055/9995/… still binds.

## Verification (all run against this tree)

1. **UTscapy**: `python3 run_uts.py` — 20/20 pass (builds, dissection
   round-trips, byte-exact rebuilds, alignment pads, derived counts,
   IPv6 agent, expanded samples, unknown record/sample, UDP binding
   incl. ephemeral source port). In-tree against current master:
   `python -m scapy.tools.UTscapy -t test/contrib/sflow.uts` — 20/20;
   flake8 clean.
2. **Cross-dissection vs Wireshark/tshark 4.6**: a module-built
   datagram (flow sample with raw-packet-header/ethernet-frame/
   extended-switch records + counters sample with generic/VLAN counter
   records) was pcap'd and dissected by tshark with full field-level
   agreement — every tag, length, count and value (sample length 128,
   record counts 3/2, record lengths 30/24/16/88/28, frame length 74,
   sampled header length 14 with the embedded Ethernet header, MAC
   padding, ifSpeed 10^8, admin+oper up, VLAN 100 …). The layouts
   were established from RFC 3176 and the alignment/padding rules
   verified empirically against the dissector.
3. **Provenance**: implemented from RFC 3176 (public IETF spec) and
   cross-verified against tshark 4.6 — not copied from any
   Wireshark/scapy code (implement-not-copy posture, `specs/INDEX.md`).

## Submitting

```bash
# 1. fork secdev/scapy on GitHub, then:
git clone --filter=blob:none git@github.com:<you>/scapy.git
cd scapy && git checkout -b contrib-sflow

# 2. copy the submission files + apply the port fix
cp <kit>/sflow.py scapy/contrib/sflow.py
cp <kit>/test/contrib/sflow.uts test/contrib/sflow.uts
git apply <kit>/netflow-port-fix.patch

# 3. verify inside the tree
python -m scapy.tools.UTscapy -t test/contrib/sflow.uts
python3 -m flake8 scapy/contrib/sflow.py

# 4. push and open the PR (two commits: the netflow port fix, then the layer)
git push -u origin contrib-sflow
gh pr create --repo secdev/scapy ...
```

## PR description draft

> Adds `scapy.contrib.sflow`: the sFlow v5 (RFC 3176) sampling/monitoring
> protocol carried on UDP port 6343 — the datagram (agent address
> IPv4/IPv6), flow/counters samples and their expanded variants with
> per-format-tag payload dispatch, and the common record types: raw
> packet header, ethernet frame (MACs padded to 4-byte boundaries),
> extended switch, extended router, generic/ethernet interface counters
> and VLAN counters. Lengths and counts are derived on build; records
> advance by the announced length rounded up to 4 bytes, with unknown
> and enterprise-specific records dissecting as raw data.
>
> This also removes 6343 from netflow's "classic ports" bind list: it is
> the IANA-assigned sFlow port (NetFlow's are 2055/2056/9995/9996) and
> claiming it shadows the sFlow layer for dissection. NetFlow bindings
> on their classic ports are unchanged.
>
> UTscapy campaign included (20 tests). Field layout cross-verified
> against Wireshark/tshark 4.6 dissection of module-built packets
> (field-level agreement).

## Kit-local notes

- `PacketListField` gotcha (learned here): `count_from` is silently
  ignored when `next_cls_cb` is set; record lists must be bounded with
  `length_from` instead, and elements must put their leftover bytes in
  a Padding layer (`extract_padding`) for the list continuation to work.
- The generated counterpart of the datagram header ships in the
  `scapy/proto_audit/` package; this module is the hand-finished
  upstream form.
