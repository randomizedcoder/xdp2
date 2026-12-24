Title: NETCONF: add dissector for the SSH transport banner (RFC 6242 §5)

## What

Adds `epan/dissectors/packet-netconf.c`, a dissector for the
NETCONF-over-SSH transport banner (RFC 6242 section 5): every
session opens with the SSH identification string (RFC 4253
section 4.2), and NETCONF chunk-framed RPCs only start after the
SSH exchange completes — so the first bytes a tcp/830 capture
shows are this banner.

Dissected:

- `netconf.ssh_magic` — the "SSH-" prefix (FT_UINT32, shown hex)
- `netconf.ssh_version` — the protocol version digits
  ("2.0-"; FT_UINT32, shown hex)
- `netconf.payload` — the software/comments tail (FT_BYTES)

Truncated banners show exactly the fields that fit — each add is
bounds-guarded rather than throwing, so short frames stay
field-for-field clean (also the fuzzing-safe shape).

## Registration

- `dissector_add_uint("tcp.port", 830, …)` — the RFC 6242
  assignment (no preference needed).
- Dissector name `netconf`; column protocol "NETCONF", info
  "SSH transport banner".

## Scope (honest limits)

This models the banner prefix only — the part that is
unconditionally present on the wire before the SSH handshake.
base:1.0 EOM (`]]>]]>`) and chunked framing (RFC 6242 sections
4.1–4.2) are deliberately out of scope for this first patch and
listed as future work.

## Spec

RFC 6242 <https://www.rfc-editor.org/rfc/rfc6242> (standards
track, freely available); banner grammar from RFC 4253 section 4.2.

## Sample capture

One frame — the SSH-2.0 server banner on tcp/830:
<https://gitlab.com/wireshark/wireshark/-/wikis/SampleCaptures>
(row "NETCONF over SSH banner", `NETCONF_ssh_banner.pcap`).

## Self-review checklist

- builds clean as an in-tree dissector (`tools/prepare.py`,
  `ninja -C build`, no new warnings on the banner fields)
- the capture above dissects: `netconf.ssh_magic` = the "SSH-"
  4-byte value, `netconf.ssh_version` = "2.0-", payload = the
  software/comments tail
- no new strings need translation (`_U_` on unused params; no
  `VALS` tables in this patch)
