# ERSPAN Type II header kit (DPDK `lib/net`)

A hand-finished `rte_erspan.h` that could be submitted to DPDK as
`net: add ERSPAN type II protocol header`, with everything that proves it
and the pieces the submission needs. It is a candidate: nothing here has
been sent upstream.

## Files

| File | Submitted upstream? | Purpose |
|---|---|---|
| `rte_erspan.h` | yes | The header. |
| `integration.patch` | yes (content) | `lib/net/meson.build` and `doc/api/doxy-api-index.md` entries; applies with `patch -p1` on the pinned DPDK. |
| `commit-msg.txt` | yes | The commit message. |
| `protocol`, `ir_source` | no | The protocol's canonical name (`ERSPAN`) and the source whose definition is the reference layout (`scapy`). |
| `checks.c` | no | Run-time decode/encode checks with wire bytes placed by hand from the specification's field table. |
| `layout_asserts.h` | no | Static assertions on every member's offset and the header's size, valid on either byte order. |

## Where the layout comes from

`draft-foschiano-erspan-03`, section 4.2 (Type II feature header, 8 octets):

| Octet | Bits | Field |
|---|---|---|
| 0 | 0–3 | Ver (4) |
| 0–1 | 4–15 | VLAN (12) |
| 2 | 0–2 | COS (3) |
| 2 | 3–4 | En (2) |
| 2 | 5 | T (1) |
| 2–3 | 6–15 | Session ID (10) |
| 4–5 | 0–11 | Reserved (12) |
| 5–7 | 4–23 | Index (20) |

Fields that cross an octet boundary (VLAN, Session ID, Index) are split
into per-octet members — `vlan_msb:4` + `vlan_lsb`, `session_id_msb:2` +
`session_id_lsb`, `index_msb:4` + `index_lsb[2]` — the way the MPLS label
is split in `rte_mpls.h` (`tag_msb` + `tag_lsb:4`).

**Why not one 16- or 32-bit bit-field container per word?** Because a C
bit-field occupies contiguous bits of the *host* value of its container,
and a sub-field that crosses an octet boundary is contiguous only in the
*wire* value. On a little-endian host a 12-bit VLAN at bit 4 is bits 0–3
and 8–15 of the 16-bit word's host value — no bit-field can name it. The
kernel's `erspan_base_hdr` uses one-octet bit-fields for the same
reason. This kit's first draft used 16/32-bit containers; `checks.c`
caught it on its first run (decode failed at the `ver` check).

## What the gate proves

`nix build .#proto-audit-dpdk-kits` (nix/proto-audit-dpdk-kits.nix):

1. No `TODO: describe` placeholder is left in the header.
2. `checks.c` compiles with `-Wall -Wextra -Werror -pedantic` against the
   pinned DPDK headers and passes on the host (little-endian).
3. The same binary is cross-compiled for big-endian powerpc64 and run
   under QEMU user-mode, so the header's `RTE_BIG_ENDIAN` branch is
   executed, not merely compiled.
4. The header's layout, read back by proto-audit's DPDK extractor, equals
   the `scapy` definition of ERSPAN: 8 fields agree, 4 of them through
   their split parts (`cross-gen --ir-source scapy --dpdk-header`).
5. The composed commit (header + `integration.patch`) passes DPDK's
   `devtools/checkpatches.sh` on the pinned DPDK: checkpatch, forbidden
   tokens, `__rte_experimental`/`__rte_internal`, alignment and packed
   attributes, release notes. One finding is expected and accepted: the
   `.mailmap` check reports the gate's identity as an unknown contributor,
   as it does for every new contributor (maintainers add the identity to
   `.mailmap` when merging).

The output directory holds the composed patch (`kit.patch`, signed off by
the gate's own identity — re-commit under yours), the check output
(`checkpatch.txt`, `unexpected.txt` empty), both check binaries and the
cross-gen JSON.

## Writing another kit

1. Scaffold it: `proto-audit generate --proto <Name> --target dpdk >
   upstream/dpdk/<name>/rte_<name>.h`, then replace every
   `TODO: describe from the specification.` with prose written from the
   public specification (never copied from another project), add the
   constants and `En`-style value macros, and set the copyright owner.
2. Write `checks.c` and `layout_asserts.h` by hand from the
   specification's field table; `ERSPAN`'s are a template.
3. Write `integration.patch` against the pinned DPDK (meson.build header
   list, Doxygen index), `commit-msg.txt`, `protocol` and `ir_source`.
4. Register it under `kits` in flake.nix and run the gate.

## Submitting (when you decide to)

Target the release in development at the time. The release note for this
kit, to add under "New Features" in that release's `release_XX_YY.rst`:

```rst
* **Added ERSPAN Type II protocol header.**

  Added the ``rte_erspan.h`` file defining the ERSPAN (Encapsulated Remote
  Switch Port Analyzer) Type II header.
```

Then, in a current DPDK checkout:

```sh
cp rte_erspan.h lib/net/
patch -p1 < integration.patch             # meson.build + doxy index
$EDITOR doc/guides/rel_notes/release_XX_YY.rst
git add -p && git commit -s -F commit-msg.txt   # your identity and sign-off
./devtools/checkpatches.sh -1           # .mailmap: expected to flag a new contributor
git format-patch -1 --stdout            # send to dev@dpdk.org, per the contributing guide
```
