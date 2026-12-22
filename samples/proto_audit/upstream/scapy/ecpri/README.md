# scapy upstream: eCPRI contribution kit

First upstream submission from the scapy-generation-plan Phase 4.3 gap
set. Everything needed to open the PR against
[secdev/scapy](https://github.com/secdev/scapy) is in this directory —
the module, its UTscapy campaign, and this guide.

**Status: submitted —
[secdev/scapy#5365](https://github.com/secdev/scapy/pull/5365)**
(fork branch `contrib-ecpri`; commit carries their `AI-Assisted`
disclosure tag per their CONTRIBUTING.md).

## Contents

| File | Lands in the PR as |
|---|---|
| `ecpri.py` | `scapy/contrib/ecpri.py` |
| `test/contrib/ecpri.uts` | `test/contrib/ecpri.uts` |
| `run_uts.py` | kit-only driver (not submitted) |

## Scope

The eCPRI common header (eCPRI spec v2.0/2.1, publicly available at
<https://www.ecpri.org/>) plus the message bodies of the real-time
messages used on 5G fronthaul:

- common header: revision / reserved / C bit, message type (full IANA
  table), Payload Size derived from the body on build
- message-type payload dispatch (`guess_payload_class`)
- message concatenation (C bit) — the next message chains as a payload
- bodies: IQ Data, Bit Sequence, Real-Time Control Data, Generic Data
  Transfer, One-Way Delay Measurement (uniform 20-byte layout:
  measurement id, action type, 48+32-bit timestamp, 64-bit compensation)
- Ether binding on EtherType 0xAEFE; no default UDP binding (eCPRI over
  UDP uses deployment-specific ports — noted in the module docstring)

Deliberately out of scope for the first PR (follow-ups if maintainers
want them): Remote Memory Access, Event Indication, and the IWF message
bodies.

## Verification (all run against this tree)

1. **UTscapy**: `python3 run_uts.py` — 15/15 pass (the driver registers
   `ecpri.py` as `scapy.contrib.ecpri`, exactly what the import resolves
   to once merged; inside the scapy tree, run
   `./test/run_tests -t test/contrib/ecpri.uts` instead).
2. **Cross-dissection vs Wireshark/tshark 4.6**: packets built by the
   module were pcap'd and dissected by tshark — field-level agreement on
   revision, C bit, message type, Payload Size (10/7/20/4-byte bodies),
   PC_ID/RTC_ID, sequence IDs, measurement id, action type, timestamp,
   and compensation value (12345 → "0.188370 nanoseconds" sub-ns
   display). The 0x05 body layout was established empirically from the
   dissector (uniform 20 bytes, action-type discriminator) — the module
   matches it exactly.
3. **Provenance**: implemented from the public eCPRI specification and
   verified against tshark 4.6's dissector — not copied from any
   Wireshark/scapy code (the implement-not-copy posture,
   `specs/INDEX.md`).

## Submitting

```bash
# 1. fork secdev/scapy on GitHub, then:
git clone --filter=blob:none git@github.com:<you>/scapy.git
cd scapy && git checkout -b contrib-ecpri

# 2. copy the submission files
cp <kit>/ecpri.py scapy/contrib/ecpri.py
cp <kit>/test/contrib/ecpri.uts test/contrib/ecpri.uts

# 3. verify inside the tree
./test/run_tests -t test/contrib/ecpri.uts
python3 -m flake8 scapy/contrib/ecpri.py   # scapy uses flake8 config in-tree

# 4. also worth running the doc/changelog touch points scapy requires:
#    - scapy/contrib/ecpri.py has the scapy.contrib.description/status
#      headers (done)
#    - add to test/configs/utsc.sparse if the CI campaign needs it (the
#      default master config picks up test/contrib/*.uts automatically)

# 5. push and open the PR
git push -u origin contrib-ecpri
gh pr create --repo secdev/scapy --title "Add eCPRI layer (enhanced Common Public Radio Interface)" --body-file <pr-body.md>
```

## PR description draft

> Adds an eCPRI layer (`scapy.contrib.ecpri`): the common header of the
> eCPRI specification (v2.0/2.1, https://www.ecpri.org/) — revision,
> C-bit, message type (full type table), Payload Size — with payload
> dispatch per message type, message concatenation via the C bit, and
> the bodies of the real-time messages used on 5G fronthaul (IQ Data,
> Bit Sequence, Real-Time Control Data, Generic Data Transfer, One-Way
> Delay Measurement). Binds to EtherType 0xAEFE; eCPRI-over-UDP ports
> are deployment-specific, so no default UDP binding is installed.
>
> UTscapy campaign included (15 tests: builds, dissections, C-bit
> concatenation, explicit Payload Size). Field layout cross-verified
> against Wireshark/tshark 4.6 dissection of module-built packets.
>
> Follow-ups possible if there's interest: Remote Memory Access, Event
> Indication, and IWF message bodies.

## Kit-local notes

- The generated counterpart of the common header ships in the
  `scapy/proto_audit/` package (`ecpri.py` there is generated from IR;
  this module is the hand-finished upstream form).
- The 0x05 "One-Way Delay Measurement" replaced eCPRI 1.0's separate
  request/response delay messages — a single class with an action-type
  enum is the spec-correct shape.
