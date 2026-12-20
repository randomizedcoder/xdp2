# Protocol specification library

Reference texts for the curated protocols that stock Wireshark 4.6 has
no dissector for — the 39 remaining `validate --proto all` fails. The
increment plan (see `docs/dissectors.md`): for each family, save the
authoritative specification here, write a Lua dissector under `lua/`
loaded by every tshark invocation (`PROTO_AUDIT_LUA_DIR`), and flip the
family to validation Gold.

## What may be vendored

- **IETF RFCs and Internet-Drafts** — redistributable verbatim with
  their copyright notice intact (kept as fetched from rfc-editor.org).
- **BSD/Apache-licensed protocol docs** — vendored with attribution.
- **T10 / T13 / ITU / OPC Foundation specs** — *not* redistributable;
  for those this directory carries our own BSD-licensed curated field
  summaries (built from the Linux kernel headers proto-audit extracts
  its IR from) plus the canonical URL.

## Index

| Family | Protocols | Spec | File / link | Dissector |
|--------|-----------|------|-------------|-----------|
| SRP | SRP_Login_Req/Rsp/Rej, SRP_Cmd, SRP_Rsp, SRP_TSK_Mgmt, SRP_I/T_Logout, SRP_Cred_Req/Rsp (10) | T10 SRP r16a | [srp.md](srp.md) | `lua/scsi_srp.lua` — done |
| SSP | SSP_Frame_Hdr, SSP_Command_IU, SSP_TMF_IU, SSP_XFER_RDY, SSP_Response_IU (5) | T10 SAS-3 SSP | [sas.md](sas.md) | `lua/sas_ssp.lua` — done |
| SAS | SAS_Identify (1) | T10 SAS-3 | [sas.md](sas.md) | `lua/sas_ssp.lua` — done |
| ATA FIS | ATA_H2D_FIS, ATA_D2H_FIS (2) | T13 Serial ATA 3.x | [sas.md](sas.md) | `lua/ata_fis.lua` — done |
| Falcon | Falcon-Base-ACK, Falcon-Ext-ACK, Falcon-NACK, Falcon-Packet-Type-OV, Falcon-Pull-Data, Falcon-Pull-Request, Falcon-Push-Data, Falcon-Resync, Falcon-Version-OV (9) | OCP-NET Falcon Transport Rev 0.9 + our `src/include/falcon/falcon.h` (BSD-2) | [falcon.md](falcon.md) | done — `lua/falcon.lua` (UDP 7777, overlay-chain dispatch) |
| GUE | GUE (1) | RFC 8926 (draft-ietf-intarea-gue) | [draft-ietf-intarea-gue.txt](draft-ietf-intarea-gue.txt) | `lua/gue.lua` — done |
| NATS | NATS (1) | NATS wire protocol | [nats.md](nats.md) | `lua/nats.lua` — done |
| NETCONF | NETCONF (1) | RFC 6241 + RFC 6242 (chunk framing) | [rfc6241.txt](rfc6241.txt), [rfc6242.txt](rfc6242.txt) | `lua/netconf.lua` — done |
| DSA/EDSA | DSA, EDSA (2) | Linux net/dsa/tag_dsa.c (GPL-2.0 kernel) | [dsa.md](dsa.md) | done — lua/dsa_edsa.lua (dsa: exported_pdu name; edsa: ethertype 0xDADA) |
| Phonet | Phonet (1) | kernel uapi/linux/phonet.h (GPL-2.0) | [phonet.md](phonet.md) | done — lua/phonet.lua (exported_pdu name) |
| RMON | RMON (1) | RFC 2819 | [rfc2819.txt](rfc2819.txt) + [rmon.md](rmon.md) | done — lua/rmon.lua (exported_pdu name) |
| ACME | ACME (1) | RFC 8555 | [rfc8555.txt](rfc8555.txt) + [acme.md](acme.md) | done — lua/acme.lua (exported_pdu name) |
| EST | EST (1) | RFC 7030 | [rfc7030.txt](rfc7030.txt) + [est.md](est.md) | done — lua/est.lua (exported_pdu name) |
| AIS | AIS (1) | ITU-R M.1371-5 | to write (link only — ITU copyright) + [ais.md](ais.md) | done — lua/ais.lua (exported_pdu name) |
| OPC_DA | OPC_DA (1) | DCE 1.1 RPC C706 §12.5.1 (OPC Foundation spec license-blocked) | [opc_da.md](opc_da.md) | done — lua/opc_da.lua (exported_pdu name "opc-da") |
| HTTP3 | HTTP3 (1) | RFC 9114 + RFC 9000 §16 varints | [rfc9114.txt](rfc9114.txt) + [http3.md](http3.md) | done — lua/http3.lua (exported_pdu name "http3.frames"; a same-name Proto collides with the stock dissector) |

## Sources

- IETF: fetched from <https://www.rfc-editor.org/rfc/N.txt> (RFCs) and
  <https://www.ietf.org/archive/id/> (drafts)
- Kernel headers: `$PROTO_AUDIT_KERNEL_SRC` (see `nix/proto-audit-sources.nix`)
- T10 drafts: <https://www.t10.org/drafts.htm> (guest access form required)
