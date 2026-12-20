# EST — Enrollment over Secure Transport (field reference)

Authoritative spec: RFC 7030 (vendored verbatim at `specs/rfc7030.txt`).
EST wraps PKCS#10-style enrollment in HTTPS, with PKCS#7/CMS
protection (RFC 5652). The `/simpleenroll` response body is a DER
`ContentInfo` of type signedData.

## proto-audit model (embedded def, `src/generator/pcap/embedded.rs`)

The fixed 15-byte DER prefix of that response:

```
30 82 LL LL 06 09 2A 86 48 86 F7 0D 01 07 02
```

| Offset | Size | Field | Value |
|-------:|-----:|-------|-------|
| 0 | 1 | `seq_tag` | 0x30 (DER SEQUENCE) |
| 1 | 1 | `len_marker` | 0x82 (long-form 2-byte length) |
| 2 | 2 | `length` | content length (BE) |
| 4 | 1 | `oid_tag` | 0x06 (DER OID) |
| 5 | 1 | `oid_len` | 9 |
| 6 | 3 | `oid_hi` | 0x2A8648 (OID 1.2.840…) |
| 9 | 6 | `oid_lo` | 0x86F70D010702 (…113549.1.7.2, id-signedData) |

The signed-data content (certificates, digest algorithms) follows as
variable-length DER. Custom Lua dissector: `lua/est.lua` (name
registration, `UPPER_PDU_DISSECTORS` entry `est`); template
`pcap_templates/est.pcap`. Stock Wireshark 4.6 has no EST dissector
(the "Enterprise Security Technologies" acronym collision is ours to
carry — the mapping in `name_mapping/table.rs` predates the protocol
audit work and matches the OMI/wire names this audit uses).
