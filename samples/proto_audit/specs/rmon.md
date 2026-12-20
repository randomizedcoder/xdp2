# RMON — Remote Network Monitoring (field reference)

Authoritative spec: RFC 2819 (vendored verbatim at `specs/rfc2819.txt`).
RMON is a MIB, not a wire protocol: probes are polled with SNMP, and
the event table's notifications (RFC 2819 §3.2.7) are raised as SNMPv1
traps.

## proto-audit model (embedded def, `src/generator/pcap/embedded.rs`)

The fixed 14-byte prefix of that SNMPv1 trap framing:

```
30 1C 02 01 00 04 06 "public" A4
```

| Offset | Size | Field | Value |
|-------:|-----:|-------|-------|
| 0 | 1 | `seq_tag` | 0x30 (DER SEQUENCE) |
| 1 | 1 | `seq_len` | message length |
| 2 | 1 | `version_tag` | 0x02 (DER INTEGER) |
| 3 | 1 | `version_len` | 1 |
| 4 | 1 | `version` | 0 (SNMPv1) |
| 5 | 1 | `community_tag` | 0x04 (DER OCTET STRING) |
| 6 | 1 | `community_len` | 6 |
| 7 | 6 | `community` | "public" (0x7075626C6963) |
| 13 | 1 | `pdu_tag` | 0xA4 (Trap-PDU) |

The trap's agent address, generic/specific trap values, timestamps, and
the RMON OID varbinds (the 1.3.6.1.2.1.16 subtree) follow as
variable-length DER. Custom Lua dissector: `lua/rmon.lua` (name
registration, `UPPER_PDU_DISSECTORS` entry `rmon`); template
`pcap_templates/rmon.pcap`. Stock Wireshark 4.6 has no "rmon"
dissector (its SNMP dissectors stop at the PDU layer).
