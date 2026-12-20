# OPC Data Access — field reference (DCE RPC bind preamble model)

Authoritative spec: the OPC Foundation "OPC Data Access Custom Interface
Standard" is license-blocked and cannot be vendored — see the OPC
Foundation web site for the specification text. OPC DA travels over
DCOM, i.e. DCE 1.1 RPC, whose framing is specified in The Open Group
C706 (freely redistributable): §12.5.1 for the connection-oriented PDU
header and §14 for the data representation format label. This file
summarizes the wire prefix our model captures (BSD-2-Clause, same as
the rest of `specs/`).

## proto-audit model (embedded def, `src/generator/pcap/embedded.rs`)

Every OPC-DA session opens with a version-5.0 RPC bind request. The
def models the 14-byte fixed header of that PDU:

```
05 00 0B 03 10 00 48 00 00 00 01 00 00 00
```

| Offset | Size | Field | Value | Notes |
|-------:|-----:|-------|-------|-------|
| 0 | 1 | `version_major` | 5 | |
| 1 | 1 | `version_minor` | 0 | |
| 2 | 1 | `packet_type` | 11 (bind) | |
| 3 | 1 | `flags` | 3 (first+last fragment) | |
| 4 | 2 | `data_rep` | 0x1000 | little-endian ints, ASCII, IEEE float |
| 6 | 2 | `frag_length` | 72 | little-endian |
| 8 | 2 | `auth_length` | 0 | little-endian |
| 10 | 4 | `call_id` | 1 | little-endian |

`data_rep` is itself read big-endian (wire bytes `10 00` = 0x1000;
C706 §14): byte 0 = 0x10 selects little-endian integers, byte 1 = 0x00
ASCII, bytes 2–3 = 0x0000 IEEE floating point. All length and ID
fields after it follow that representation, so the def marks them
`Endian::Little`.

## Dissector

Custom Lua: `lua/opc_da.lua`, registered by name (pattern 1,
exported_pdu) as `opc-da`. Stock Wireshark 4.6 has no OPC-DA
dissector (its DCE-RPC dissector registers only in TCP-port-135
conversations, never by name). Lua `ProtoField.uint16`/`uint32`
extract big-endian, so the little-endian fields are added with an
explicit `range:le_uint()` value. Template:
`pcap_templates/opc_da.pcap`.
