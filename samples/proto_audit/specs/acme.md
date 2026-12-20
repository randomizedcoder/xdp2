# ACME — Automatic Certificate Management Environment (field reference)

Authoritative spec: RFC 8555 (vendored verbatim at `specs/rfc8555.txt`).
ACME is Let's Encrypt's certificate-issuance protocol: HTTPS request
and response pairs carrying JOSE-signed JSON objects. There is no
binary wire format — the request POST body is the *flattened JSON
serialization of a JWS* (RFC 7515 §7.2), whose first member is always
`"protected"`.

## proto-audit model (embedded def, `src/generator/pcap/embedded.rs`)

The fixed prefix of the flattened-JWS body — 13 bytes:

```
{"protec ted":
```

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 8 | `preamble1` = `'{"protec'` (0x7B2270726F746563) |
| 8 | 5 | `preamble2` = `'ted":'` (0x746564223A) |

The JWS `payload` and `signature` members (plus the base64url padding
noise of any real capture) follow as variable-length JSON. Custom Lua
dissector: `lua/acme.lua` (name registration, `UPPER_PDU_DISSECTORS`
entry `acme`); template `pcap_templates/acme.pcap`. Stock Wireshark
4.6 has no ACME dissector.

## Related transport context

ACME over HTTPS uses the RFC 9110 framing with content type
`application/jose+json`; over QUIC it rides HTTP/3. proto-audit models
the JSON-level prefix only — TLS records, TCP/QUIC framing, and the ACME
directory-fetch dance are out of scope (the same fixed-prefix modeling
precedent as NATS/NETCONF).
