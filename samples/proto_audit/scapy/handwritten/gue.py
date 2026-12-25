# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 randomizedcoder <https://github.com/randomizedcoder>
# Hand-written scapy layer of the proto_audit package
# (samples/proto_audit/scapy/handwritten/, claimed in handwritten.toml)

"""
GUE (Generic UDP Encapsulation, draft-ietf-intarea-gue-09)

Implements the variant-0 header (variant:2 | C:1 | hlen:5,
proto/ctype, big-endian flags), the hlen-counted extension
section, and the variant-1 direct-IP encapsulation, per the layout
used by the kernel (include/net/gue.h, net/ipv4/fou_core.c):

    IP()/UDP(sport=6080, dport=6080)/GUE(
        proto_ctype=4)/IP(src="10.0.0.1", dst="10.0.0.2")/UDP()/"payload"

    IP()/UDP(sport=6080, dport=6080)/GUE(
        proto_ctype=4, flags=GUE_FLAG_PRIV,
        priv=GUEPriv(priv_flags=GUE_PFLAG_REMCSUM,
                     remcsum_start=20, remcsum_offset=26))/IP()/UDP()

Layout (draft sections 2-3):

  byte 0    variant:2 | C:1 | hlen:5
  byte 1    proto (C=0: IP protocol number) / ctype (C=1: control type)
  bytes 2-3 flags, big-endian; bit 0 (mask 0x8000) is P (private)
  ...       extension section, hlen * 4 bytes:
              flags == 0x0001 (P is the only flag set):
                private data flags (4 bytes, BE; bit 31 on the wire,
                matching the kernel's GUE_PFLAG_REMCSUM = htonl(1<<31)),
                remcsum_start + remcsum_offset when REMCSUM is set,
                remaining bytes are surplus
              any other flag bit set: the extensions are left
                undecoded (gue.ext_data)
              no flags: the bytes are surplus
  ...       C=1 and ctype 255: 4-byte ExID (experimental control)
  ...       C=0: inner packet, dispatched on proto (IP, IPv6, ICMP, UDP)

Variant 1 carries no GUE header at all: the UDP payload is a bare
IP packet.  dispatch_hook peeks at the first two bits and hands
dissection straight to IP/IPv6 (invalid IP versions stay visible as
GUEDirect).  Variants 2 and 3 are reserved and dissect as GUE with
the variant field surfaced.

hlen is derived on build from the extension length (4-byte words)
when left at None; proto_ctype defaults to 4 (IPIP) to match the
generator's IR defaults.
"""

from scapy.fields import (
    BitField,
    ByteField,
    ConditionalField,
    PacketLenField,
    ShortField,
    StrField,
    StrLenField,
    XBitField,
    XIntField,
)
from scapy.layers.inet import ICMP, IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet, bind_bottom_up, bind_layers

__all__ = [
    "GUE",
    "GUEDirect",
    "GUEPriv",
    "GUE_PORT",
    "GUE_FLAG_PRIV",
    "GUE_PFLAG_REMCSUM",
    "gue_ctypes",
]

# IANA-assigned GUE port (the kernel's fou/gue default)
GUE_PORT = 6080

# header flag bits (big-endian flags word; bit 0 on the wire, matching
# the kernel's GUE_FLAG_PRIV = htons(1 << 0))
GUE_FLAG_PRIV = 0x0001

# private-data flags (big-endian word; bit 31 on the wire, matching
# the kernel's GUE_PFLAG_REMCSUM = htonl(1 << 31))
GUE_PFLAG_REMCSUM = 0x80000000

# control types (C=1): 1-254 are reserved, 255 is experimental
# (first 4 bytes of the control data carry the ExID)
gue_ctypes = {
    0: "fragment",
    255: "experimental",
}


class GUEPriv(Packet):
    """P-flag-only extension section: private data flags, the REMCSUM
    parameters, and the surplus bytes hlen still covers."""
    name = "GUE private extension"
    fields_desc = [
        XBitField("priv_flags", 0, 32),
        ConditionalField(
            ShortField("remcsum_start", 0),
            lambda p: p.priv_flags is not None
            and (p.priv_flags & GUE_PFLAG_REMCSUM)),
        ConditionalField(
            ShortField("remcsum_offset", 0),
            lambda p: p.priv_flags is not None
            and (p.priv_flags & GUE_PFLAG_REMCSUM)),
        StrField("surplus", b""),
    ]


class GUEDirect(Packet):
    """Variant 1 whose inner IP version is neither 4 nor 6."""
    name = "GUE variant 1 (invalid IP version)"
    fields_desc = []


class GUE(Packet):
    name = "GUE"
    PROTOCOL_NAME = "GUE"
    fields_desc = [
        BitField("variant", 0, 2),
        BitField("c", 0, 1),
        BitField("hlen", None, 5),
        ByteField("proto_ctype", 4),
        XBitField("flags", 0, 16),
        # extension section (hlen * 4 bytes): exactly one of priv
        # (P the only flag), ext_data (any other flag set) or surplus
        # (no flags) is active
        ConditionalField(
            PacketLenField("priv", None, GUEPriv,
                           length_from=lambda p: (p.hlen or 0) * 4),
            lambda p: p.flags == GUE_FLAG_PRIV),
        ConditionalField(
            StrLenField("ext_data", b"",
                        length_from=lambda p: (p.hlen or 0) * 4),
            lambda p: p.flags is not None and (p.flags & ~GUE_FLAG_PRIV)),
        ConditionalField(
            StrLenField("surplus", b"",
                        length_from=lambda p: (p.hlen or 0) * 4),
            lambda p: not p.flags),
        # experimental control data (C=1, ctype 255) starts with the ExID
        ConditionalField(
            XIntField("exid", None),
            lambda p: p.c == 1 and p.proto_ctype == 255),
    ]

    @classmethod
    def dispatch_hook(cls, _pkt=None, *args, **kargs):
        if _pkt:
            variant = _pkt[0] >> 6
            if variant == 1:
                # no GUE header: the payload is a bare IP packet
                if _pkt[0] >> 4 == 4:
                    return IP
                if _pkt[0] >> 4 == 6:
                    return IPv6
                return GUEDirect
        return cls

    def post_build(self, p, pay):
        if self.hlen is None:
            fl = self.flags or 0
            if fl == GUE_FLAG_PRIV and self.priv is not None:
                n = len(bytes(self.priv))
            elif fl & ~GUE_FLAG_PRIV:
                n = len(self.ext_data or b"")
            else:
                n = len(self.surplus or b"")
            # hlen counts 4-byte words of the extension section
            p = bytes([(p[0] & 0xE0) | (n // 4)]) + p[1:]
        return p + pay


bind_layers(GUE, IP, proto_ctype=4)
bind_layers(GUE, IPv6, proto_ctype=41)
bind_layers(GUE, ICMP, proto_ctype=1)
bind_layers(GUE, UDP, proto_ctype=17)

bind_bottom_up(UDP, GUE, sport=GUE_PORT)
bind_bottom_up(UDP, GUE, dport=GUE_PORT)
bind_layers(UDP, GUE, sport=GUE_PORT, dport=GUE_PORT)
