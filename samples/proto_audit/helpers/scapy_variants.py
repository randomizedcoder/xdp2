#!/usr/bin/env python3
"""Build non-template instances of a conditional scapy layer (ir-def-quality
batch 13).

The gold-scan crosscheck checks ONE template per protocol, so a def whose
layout depends on a discriminator is only ever exercised on the template's
message type — ICMP's union arms were flattened with the echo shape for ten
batches because the template is an echo request. This helper takes the
template packet, rebuilds its <ScapyClass> layer once per discriminator value
of every modelled ConditionalField condition (the same `cond_model` the dump
helper uses), and writes each rebuilt packet as a one-record pcap. The
crosscheck then treats every variant as a template: tshark (P1) vs the
native walk (P2).

usage: scapy_variants.py TEMPLATE.pcap ScapyClass OUTDIR
output (stdout): JSON {"class", "variants": [{"field", "value", "file",
                    "scapy_fields": [[name, value], ...]}], "error": null|str}
"""
import inspect
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scapy_dump import cond_model, get_packet_class, unwrap_field  # noqa: E402

# Cap per discriminator: a 20-value `in` list still needs only a few arms.
MAX_VALUES_PER_FIELD = 6


def leaf_values(cond):
    """Discriminator (field, [values]) a modelled condition can be
    exercised with; None when the condition cannot be driven."""
    op = cond["op"]
    if op == "in":
        return cond["field"], list(cond["values"])
    if op == "eq":
        return cond["field"], [cond["value"]]
    if op == "ne":
        return cond["field"], [cond["value"] + 1]
    if op == "bits_any":
        return cond["field"], [cond["mask"]]
    if op == "not":
        inner = leaf_values(cond["cond"])
        if inner is None:
            return None
        # Make the inner condition false: invert the first value
        field, values = inner
        return field, [values[0] ^ (values[0] or 1)]
    if op in ("any", "all"):
        for sub in cond["conds"]:
            got = leaf_values(sub)
            if got is not None:
                if op == "any":
                    return got
                field, values = got
                return field, values[:1]
        return None
    return None


def discriminator_values(cls):
    """{discriminator field: [values]} over the class's ConditionalFields."""
    per_cond = {}
    for f in cls.fields_desc:
        cond = cond_model(cls, f)
        if cond is None or cond["op"] == "unparsed":
            continue
        got = leaf_values(cond)
        if got is None:
            continue
        field, values = got
        per_cond.setdefault(field, []).append(values)
    # Round-robin over the conditions on one discriminator so a long `in`
    # list on the first field cannot starve a later arm of its values.
    out = {}
    for field, cond_values in per_cond.items():
        chosen = []
        while len(chosen) < MAX_VALUES_PER_FIELD and any(cond_values):
            for values in cond_values:
                while values and values[0] in chosen:
                    values.pop(0)
                if values and len(chosen) < MAX_VALUES_PER_FIELD:
                    chosen.append(values.pop(0))
        out[field] = chosen
    return out


def plain(value):
    """JSON-safe field value (bytes → hex, everything else via str)."""
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, (int, float, str)) or value is None:
        return value
    return str(value)


def build_variants(template, class_name, outdir):
    import scapy.all as s
    from scapy.packet import Packet

    with s.PcapReader(template) as pr:
        linktype = pr.linktype
    pkts = s.rdpcap(template)
    if not pkts:
        return {"class": class_name, "variants": [], "error": "empty template"}
    pkt = pkts[0]
    cls = get_packet_class(class_name)
    if cls is None or not (isinstance(cls, type) and issubclass(cls, Packet)):
        return {"class": class_name, "variants": [], "error": f"unknown class {class_name}"}
    try:
        layer = pkt[cls]
    except IndexError:
        return {"class": class_name, "variants": [],
                "error": f"scapy finds no {class_name} layer in the template"}

    disc = discriminator_values(cls)
    os.makedirs(outdir, exist_ok=True)
    variants = []
    base = os.path.splitext(os.path.basename(template))[0]
    for field, values in disc.items():
        for value in values:
            new = cls(**{field: value})
            if layer.payload is not None and not isinstance(layer.payload, s.NoPayload):
                new.add_payload(layer.payload.copy())
            if layer.underlayer is None:
                # the layer is the capture's root (e.g. radiotap): the
                # rebuilt layer replaces the packet
                q = new
            else:
                q = pkt.copy()
                q[cls].underlayer.payload = new
            raw = bytes(q)
            # scapy's own dissection of the rebuilt layer — the variant's
            # expected field set
            try:
                d = type(pkt)(raw)[cls]
            except IndexError:
                d = None
            scapy_fields = [[f.name, plain(d.fields[f.name])]
                            for f in cls.fields_desc
                            if d is not None and f.name in d.fields]
            fname = f"{base}__{field}_{value}.pcap"
            s.wrpcap(os.path.join(outdir, fname), [q], linktype=linktype)
            variants.append({"field": field, "value": value, "file": fname,
                             "scapy_fields": scapy_fields})
    return {"class": class_name, "variants": variants, "error": None}


def main():
    if len(sys.argv) != 4:
        print("usage: scapy_variants.py TEMPLATE.pcap ScapyClass OUTDIR", file=sys.stderr)
        sys.exit(2)
    try:
        result = build_variants(sys.argv[1], sys.argv[2], sys.argv[3])
    except Exception as e:  # report, so the caller can list the failure
        result = {"class": sys.argv[2], "variants": [],
                  "error": f"{type(e).__name__}: {e}"}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
