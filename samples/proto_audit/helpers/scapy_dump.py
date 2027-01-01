#!/usr/bin/env python3
"""Dump Scapy protocol fields_desc as JSON for proto-audit.

Usage:
    python3 scapy_dump.py IP
    python3 scapy_dump.py TCP
    python3 scapy_dump.py --list        # list all known Packet classes

Output is a JSON object with: name, module, min_bytes, fields[].
Each field has: name, field_class, size_bits, default.
"""

import inspect
import json
import re
import sys


def get_packet_class(name):
    """Import and return the Scapy Packet class by name."""
    # Import scapy layers to register all packet classes
    import scapy.all  # noqa: F401
    # Contrib modules must be explicitly imported to register their packet classes
    for contrib in [
        'scapy.contrib.igmp',
        'scapy.contrib.igmpv3',
        'scapy.contrib.geneve',
        'scapy.contrib.macsec',
        'scapy.contrib.lldp',
        'scapy.contrib.erspan',
        'scapy.contrib.nsh',
        'scapy.contrib.hsr',
        'scapy.contrib.dot15d4',
        'scapy.contrib.cdp',
        'scapy.contrib.ospf',
        'scapy.contrib.isis',
        'scapy.contrib.bgp',
        'scapy.contrib.eigrp',
        'scapy.contrib.nfs',
        'scapy.contrib.mctp',
        'scapy.contrib.tipc',
        'scapy.contrib.phonet',
        'scapy.contrib.fcoe',
        'scapy.contrib.canxl',
        'scapy.contrib.infiniband',
        'scapy.contrib.ptp_v2',
        'scapy.contrib.aoe',
        'scapy.contrib.ethercat',
        'scapy.contrib.slowprot',
        'scapy.contrib.pnio',
        'scapy.contrib.mac_control',
        'scapy.contrib.oncrpc',
        'scapy.contrib.pbb',
        'scapy.contrib.trill',
        'scapy.contrib.mpeg_ts',
        'scapy.contrib.srt',
        'scapy.contrib.dsa',
        'scapy.contrib.batman',
        'scapy.contrib.cfm',
        'scapy.contrib.ncsi',
        'scapy.contrib.fip',
        'scapy.contrib.mvrp',
        'scapy.contrib.netlink_proto',
        'scapy.contrib.ipx',
        'scapy.contrib.appletalk',
        'scapy.contrib.x25',
        'scapy.contrib.atm',
        'scapy.contrib.iscsi',
        'scapy.contrib.nvme',
        'scapy.contrib.scsi',
        'scapy.contrib.iser',
        'scapy.contrib.wireguard',
        'scapy.contrib.lisp',
        'scapy.contrib.coap',
        'scapy.contrib.mqtt',
        'scapy.contrib.modbus',
        'scapy.contrib.scada.dnp3',
        'scapy.contrib.iec61850',
        'scapy.contrib.zigbee',
        'scapy.contrib.netflow',
        'scapy.contrib.bfd',
        'scapy.contrib.skinny',
        'scapy.contrib.bacnet',
        'scapy.contrib.enip',
        'scapy.contrib.cip',
        'scapy.contrib.diameter',
        'scapy.contrib.ldp',
        'scapy.contrib.rsvp',
        'scapy.contrib.openflow3',
        'scapy.contrib.pptp',
        'scapy.contrib.capwap',
        'scapy.contrib.lwapp',
        'scapy.contrib.dccp',
        'scapy.contrib.gtp',
        'scapy.contrib.homeplugav',
        'scapy.contrib.http2',
        'scapy.layers.bluetooth',
        'scapy.layers.eap',
        'scapy.layers.quic',
        'scapy.layers.tls',
        'scapy.layers.tls.record',
        'scapy.layers.ipsec',
        'scapy.layers.radius',
        'scapy.layers.tftp',
        'scapy.layers.http',
    ]:
        try:
            __import__(contrib)
        except ImportError:
            pass
    from scapy.packet import Packet

    def walk(cls):
        for sub in cls.__subclasses__():
            yield sub
            yield from walk(sub)

    # Generated classes carry PROTOCOL_NAME = "<canonical>" (class-name
    # contract, scapy-generation-plan.md 1.2) and resolve by it first: the
    # canonical name (UDP-Lite) finds the class (UDPLite) even when
    # canonical_to_pascal strips separators, and a generated class that
    # shares its name with a Scapy native (SNAP, CDP) is never displaced by
    # it — the native is only a fallback. A first-match walk of
    # __subclasses__() made that depend on class-definition order, which
    # Scapy 2.8 changed for scapy.layers.l2.
    for sub in walk(Packet):
        if getattr(sub, 'PROTOCOL_NAME', None) == name:
            return sub
    for sub in walk(Packet):
        if sub.__name__ == name:
            return sub
    return None


def field_is_le(field):
    """Scapy's convention: a negative size on the BitField family (which
    includes FlagsField) is a little-endian field; the LE* classes say so
    in their name. A byte order only exists from one byte up — a sub-byte
    field's negative size has no effect on the wire and no LE class to
    emit (scapy has no LEBitField), so it stays byte-order-neutral."""
    bits = field_size_bits(field)
    if not isinstance(bits, (int, float)) or bits < 8:
        return False
    return type(field).__name__.startswith('LE') or bool(getattr(field, 'rev', False))


def field_size_bits(field):
    """Extract the size in bits from a Scapy field."""
    cls_name = type(field).__name__

    # BitField family: size is in bits directly
    if hasattr(field, 'size') and 'Bit' in cls_name:
        return field.size

    if hasattr(field, 'sz'):
        return field.sz * 8

    # FlagsField stores size differently
    if cls_name == 'FlagsField':
        if hasattr(field, 'size'):
            return field.size
        return 8

    # Fallback: try fmt for struct-based fields
    if hasattr(field, 'fmt'):
        import struct
        try:
            return struct.calcsize(field.fmt) * 8
        except (struct.error, TypeError):
            pass

    return 0


def unwrap_field(field):
    """Unwrap decorator fields (Emph, ConditionalField, etc.) to get the real field."""
    # Emph wraps a field for display emphasis; .fld is the inner field
    # ConditionalField wraps a field with a condition; .fld is the inner field
    while hasattr(field, 'fld') and type(field).__name__ in ('Emph', 'ConditionalField'):
        field = field.fld
    return field


def field_by_name(cls, name):
    for f in cls.fields_desc:
        if f.name == name:
            return f
    return None


def flag_bit_mask(cls, fname, bits):
    """Resolve a FlagsField bit test `pkt.<fname>.<bit>` / `pkt.<fname> & 'a+b'`
    to a bit mask. Scapy names a FlagsField's bits LSB-first — `names[i]`
    is bit `i` of the field's integer value (a negative field size makes
    the value little-endian, it does not reverse the naming). Returns None
    when `fname` is not a FlagsField of this class or a name is unknown."""
    from scapy.fields import FlagsField
    f = field_by_name(cls, fname)
    inner = unwrap_field(f) if f is not None else None
    if inner is None or not isinstance(inner, FlagsField):
        return None
    names = list(getattr(inner, 'names', []))
    mask = 0
    for bit in bits.split('+'):
        if bit not in names:
            return None
        mask |= 1 << names.index(bit)
    return mask


def module_const(cls, name):
    """A module-level constant of the class's module (`icmp_id_seq_types`)."""
    import sys
    mod = sys.modules.get(cls.__module__)
    return getattr(mod, name, None) if mod is not None else None


_INT_RE = r'(?:0x[0-9a-fA-F]+|\d+)'
_INT_LIST_RE = re.compile(r'^\[\s*' + _INT_RE + r'(?:\s*,\s*' + _INT_RE + r')*\s*\]$')


def cond_atom(cls, text):
    """Model one condition atom; None when the form is not modelled."""
    from scapy.fields import ConditionalField
    m = re.match(r'^pkt\.(\w+)\s+in\s+(\[.*\]|\w+)$', text)
    if m:
        values = None
        if _INT_LIST_RE.match(m.group(2)):
            values = [int(v, 0) for v in re.findall(_INT_RE, m.group(2))]
        else:
            const = module_const(cls, m.group(2))
            if isinstance(const, (list, tuple, set)):
                values = [int(v) for v in const]
        if values is not None:
            return {"op": "in", "field": m.group(1), "values": values}
        return None
    m = re.match(r'^pkt\.(\w+)\s*(==|!=)\s*(' + _INT_RE + r')$', text)
    if m:
        return {"op": "eq" if m.group(2) == '==' else "ne",
                "field": m.group(1), "value": int(m.group(3), 0)}
    m = re.match(r'^pkt\.(\w+)\s+is\s+not\s+None$', text)
    if m:
        return {"op": "present", "field": m.group(1)}
    # `pkt.hdr & 'control+length'` / `pkt.flags & 0x80`: any of the bits set
    m = re.match(r'^pkt\.(\w+)\s*&\s*(?:\'([\w+]+)\'|(0x[0-9a-fA-F]+|\d+))$', text)
    if m:
        if m.group(3) is not None:
            mask = int(m.group(3), 0)
        else:
            mask = flag_bit_mask(cls, m.group(1), m.group(2))
        if mask is not None:
            return {"op": "bits_any", "field": m.group(1), "mask": mask}
    # bare `pkt.present`: truthy — non-zero
    m = re.match(r'^pkt\.(\w+)$', text)
    if m:
        return {"op": "ne", "field": m.group(1), "value": 0}
    # `pkt.flags.G`: a named bit of a FlagsField
    m = re.match(r'^pkt\.(\w+)\.(\w+)$', text)
    if m:
        mask = flag_bit_mask(cls, m.group(1), m.group(2))
        if mask is not None:
            return {"op": "bits_any", "field": m.group(1), "mask": mask}
    return None


def _strip_parens(text):
    """Drop outer parentheses while they wrap the whole text (`(a) and (b)`
    keeps its two group parens: stripping them blindly leaves an unbalanced
    `a) and (b`)."""
    while len(text) >= 2 and text[0] == '(' and text[-1] == ')':
        depth = 0
        for i, ch in enumerate(text):
            depth += (ch == '(') - (ch == ')')
            if depth == 0 and i < len(text) - 1:
                return text
        text = text[1:-1].strip()
    return text


def lambda_body(src):
    """The body of the first `lambda <arg>: <body>` in `src`. The source
    line may hold the whole `ConditionalField(...)` call (inspect.getsource
    returns the logical line), so the body ends at the first comma or
    closing paren at depth zero, or at a comment."""
    m = re.search(r'lambda\s+\w+\s*:', src)
    if not m:
        return ''
    depth, end, body = 0, len(src), src[m.end():]
    for i, ch in enumerate(body):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            if depth == 0:
                end = i
                break
            depth -= 1
        elif ch == ',' and depth == 0:
            end = i
            break
        elif ch == '#' and depth == 0:
            end = i
            break
    return body[:end].strip()


def cond_model(cls, field):
    """Model a ConditionalField's condition lambda into the IR's FieldCond
    forms, from the lambda's source text: `a or b`, `a and b`, `not a`
    over the atoms `cond_atom` knows. Unmodelled forms become
    {"op": "unparsed"} — the IR then keeps the field always present."""
    from scapy.fields import ConditionalField
    if not isinstance(field, ConditionalField):
        return None
    try:
        src = ' '.join(inspect.getsource(field.cond).split())
    except (OSError, TypeError):
        src = ''
    src = lambda_body(src)

    def parse(text):
        text = _strip_parens(text.strip())
        for sep, op in ((' or ', 'any'), (' and ', 'all')):
            parts = _split_top(text, sep)
            if len(parts) > 1:
                atoms = [parse(p) for p in parts]
                if any(a is None for a in atoms):
                    return None
                return {"op": op, "conds": atoms}
        if text.startswith('not '):
            inner = parse(text[4:])
            return None if inner is None else {"op": "not", "cond": inner}
        return cond_atom(cls, text)

    model = parse(src)
    if model is None:
        model = {"op": "unparsed", "src": src}
    model["src"] = src
    return model


def _split_top(text, sep):
    """Split `text` on `sep` outside parentheses/brackets."""
    parts, depth, start = [], 0, 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if depth == 0 and text.startswith(sep, i):
            parts.append(text[start:i])
            start = i + len(sep)
            i = start
            continue
        i += 1
    parts.append(text[start:])
    return parts


def dump_protocol(name, cls=None):
    """Dump a single protocol's fields as JSON.

    `cls` is the class to dump when the caller already has it (a module
    loaded with --extra); otherwise it is looked up by name.
    """
    if cls is None:
        cls = get_packet_class(name)
    if cls is None:
        print(json.dumps({"error": f"Unknown protocol: {name}"}), file=sys.stderr)
        sys.exit(1)

    fields = []
    total_bits = 0
    for f in cls.fields_desc:
        inner = unwrap_field(f)
        bits = field_size_bits(inner)
        entry = {
            "name": f.name,
            "field_class": type(inner).__name__,
            "size_bits": bits,
            "default": str(f.default) if f.default is not None else None,
        }
        if field_is_le(inner):
            entry["endian"] = "Little"
        cond = cond_model(cls, f)
        if cond is not None:
            entry["cond"] = cond
        fields.append(entry)
        total_bits += bits

    result = {
        "name": cls.__name__,
        "module": cls.__module__,
        "min_bytes": (total_bits + 7) // 8,
        "fields": fields,
    }
    print(json.dumps(result, indent=2))


def list_protocols():
    """List all known Scapy Packet subclasses."""
    import scapy.all  # noqa: F401
    from scapy.packet import Packet

    names = sorted(set(
        cls.__name__
        for cls in Packet.__subclasses__()
        if hasattr(cls, 'fields_desc') and cls.fields_desc
    ))
    print(json.dumps(names, indent=2))


def discover_all():
    """Discover ALL Scapy Packet subclasses by importing all contrib modules.

    Outputs a JSON mapping of class_name → module_path for every Packet
    subclass that has fields_desc defined.
    """
    import importlib
    import pkgutil
    import scapy.all  # noqa: F401
    import scapy.contrib
    import scapy.layers
    from scapy.packet import Packet

    # Walk and import all scapy.contrib.* and scapy.layers.* modules
    for pkg in [scapy.contrib, scapy.layers]:
        for _, modname, _ in pkgutil.walk_packages(
            pkg.__path__, prefix=pkg.__name__ + '.'
        ):
            try:
                importlib.import_module(modname)
            except Exception:
                pass

    # Enumerate all Packet subclasses recursively
    def all_subclasses(cls):
        result = set()
        for sub in cls.__subclasses__():
            result.add(sub)
            result.update(all_subclasses(sub))
        return result

    registry = {}
    for cls in all_subclasses(Packet):
        if hasattr(cls, 'fields_desc') and cls.fields_desc:
            registry[cls.__name__] = cls.__module__

    print(json.dumps(registry, indent=2))
    print(f"Discovered {len(registry)} Packet subclasses", file=sys.stderr)


def discover_all_rich():
    """Discover ALL Scapy Packet subclasses with enriched metadata.

    Outputs a JSON object per class with: module, field_names, bind_layers,
    docstring, and field_count. Used by auto-matcher for cross-source matching.
    """
    import importlib
    import pkgutil
    import scapy.all  # noqa: F401
    import scapy.contrib
    import scapy.layers
    from scapy.packet import Packet

    for pkg in [scapy.contrib, scapy.layers]:
        for _, modname, _ in pkgutil.walk_packages(
            pkg.__path__, prefix=pkg.__name__ + '.'
        ):
            try:
                importlib.import_module(modname)
            except Exception:
                pass

    def all_subclasses(cls):
        result = set()
        for sub in cls.__subclasses__():
            result.add(sub)
            result.update(all_subclasses(sub))
        return result

    # Collect bind_layers relationships
    from scapy.packet import bind_layers as _bl
    bind_map = {}  # class_name → [(parent_class, field_bindings)]
    try:
        from scapy.packet import _all_bindings
        # _all_bindings is a list of (cls1, cls2, fval_dict) tuples
        for b in _all_bindings:
            if len(b) >= 3:
                parent_name = b[0].__name__ if hasattr(b[0], '__name__') else str(b[0])
                child_name = b[1].__name__ if hasattr(b[1], '__name__') else str(b[1])
                bindings = {str(k): str(v) for k, v in b[2].items()} if b[2] else {}
                bind_map.setdefault(child_name, []).append({
                    'parent': parent_name,
                    'bindings': bindings,
                })
    except (ImportError, AttributeError):
        pass

    registry = {}
    for cls in all_subclasses(Packet):
        if not hasattr(cls, 'fields_desc') or not cls.fields_desc:
            continue

        field_names = []
        for f in cls.fields_desc:
            inner = unwrap_field(f)
            field_names.append(f.name)

        docstring = None
        if cls.__doc__:
            # First non-empty line of the docstring
            for line in cls.__doc__.split('\n'):
                line = line.strip()
                if line:
                    docstring = line
                    break

        entry = {
            'module': cls.__module__,
            'field_names': field_names,
            'field_count': len(field_names),
        }
        if docstring:
            entry['docstring'] = docstring
        if cls.__name__ in bind_map:
            entry['bind_layers'] = bind_map[cls.__name__]

        registry[cls.__name__] = entry

    print(json.dumps(registry, indent=2))
    print(f"Discovered {len(registry)} Packet subclasses (rich)", file=sys.stderr)


def safe_default(val):
    """Safely convert a Scapy field default to a string."""
    if val is None:
        return None
    try:
        return str(val)
    except Exception:
        return repr(val)


def dump_all():
    """Dump ALL protocols' fields in one subprocess call.

    Outputs a JSON array of protocol objects (same format as dump_protocol).
    For batch extraction to avoid per-protocol subprocess overhead.
    """
    import importlib
    import pkgutil
    import scapy.all  # noqa: F401
    import scapy.contrib
    import scapy.layers
    from scapy.packet import Packet

    # Import everything
    for pkg in [scapy.contrib, scapy.layers]:
        for _, modname, _ in pkgutil.walk_packages(
            pkg.__path__, prefix=pkg.__name__ + '.'
        ):
            try:
                importlib.import_module(modname)
            except Exception:
                pass

    def all_subclasses(cls):
        result = set()
        for sub in cls.__subclasses__():
            result.add(sub)
            result.update(all_subclasses(sub))
        return result

    results = []
    for cls in sorted(all_subclasses(Packet), key=lambda c: c.__name__):
        if not hasattr(cls, 'fields_desc') or not cls.fields_desc:
            continue
        fields = []
        total_bits = 0
        for f in cls.fields_desc:
            inner = unwrap_field(f)
            bits = field_size_bits(inner)
            entry = {
                "name": f.name,
                "field_class": type(inner).__name__,
                "size_bits": bits,
                "default": safe_default(f.default),
            }
            if field_is_le(inner):
                entry["endian"] = "Little"
            cond = cond_model(cls, f)
            if cond is not None:
                entry["cond"] = cond
            fields.append(entry)
            total_bits += bits
        results.append({
            "name": cls.__name__,
            "module": cls.__module__,
            "min_bytes": (total_bits + 7) // 8,
            "fields": fields,
        })

    print(json.dumps(results, indent=2))
    print(f"Dumped {len(results)} protocols", file=sys.stderr)


def dissect_pcap(pcap_path):
    """Read a PCAP file, dissect with Scapy, output per-layer field values as JSON."""
    import scapy.all as sa  # noqa: F401
    # Also import contrib modules
    for contrib in [
        'scapy.contrib.igmp', 'scapy.contrib.igmpv3', 'scapy.contrib.geneve',
        'scapy.contrib.lldp', 'scapy.contrib.erspan', 'scapy.contrib.nsh',
        'scapy.contrib.ospf', 'scapy.contrib.bgp', 'scapy.contrib.ethercat',
    ]:
        try:
            __import__(contrib)
        except Exception:
            pass

    packets = sa.rdpcap(pcap_path)
    results = []
    for i, pkt in enumerate(packets):
        pkt_layers = []
        layer = pkt
        while layer:
            layer_name = type(layer).__name__
            fields = {}
            for f in layer.fields_desc:
                try:
                    val = layer.getfieldval(f.name)
                    if isinstance(val, bytes):
                        fields[f.name] = val.hex()
                    elif isinstance(val, (int, float, str, bool)):
                        fields[f.name] = val
                    else:
                        fields[f.name] = str(val)
                except Exception:
                    pass
            pkt_layers.append({
                "layer": layer_name,
                "fields": fields,
            })
            layer = layer.payload if layer.payload and not isinstance(layer.payload, sa.NoPayload) else None
        results.append({
            "packet": i,
            "layers": pkt_layers,
        })
    print(json.dumps(results, indent=2))


def stack_test(module_path, canonical, legs_json):
    """Phase 2 acceptance driver (scapy-generation-plan.md): build a
    synthesized stack (scapy-native parents + the generated leaf class),
    then dissect the bytes back and check the chain lands on the generated
    class (its bind_layers payload_guess entry fired).

    Outcome:
      chained         — the generated class appears in the dissected chain
      native_shadowed — a scapy native claimed the dispatch value first
                        (payload_guess is first-match-wins; §3.1 namespace
                        policy: scapy's own layers win — not a failure of
                        the generated class, reported for triage)
      raw             — no binding claimed the leaf bytes (broken chaining)
      error           — harness problem (module load, class resolution)
    """
    import importlib.util
    import scapy.all as sa
    from scapy.packet import NoPayload, Packet as _Packet

    def fail(detail):
        print(json.dumps({"ok": False, "outcome": "error", "detail": detail}))

    try:
        legs = json.loads(legs_json)
    except ValueError as e:
        fail(f"bad legs JSON: {e}")
        return

    # Load the generated module (registers its bind_layers wiring)
    spec = importlib.util.spec_from_file_location("stack_module", module_path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as e:
        fail(f"module load failed: {e}")
        return

    # The leaf class: the Packet subclass this module defines for the
    # canonical name (not scapy's own layer with the same class name)
    leaf_cls = None
    for v in vars(mod).values():
        if (isinstance(v, type) and issubclass(v, _Packet)
                and getattr(v, "PROTOCOL_NAME", None) == canonical):
            leaf_cls = v
            break
    if leaf_cls is None:
        fail(f"no generated class for {canonical}")
        return
    # A leaf whose fixed fields build 0 bytes (variable-length-only IR:
    # text protocols whose tshark fields are unsized pseudo-views —
    # IRC `command`, LDAP `message`…) cannot chain: there is nothing
    # to dissect. Report it as its own outcome, distinct from raw/
    # native_shadowed.
    if len(bytes(leaf_cls())) == 0:
        print(json.dumps({
            "ok": False,
            "outcome": "empty_leaf",
            "built_bytes": 0,
            "chain": [],
        }))
        return

    def resolve(cls_name):
        c = getattr(sa, cls_name, None)
        if c is None:
            try:
                m = importlib.import_module("scapy.contrib." + cls_name.lower())
                c = getattr(m, cls_name, None)
            except ImportError:
                c = None
        return c

    # Build: parent legs (native classes) with their dispatch values,
    # then the generated leaf with its defaults
    pkt = None
    root_cls = None
    for leg in legs:
        cls = resolve(leg["class"])
        if cls is None:
            fail(f"cannot resolve parent class {leg['class']}")
            return
        if root_cls is None:
            root_cls = cls
        kw = {leg["field"]: leg["value"]}
        # scapy's UDP/TCP default sport=53 collides with its own DNS
        # binding (bind_bottom_up(UDP, DNS, sport=53)) and would claim
        # first-match before the route's dispatch entry — set the unset
        # sibling port to a value no scapy native binds (bind entries on
        # well-known ports: 53 DNS, 67/68 BOOTP…). Earlier this used the
        # route value itself and re-collided (BOOTP binds (dport=67,
        # sport=67), and a native guessing a 2-byte skeleton payload then
        # crashing falls back to Raw, which read as "raw" — DHCP_Option).
        if leg["class"] in ("UDP", "TCP"):
            if leg["field"] == "dport" and "sport" not in kw:
                kw["sport"] = 1024 + (leg["value"] % 4096)
            elif leg["field"] == "sport" and "dport" not in kw:
                kw["dport"] = 1024 + (leg["value"] % 4096)
        layer = cls(**kw)
        pkt = layer if pkt is None else pkt / layer
    if pkt is None:
        fail("no legs")
        return
    pkt = pkt / leaf_cls()
    raw = bytes(pkt)

    # Dissect back from the stack root
    d = root_cls(raw)
    chain = [d]
    while (hasattr(chain[-1], "payload")
           and not isinstance(chain[-1].payload, NoPayload)):
        chain.append(chain[-1].payload)

    # The generated class carries PROTOCOL_NAME; natives do not
    ours = [l for l in chain if getattr(l.__class__, "PROTOCOL_NAME", None) == canonical]

    leg_classes = {leg["class"] for leg in legs}

    def cls_name(l):
        return l.__class__.__name__

    if ours:
        leaf = ours[-1]
        # Field agreement: dissected values vs the class defaults that
        # built the bytes (Phase 3 gates values hard; this is signal)
        agree = 0
        total = 0
        for f in leaf_cls.fields_desc:
            total += 1
            try:
                if getattr(leaf, f.name) == f.default:
                    agree += 1
            except AttributeError:
                pass
        print(json.dumps({
            "ok": True,
            "outcome": "chained",
            "built_bytes": len(raw),
            "chain": [cls_name(l) for l in chain],
            "fields_match": f"{agree}/{total}",
            "fields_agree": agree,
            "fields_total": total,
        }))
        return

    # Not ours: what claimed the leaf position instead?
    #
    # Two distinct claim paths, both §3.1 native shadowing:
    #   a) a scapy native dissected the bytes (extra layer in the chain:
    #      PPP_LCP_Terminate, Padding leftovers)
    #   b) a native won payload_guess but crashed dissecting our
    #      skeleton-class bytes — scapy's do_dissect_payload then
    #      falls back to Raw, and the chain alone cannot tell who
    #      claimed (LLTD/PPTP natives on Ether 0x88D9 / TCP 1723,
    #      DHCPv6's _dhcp6_dispatcher). Ask the parent's guess
    #      directly: exact and deterministic.
    native_layers = [l for l in chain[1:]
                     if cls_name(l) not in leg_classes
                     and cls_name(l) not in ("Raw", "Padding")
                     and not isinstance(l, sa.NoPayload)]
    if native_layers:
        print(json.dumps({
            "ok": False,
            "outcome": "native_shadowed",
            "shadowed_by": cls_name(native_layers[-1]),
            "built_bytes": len(raw),
            "chain": [cls_name(l) for l in chain],
        }))
        return

    # Leaf is Raw under a leg: whose guess was it?
    holder = chain[-2] if len(chain) >= 2 else chain[0]
    leaf_bytes = bytes(chain[-1])
    try:
        g = holder.guess_payload_class(leaf_bytes)
    except Exception:
        g = None
    if g is None or g is leaf_cls:
        # No binding fired, or ours was guessed but its dissect crashed
        # (a class built from defaults must re-dissect its own bytes)
        print(json.dumps({
            "ok": False,
            "outcome": "raw",
            "built_bytes": len(raw),
            "chain": [cls_name(l) for l in chain],
        }))
    else:
        # A scapy native claimed the dispatch value first
        gname = g.__name__ if hasattr(g, "__name__") else str(g)
        print(json.dumps({
            "ok": False,
            "outcome": "native_shadowed",
            "shadowed_by": gname,
            "built_bytes": len(raw),
            "chain": [cls_name(l) for l in chain],
        }))


def module_class(mod, name):
    """The Packet subclass a generated module defines for the canonical
    protocol `name`. By PROTOCOL_NAME first (class-name contract,
    scapy-generation-plan.md 1.2): the canonical name ("ITCH v5 AddOrder")
    is not a Python identifier, so it is never the class's __name__. Only
    the module's own classes are considered, so a Scapy native that shares
    the name (SNAP, CDP — defined in scapy.layers.l2) is never picked."""
    from scapy.packet import Packet

    classes = [v for v in vars(mod).values()
               if isinstance(v, type) and issubclass(v, Packet)]
    for v in classes:
        if getattr(v, 'PROTOCOL_NAME', None) == name:
            return v
    for v in classes:
        if v.__name__ == name:
            return v
    return None


def _load_leaf_class(module_path, canonical, modname):
    """Load a generated module and return its Packet subclass for
    `canonical` (identified by PROTOCOL_NAME, not the class name — scapy's
    own layers may share it)."""
    import importlib.util
    from scapy.packet import Packet as _Packet

    spec = importlib.util.spec_from_file_location(modname, module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    for v in vars(mod).values():
        if (isinstance(v, type) and issubclass(v, _Packet)
                and getattr(v, "PROTOCOL_NAME", None) == canonical):
            return v
    return None


def build_test(module_path, canonical):
    """Phase 3 build direction (scapy-generation-plan.md): build
    bytes(leaf_cls()) from the class defaults and return the hex — the
    Rust side byte-compares against the pcap serializer's pack of the same
    IR defaults (serialize_header + the shared header-length rule).

    Also dissects the built bytes back through the class itself and
    reports i2repr field values (build→dissect self-consistency signal).
    """
    def fail(detail):
        print(json.dumps({"ok": False, "error": detail}))

    try:
        leaf_cls = _load_leaf_class(module_path, canonical, "build_module")
    except Exception as e:
        fail(f"module load failed: {e}")
        return
    if leaf_cls is None:
        fail(f"no generated class for {canonical}")
        return

    try:
        raw = bytes(leaf_cls())
    except Exception as e:
        fail(f"build failed: {e!r}")
        return

    # Self-dissect: the class must re-read its own bytes. Failures here
    # are reported but do not fail the build (the byte comparison is the
    # gate); they explain dissect-side mismatches later.
    fields = {}
    dissect_error = None
    try:
        d = leaf_cls(raw)
        for f in leaf_cls.fields_desc:
            try:
                fields[f.name] = f.i2repr(d, getattr(d, f.name))
            except Exception:
                pass
    except Exception as e:
        dissect_error = repr(e)

    print(json.dumps({
        "ok": True,
        "hex": raw.hex(),
        "built_bytes": len(raw),
        "fields": fields,
        "dissect_error": dissect_error,
    }))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <ProtocolName>", file=sys.stderr)
        print(f"       {sys.argv[0]} --list", file=sys.stderr)
        print(f"       {sys.argv[0]} --discover-all", file=sys.stderr)
        print(f"       {sys.argv[0]} --dump-all", file=sys.stderr)
        print(f"       {sys.argv[0]} --dissect-pcap <file.pcap>", file=sys.stderr)
        print(f"       {sys.argv[0]} --extra <file.py> <ClassName>", file=sys.stderr)
        sys.exit(1)

    arg = sys.argv[1]
    if arg == "--list":
        list_protocols()
    elif arg == "--discover-all":
        discover_all()
    elif arg == "--discover-all-rich":
        discover_all_rich()
    elif arg == "--dump-all":
        dump_all()
    elif arg == "--dissect-pcap" and len(sys.argv) >= 3:
        dissect_pcap(sys.argv[2])
    elif arg == "--extra" and len(sys.argv) >= 4:
        # Load extra Python file, then dump the named class
        import importlib.util
        extra_path = sys.argv[2]
        class_name = sys.argv[3]
        spec = importlib.util.spec_from_file_location("extra_module", extra_path)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as e:
            print(f"Error loading {extra_path}: {e}", file=sys.stderr)
            sys.exit(1)
        # Dump the module's own class: Scapy natives sharing the name
        # must not be picked up instead.
        cls = module_class(mod, class_name)
        if cls is None:
            print(f"Error: {extra_path} defines no class {class_name}", file=sys.stderr)
            sys.exit(1)
        dump_protocol(class_name, cls)
    elif arg == "--stack-test" and len(sys.argv) >= 4:
        legs = None
        if "--legs" in sys.argv:
            i = sys.argv.index("--legs")
            if i + 1 < len(sys.argv):
                legs = sys.argv[i + 1]
        if legs is None:
            print("--stack-test requires --legs '<json>'", file=sys.stderr)
            sys.exit(1)
        stack_test(sys.argv[2], sys.argv[3], legs)
    elif arg == "--build-test" and len(sys.argv) >= 4:
        build_test(sys.argv[2], sys.argv[3])
    else:
        dump_protocol(arg)
