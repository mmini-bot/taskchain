"""Canonical JSON (SPEC 3.8) and digest helpers."""

import hashlib
import json


def _esc(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def _dump(v):
    if isinstance(v, dict):
        parts = []
        for k in sorted(v.keys(), key=lambda s: s.encode("utf-8")):
            if not isinstance(k, str):
                raise ValueError("canonical JSON keys must be strings")
            parts.append(_esc(k) + ":" + _dump(v[k]))
        return "{" + ",".join(parts) + "}"
    if isinstance(v, list):
        return "[" + ",".join(_dump(x) for x in v) + "]"
    if isinstance(v, str):
        return _esc(v)
    if isinstance(v, bool):
        raise ValueError("booleans are not allowed in canonical JSON")
    if isinstance(v, int):
        return str(v)
    if v is None:
        raise ValueError("null is not allowed in canonical JSON")
    raise TypeError("unsupported canonical JSON value: %r" % (type(v),))


def dumps(v):
    """Canonical JSON text without the final LF."""
    return _dump(v)


def dump_bytes(v):
    """Canonical JSON bytes including the final LF."""
    return (_dump(v) + "\n").encode("utf-8")


def parse_canonical(data):
    """Parse bytes that must be canonical JSON; raises ValueError if not."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("not bytes")
    data = bytes(data)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("not UTF-8") from e
    if not text.endswith("\n"):
        raise ValueError("missing final LF")
    try:
        obj = json.loads(text)
    except Exception as e:
        raise ValueError("not JSON: %s" % e) from e
    # Re-serialise and demand byte equality: this enforces sorted unique keys,
    # no whitespace, integers only, no null/booleans, lowercase escapes and
    # the single final LF.
    try:
        enc = dump_bytes(obj)
    except Exception as e:
        raise ValueError("non-canonical value: %s" % e) from e
    if enc != data:
        raise ValueError("JSON is not canonical")
    return obj


def D(domain, *parts):
    """D(dom, x) = SHA-256(dom, 0x00, x), with each part joined by 0x00."""
    h = hashlib.sha256(domain.encode("ascii"))
    for p in parts:
        h.update(b"\x00")
        h.update(p)
    return h.digest()


def trust_digest(path, data):
    return D("taskchain/v1/trust", path.encode("utf-8"), data)


def report_digest(data):
    return D("taskchain/v1/report", data)
