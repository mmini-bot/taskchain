"""Vector runner for stage 1 (SPEC 8, 3.9)."""

import glob
import json
import os

from .errors import FormatError
from . import value, schema, record, ed25519


def _canonical_string(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _canonical_json(obj):
    if isinstance(obj, bool) or obj is None:
        raise ValueError("null/bool not allowed")
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, str):
        return _canonical_string(obj)
    if isinstance(obj, list):
        return "[" + ",".join(_canonical_json(x) for x in obj) + "]"
    if isinstance(obj, dict):
        keys = sorted(obj.keys(), key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(
            _canonical_string(k) + ":" + _canonical_json(obj[k]) for k in keys
        ) + "}"
    raise ValueError("unsupported JSON type")


def _pairs_hook(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key")
        d[k] = v
    return d


def _reject_number(s):
    raise ValueError("floats/constants not allowed")


def parse_canonical_json(data):
    try:
        text = data.decode("utf-8")
        if not text.endswith("\n"):
            raise ValueError("no final LF")
        obj = json.loads(
            text[:-1],
            object_pairs_hook=_pairs_hook,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
        if (_canonical_json(obj) + "\n").encode("utf-8") != data:
            raise ValueError("not canonical")
        return obj
    except Exception as exc:
        raise ValueError(str(exc))


_HEX64 = set("0123456789abcdef")


def _is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in _HEX64 for c in s)


def validate_trust(data):
    obj = parse_canonical_json(data)
    if not isinstance(obj, dict):
        raise ValueError("trust root not object")
    keys = set(obj.keys())
    if keys == {"issuers"}:
        entries = obj["issuers"]
        if not isinstance(entries, list):
            raise ValueError("issuers not list")
        for e in entries:
            if not isinstance(e, dict) or set(e.keys()) != {"key", "name"}:
                raise ValueError("bad issuer entry")
            if not _is_hex64(e["key"]) or not isinstance(e["name"], str):
                raise ValueError("bad issuer entry values")
    elif keys == {"pins"}:
        entries = obj["pins"]
        if not isinstance(entries, list):
            raise ValueError("pins not list")
        for e in entries:
            if not isinstance(e, dict) or set(e.keys()) != {
                "digest", "id", "version"
            }:
                raise ValueError("bad pin entry")
            if (not _is_hex64(e["digest"])
                    or not isinstance(e["id"], str)
                    or not isinstance(e["version"], int)):
                raise ValueError("bad pin entry values")
    elif keys == {"placements"}:
        entries = obj["placements"]
        if not isinstance(entries, list):
            raise ValueError("placements not list")
        for e in entries:
            if not isinstance(e, dict) or set(e.keys()) != {
                "clock", "point", "record", "side"
            }:
                raise ValueError("bad placement entry")
            if (not isinstance(e["clock"], str)
                    or not isinstance(e["point"], str)
                    or not _is_hex64(e["record"])
                    or e["side"] not in ("before", "after")):
                raise ValueError("bad placement entry values")
    else:
        raise ValueError("unknown trust file shape")


def validate_report(data):
    obj = parse_canonical_json(data)
    if not isinstance(obj, dict):
        raise ValueError("report root not object")
    expected = {
        "v", "authority", "level", "scope", "errors", "ignored",
        "comparisons", "alignment", "items",
    }
    if set(obj.keys()) != expected:
        raise ValueError("report keys")
    if obj["v"] != 1 or isinstance(obj["v"], bool):
        raise ValueError("report version")
    if obj["authority"] not in ("checked", "suppressed", "diagnostic"):
        raise ValueError("report authority")
    if not isinstance(obj["level"], int) or isinstance(obj["level"], bool):
        raise ValueError("report level")
    if not 1 <= obj["level"] <= 3:
        raise ValueError("report level range")
    scope = obj["scope"]
    if not isinstance(scope, dict) or set(scope.keys()) != {
        "records", "bodies", "trust"
    }:
        raise ValueError("report scope")
    for key in ("records", "bodies"):
        if not isinstance(scope[key], list):
            raise ValueError("scope list")
    if not isinstance(scope["trust"], list):
        raise ValueError("scope trust")
    for key in ("errors", "ignored", "comparisons", "alignment", "items"):
        if not isinstance(obj[key], list):
            raise ValueError("report list")


def _fail(name, msg):
    raise AssertionError(f"{name}: {msg}")


def check_vector(d, path_base):
    name = d.get("name", os.path.basename(path_base))
    kind = d.get("kind")

    if kind == "decoder":
        raw = bytes.fromhex(d["body_hex"])
        if "code" in d:
            try:
                value.decode_bare(raw)
            except FormatError as e:
                if e.code != d["code"] or e.offset != d["offset"]:
                    _fail(name, f"expected {d['code']}@{d['offset']}, got {e}")
                return
            _fail(name, "expected error, got success")
        else:
            try:
                value.decode_bare(raw)
            except FormatError as e:
                _fail(name, f"unexpected error {e}")
        return

    if kind == "body":
        raw = bytes.fromhex(d["body_hex"])
        tname = d["type"]
        try:
            schema.decode_struct_schema(raw, schema.BODY_SCHEMAS[tname], base=0)
        except FormatError as e:
            _fail(name, f"unexpected error {e}")
        exp = record.body_digest(tname, raw).hex()
        if d.get("digest") != exp:
            _fail(name, f"digest {d.get('digest')} != {exp}")
        return

    if kind == "struct":
        raw = bytes.fromhex(d["body_hex"])
        tname = d["type"]
        try:
            schema.decode_struct_schema(raw, schema.STRUCT_SCHEMAS[tname], base=0)
        except FormatError as e:
            _fail(name, f"unexpected error {e}")
        if "digest" in d:
            if tname == "terms":
                exp = record.terms_digest(raw).hex()
            elif tname == "offer-terms":
                exp = record.offer_terms_digest(raw).hex()
            else:
                exp = None
            if exp is not None and d["digest"] != exp:
                _fail(name, f"digest {d['digest']} != {exp}")
        return

    if kind == "record":
        raw = bytes.fromhex(d["file_hex"])
        try:
            rec = record.decode_record(raw)
        except FormatError as e:
            _fail(name, f"unexpected error {e}")
        if rec.type_name != d.get("type"):
            _fail(name, f"type {rec.type_name} != {d.get('type')}")
        if bytes.fromhex(d["header_hex"]) != rec.header_raw:
            _fail(name, "header bytes differ")
        if bytes.fromhex(d["body_hex"]) != rec.body_raw:
            _fail(name, "body bytes differ")
        if d["signature"] != rec.signature.hex():
            _fail(name, "signature bytes differ")
        if d["digest"] != rec.digest.hex():
            _fail(name, f"digest {d['digest']} != {rec.digest.hex()}")
        framed = (
            record.MAGIC
            + value.encode_leb(len(rec.header_raw))
            + rec.header_raw
            + rec.signature
            + value.encode_leb(len(rec.body_raw))
            + rec.body_raw
        )
        if framed != raw:
            _fail(name, "framing is not canonical")
        # Independently confirm the Ed25519 signature.
        s_in = record.signing_input(rec.type_name, rec.header_raw)
        if not ed25519.verify(rec.header.values[5], s_in, rec.signature):
            _fail(name, "signature verification failed")
        return

    if kind == "negative":
        inp = d.get("input")
        if inp == "filename":
            raw = bytes.fromhex(d["file_hex"])
            try:
                rec = record.decode_record(raw)
            except FormatError as e:
                _fail(name, f"unexpected decode error {e}")
            base = os.path.basename(d["filename"])
            exp_name = rec.digest.hex() + ".tcr"
            try:
                if base != exp_name:
                    raise FormatError("F15", 0, "file name not the digest")
            except FormatError as e:
                if e.code != d["code"] or e.offset != d["offset"]:
                    _fail(name, f"expected {d['code']}@{d['offset']}, got {e}")
                return
            _fail(name, "expected error, got success")
        if inp == "trust":
            raw = bytes.fromhex(d["file_hex"])
            try:
                validate_trust(raw)
            except Exception:
                e = FormatError("F18", 0, "malformed trust input")
                if e.code != d["code"] or e.offset != d["offset"]:
                    _fail(name, f"expected {d['code']}@{d['offset']}, got {e}")
                return
            _fail(name, "expected error, got success")
        if inp == "report":
            raw = bytes.fromhex(d["file_hex"])
            try:
                validate_report(raw)
            except Exception:
                e = FormatError("F19", 0, "malformed report")
                if e.code != d["code"] or e.offset != d["offset"]:
                    _fail(name, f"expected {d['code']}@{d['offset']}, got {e}")
                return
            _fail(name, "expected error, got success")
        raw = bytes.fromhex(d["file_hex"])
        try:
            record.decode_record(raw)
        except FormatError as e:
            if e.code != d["code"] or e.offset != d["offset"]:
                _fail(name, f"expected {d['code']}@{d['offset']}, got {e}")
            return
        _fail(name, "expected error, got success")

    _fail(name, f"unknown vector kind {kind!r}")


def run_vectors(directory):
    if not os.path.isdir(directory):
        alt = os.path.join(os.path.dirname(os.path.dirname(directory)),
                           "..", "..", "testdata", "vectors")
        alt = os.path.normpath(alt)
        if os.path.isdir(alt):
            directory = alt
        else:
            raise SystemExit(f"not a directory: {directory}")
    files = sorted(glob.glob(os.path.join(directory, "*.json")))
    count = 0
    for path in files:
        with open(path, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        try:
            check_vector(d, path)
        except Exception as exc:
            msg = str(exc)
            raise SystemExit(f"vector {os.path.basename(path)} failed: {msg}")
        count += 1
    print(f"ok: {count} vectors")
    return 0
