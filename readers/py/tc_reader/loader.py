"""Loading bundles, trust evidence and comparison reports (SPEC 7.1, 7.2, 6.2)."""

import os
import re

from .errors import FormatError
from . import canon
from .record import decode_record

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_hidden(name):
    return name.startswith(".")


class InputError(Exception):
    """Usage or I/O error (exit 5)."""


class TrustData:
    def __init__(self):
        self.issuers = []          # list of (key hex, name)
        self.issuer_keys = set()   # set of key bytes
        self.pins = []             # list of dict digest/id/version
        self.placements = []       # list of dict clock/point/record/side
        self.records = {}          # digest bytes -> Record (trust .tcr)
        self.assertions = []       # list of Record (type 19)
        self.grants = []           # list of Record (type 17/18)
        self.roster_records = []   # list of Record (type 20/16)

    def pin_for(self, id_, version):
        return [p for p in self.pins
                if p["id"] == id_ and p["version"] == version]


class BundleData:
    def __init__(self):
        self.records = {}          # digest bytes -> Record
        self.ignored = []          # list of {"file","reason"}
        self.errors = []           # list of {"code","file","offset"}
        self.record_files = {}     # digest bytes -> file label
        self.all_trust_files = []  # scope trust rows


class ReportData:
    def __init__(self, index, raw, obj, digest):
        self.index = index
        self.raw = raw
        self.obj = obj
        self.digest = digest


def _walk_files(root):
    out = []
    if not os.path.isdir(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            if _is_hidden(fn):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out.append((rel, full))
    return out


def load_bundle(root):
    if not os.path.isdir(root):
        raise InputError("bundle directory not found: %s" % root)
    b = BundleData()
    records_root = os.path.join(root, "records")
    for rel, full in _walk_files(root):
        if rel.startswith("records/") and rel.endswith(".tcr") and rel.count("/") == 1:
            label = "bundle/" + rel
            name = rel[len("records/"):]
            try:
                with open(full, "rb") as f:
                    data = f.read()
            except OSError as e:
                raise InputError(str(e))
            try:
                rec = decode_record(data)
            except FormatError as e:
                b.errors.append({"code": e.code, "file": label,
                                 "offset": e.offset})
                continue
            expected = rec.digest.hex() + ".tcr"
            if name != expected:
                b.errors.append({"code": "F15", "file": label, "offset": 0})
                continue
            if rec.type_name == "roster":
                b.ignored.append({"file": label,
                                  "reason": "ignored/trust-only"})
                continue
            b.records[rec.digest] = rec
            b.record_files[rec.digest] = label
        else:
            label = "bundle/" + rel
            b.ignored.append({"file": label, "reason": "ignored/not-record"})
    b.ignored.sort(key=lambda r: r["file"])
    return b


def _shape_error(msg):
    raise ValueError(msg)


def _validate_issuers(obj):
    if not isinstance(obj, dict) or set(obj.keys()) != {"issuers"}:
        _shape_error("issuers.json shape")
    if not isinstance(obj["issuers"], list):
        _shape_error("issuers list")
    out = []
    for e in obj["issuers"]:
        if not isinstance(e, dict) or set(e.keys()) != {"key", "name"}:
            _shape_error("issuer entry")
        k = e["key"]
        if not isinstance(k, str) or not HEX64.match(k):
            _shape_error("issuer key")
        if not isinstance(e["name"], str):
            _shape_error("issuer name")
        out.append((bytes.fromhex(k), e["name"]))
    return out


def _validate_policies(obj):
    if not isinstance(obj, dict) or set(obj.keys()) != {"pins"}:
        _shape_error("policies.json shape")
    if not isinstance(obj["pins"], list):
        _shape_error("pins list")
    out = []
    for e in obj["pins"]:
        if not isinstance(e, dict) or set(e.keys()) != {"digest", "id", "version"}:
            _shape_error("pin entry")
        if not isinstance(e["digest"], str) or not HEX64.match(e["digest"]):
            _shape_error("pin digest")
        if not isinstance(e["id"], str) or not isinstance(e["version"], int) \
                or isinstance(e["version"], bool):
            _shape_error("pin id/version")
        out.append({"digest": bytes.fromhex(e["digest"]),
                    "id": e["id"], "version": e["version"]})
    return out


def _validate_placements(obj):
    if not isinstance(obj, dict) or set(obj.keys()) != {"placements"}:
        _shape_error("placements.json shape")
    if not isinstance(obj["placements"], list):
        _shape_error("placements list")
    out = []
    for e in obj["placements"]:
        if not isinstance(e, dict) or set(e.keys()) != {"clock", "point", "record", "side"}:
            _shape_error("placement entry")
        if not isinstance(e["clock"], str) or not isinstance(e["point"], str):
            _shape_error("placement clock/point")
        if not isinstance(e["record"], str) or not HEX64.match(e["record"]):
            _shape_error("placement record")
        if e["side"] not in ("before", "after"):
            _shape_error("placement side")
        out.append({"clock": e["clock"], "point": e["point"],
                    "record": bytes.fromhex(e["record"]),
                    "side": e["side"]})
    return out


def load_trust(root, bundle):
    """Load a trust directory into TrustData and add scope rows to bundle."""
    t = TrustData()
    if root is None:
        return t
    if not os.path.isdir(root):
        raise InputError("trust directory not found: %s" % root)
    json_files = {
        "issuers.json": ("issuers", _validate_issuers),
        "policies.json": ("policies", _validate_policies),
        "placements.json": ("placements", _validate_placements),
    }
    for rel, full in _walk_files(root):
        label = "trust/" + rel
        try:
            with open(full, "rb") as f:
                data = f.read()
        except OSError as e:
            raise InputError(str(e))
        scope_row = {"file": label,
                     "digest": canon.trust_digest(rel, data).hex()}
        bundle.all_trust_files.append(scope_row)
        if "/" not in rel and rel in json_files:
            kind, validator = json_files[rel]
            try:
                obj = canon.parse_canonical(data)
                vals = validator(obj)
            except ValueError as e:
                bundle.errors.append({"code": "F18", "file": label,
                                      "offset": 0})
                continue
            if kind == "issuers":
                t.issuers = vals
                t.issuer_keys = {k for k, _ in vals}
            elif kind == "policies":
                t.pins = vals
            elif kind == "placements":
                t.placements = vals
        elif rel.endswith(".tcr") and rel.split("/")[0] in (
                "assertions", "grants", "rosters") and rel.count("/") == 1:
            name = rel.split("/", 1)[1]
            try:
                rec = decode_record(data)
            except FormatError as e:
                bundle.errors.append({"code": "F18", "file": label,
                                      "offset": e.offset})
                continue
            if name != rec.digest.hex() + ".tcr":
                bundle.errors.append({"code": "F15", "file": label,
                                      "offset": 0})
                continue
            sub = rel.split("/")[0]
            ok = True
            if sub == "assertions" and rec.type_name != "assertion":
                ok = False
            if sub == "grants" and rec.type_name not in ("grant", "withdrawal"):
                ok = False
            if sub == "rosters" and rec.type_name not in ("roster", "binding"):
                ok = False
            if not ok:
                bundle.errors.append({"code": "F18", "file": label,
                                      "offset": 0})
                continue
            t.records[rec.digest] = rec
            if rec.type_name == "assertion":
                t.assertions.append(rec)
            elif rec.type_name in ("grant", "withdrawal"):
                t.grants.append(rec)
            elif rec.type_name in ("roster", "binding"):
                t.roster_records.append(rec)
        else:
            # Unexpected file in trust evidence.
            bundle.errors.append({"code": "F18", "file": label, "offset": 0})
    bundle.all_trust_files.sort(key=lambda r: r["digest"])
    return t


def validate_report_shape(obj):
    if not isinstance(obj, dict):
        _shape_error("report not object")
    if set(obj.keys()) != {"v", "authority", "level", "scope", "errors",
                           "ignored", "comparisons", "alignment", "items"}:
        _shape_error("report top-level keys")
    if obj["v"] != 1 or isinstance(obj["v"], bool):
        _shape_error("report v")
    if obj["authority"] not in ("checked", "suppressed", "diagnostic"):
        _shape_error("report authority")
    if obj["level"] not in (1, 2, 3) or isinstance(obj["level"], bool):
        _shape_error("report level")
    sc = obj["scope"]
    if not isinstance(sc, dict) or set(sc.keys()) != {"records", "bodies", "trust"}:
        _shape_error("report scope")
    if not isinstance(sc["records"], list) or not isinstance(sc["bodies"], list) \
            or not isinstance(sc["trust"], list):
        _shape_error("report scope lists")
    for d in sc["records"] + sc["bodies"]:
        if not isinstance(d, str) or not HEX64.match(d):
            _shape_error("report scope digest")
    for row in sc["trust"]:
        if not isinstance(row, dict) or set(row.keys()) != {"digest", "file"}:
            _shape_error("report scope trust row")
    if not isinstance(obj["errors"], list) or not isinstance(obj["ignored"], list):
        _shape_error("report errors/ignored")
    if not isinstance(obj["comparisons"], list) or not isinstance(obj["alignment"], list):
        _shape_error("report comparisons/alignment")
    if not isinstance(obj["items"], list):
        _shape_error("report items")
    for it in obj["items"]:
        if not isinstance(it, dict):
            _shape_error("item")
        keys = {"id", "reporter", "owner", "local", "position", "pending",
                "state", "invalid", "undetermined", "acceptances"}
        if set(it.keys()) != keys:
            _shape_error("item keys")
        if not isinstance(it["id"], str) or not isinstance(it["reporter"], str):
            _shape_error("item id/reporter")
        for posname in ("local", "position"):
            pos = it[posname]
            if not isinstance(pos, dict) or set(pos.keys()) != {
                    "keys", "kind", "last_common", "reason"}:
                _shape_error("position keys")
            if not isinstance(pos["keys"], list):
                _shape_error("position keys list")
        ow = it["owner"]
        if not isinstance(ow, dict) or set(ow.keys()) != {"key", "reason"}:
            _shape_error("owner keys")
        if not isinstance(it["pending"], list) or not isinstance(it["invalid"], list) \
                or not isinstance(it["undetermined"], list) \
                or not isinstance(it["acceptances"], list):
            _shape_error("item lists")
        for acc in it["acceptances"]:
            if not isinstance(acc, dict):
                _shape_error("acceptance")
            if set(acc.keys()) != {"after", "checks", "class", "local",
                                   "record", "relying", "verdict"}:
                _shape_error("acceptance keys")
            if not isinstance(acc["record"], str) or not HEX64.match(acc["record"]):
                _shape_error("acceptance record")
            if not isinstance(acc["local"], str) or not isinstance(acc["verdict"], str):
                _shape_error("acceptance verdict")
            if not isinstance(acc["after"], dict) or set(acc["after"].keys()) != {
                    "keys", "kind", "last_common", "reason"}:
                _shape_error("acceptance after")
            if not isinstance(acc["relying"], list) or not isinstance(acc["checks"], list):
                _shape_error("acceptance lists")
            if not isinstance(acc["class"], int) or isinstance(acc["class"], bool):
                _shape_error("acceptance class")


def load_report(index, path, bundle):
    """Load one -c report (index is 1-based). Returns ReportData or None."""
    label = "report/%d" % index
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise InputError(str(e))
    try:
        obj = canon.parse_canonical(raw)
        validate_report_shape(obj)
    except ValueError:
        bundle.errors.append({"code": "F19", "file": label, "offset": 0})
        return None
    return ReportData(index, raw, obj, canon.report_digest(raw))
