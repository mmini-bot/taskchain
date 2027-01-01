"""TC1 schemas (SPEC 3.3, A1) and schema-aware decode/encode."""

import re

from .errors import FormatError
from .value import (
    Field, StructValue, parse_sequence,
    K_ABSENT, K_BYTES, K_TEXT, K_UINT, K_DIGEST, K_KEY, K_ENUM, K_LIST, K_STRUCT,
    encode_leb,
)

ITEM_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

KIND_CODE = {
    "u": K_UINT,
    "t": K_TEXT,
    "b": K_BYTES,
    "d": K_DIGEST,
    "k": K_KEY,
    "e": K_ENUM,
    "s": K_STRUCT,
    "L": K_LIST,
    "S": K_LIST,
}


class ElemSpec:
    def __init__(self, kind, schema=None, allowed=None, fixed_len=None,
                 text_regex=None):
        self.kind = kind
        self.schema = schema
        self.allowed = allowed
        self.fixed_len = fixed_len
        self.text_regex = re.compile(text_regex) if text_regex else None


class FieldSpec:
    def __init__(self, tag, name, kind, optional=False, must_absent=False,
                 allowed=None, fixed_len=None, min_len=None, max_len=None,
                 elem=None, schema=None, list_min=None, list_max=None,
                 list_exact=None, text_regex=None):
        self.tag = tag
        self.name = name
        self.kind = kind
        self.optional = optional
        self.must_absent = must_absent
        self.allowed = allowed
        self.fixed_len = fixed_len
        self.min_len = min_len
        self.max_len = max_len
        self.elem = elem
        self.schema = schema
        self.list_min = list_min
        self.list_max = list_max
        self.list_exact = list_exact
        self.text_regex = re.compile(text_regex) if text_regex else None


class Schema:
    def __init__(self, name, fields, validator=None):
        self.name = name
        self.fields = fields
        self.by_tag = {f.tag: f for f in fields}
        self.validator = validator


class Node:
    __slots__ = ("values", "meta", "schema")

    def __init__(self, values, meta, schema):
        self.values = values
        self.meta = meta
        self.schema = schema


def F(tag, name, kind, **kw):
    return FieldSpec(tag, name, kind, **kw)


def E(kind, **kw):
    return ElemSpec(kind, **kw)


# ---- leaf and shared structs -------------------------------------------

policy_schema = Schema("policy", [
    F(1, "id", "t"),
    F(2, "version", "u"),
    F(3, "digest", "d"),
])

point_schema = Schema("point", [
    F(1, "name", "t"),
    F(2, "return", "e", allowed={0, 1}),
])

owner_schema = Schema("owner", [
    F(1, "kind", "e", allowed={1, 2}),
    F(2, "key", "k", optional=True),
])

stage_condition_schema = Schema("condition", [
    F(1, "name", "t"),
    F(2, "need", "e", allowed={1, 2}),
    F(3, "value", "b"),
])

acceptance_condition_schema = Schema("acceptance-condition", [
    F(1, "name", "t"),
    F(2, "value", "b"),
    F(3, "mark", "e", allowed={1, 2, 3}),
    F(4, "evidence", "d", optional=True),
])

stage_schema = Schema("stage", [
    F(1, "role", "t"),
    F(2, "conditions", "S", elem=E("s", schema=stage_condition_schema)),
    F(3, "floor", "e", allowed={0, 1, 2, 3, 4}),
])

declarations_schema = Schema("declarations", [
    F(i, f"E-{i}", "e", allowed={0, 1}) for i in range(1, 6)
])

effort_schema = Schema("effort", [
    F(1, "amount", "u"),
    F(2, "unit", "e", allowed={1, 2}),
    F(3, "includes-checking", "e", allowed={0, 1}),
])

time_limit_schema = Schema("time", [
    F(1, "kind", "e", allowed={1, 2}),
    F(2, "clock", "t", optional=True),
    F(3, "value", "t"),
])

disclosure_schema = Schema("disclosure", [
    F(1, "material", "d"),
    F(2, "level", "e", allowed={0, 1, 2, 3}),
    F(3, "keys", "S", elem=E("k")),
])

limits_schema = Schema("limits", [
    F(1, "effort", "s", schema=effort_schema),
    F(2, "time", "s", schema=time_limit_schema),
    F(3, "disclosure", "S", elem=E("s", schema=disclosure_schema)),
    F(4, "loss", "b"),
])

exposed_schema = Schema("exposed", [
    F(1, "data", "d"),
    F(2, "level", "e", allowed={0, 1, 2, 3}),
])


def _envelope_validator(node):
    # Terms 13: disclosure keys are empty (each offer names its issuer/receiver).
    limits = node.values[2]
    disc = limits.values[3]
    for entry in disc:
        keys = entry.values[3]
        if len(keys) != 0:
            off = entry.meta[3].offset
            raise FormatError("F11", off, "terms envelope disclosure keys not empty")


envelope_schema = Schema("envelope", [
    F(1, "declarations", "s", schema=declarations_schema),
    F(2, "limits", "s", schema=limits_schema),
], validator=_envelope_validator)

dangerous_schema = Schema("dangerous", [
    F(1, "categories", "S", elem=E("t")),
    F(2, "decider", "k", optional=True),
])

grant_act_schema = Schema("grant-act", [
    F(1, "act", "e", allowed={1, 2}),
    F(2, "role", "t", optional=True),
    F(3, "level", "e", allowed={0, 1, 2, 3}, optional=True),
])

scope_schema = Schema("scope", [
    F(1, "item", "t", text_regex=ITEM_RE.pattern),
    F(2, "terms", "d"),
    F(3, "acts", "S", elem=E("s", schema=grant_act_schema)),
    F(4, "data", "S", elem=E("d")),
])

target_schema = Schema("target", [
    F(1, "item", "t", text_regex=ITEM_RE.pattern),
    F(2, "terms", "d"),
    F(3, "stage", "u"),
    F(4, "act", "e", allowed={1, 2}),
    F(5, "key", "k"),
])

lifetime_schema = Schema("lifetime", [
    F(1, "kind", "e", allowed={0, 1}),
    F(2, "clock", "t", optional=True),
    F(3, "point", "t", optional=True),
])

freshness_schema = Schema("freshness", [
    F(1, "clock", "t"),
    F(2, "until", "t"),
])

window_schema = Schema("window", [
    F(1, "clock", "t"),
    F(2, "point", "t"),
])

fact_schema = Schema("fact", [
    F(1, "value", "b", optional=True),
    F(2, "mark", "e", allowed={1, 2, 3}),
    F(3, "evidence", "d", optional=True),
])

permission_schema = Schema("permission", [
    F(1, "source", "e", allowed={1, 2, 3}),
    F(2, "grants", "S", elem=E("d")),
])

claim_schema = Schema("claim", [
    F(1, "role", "t"),
    F(2, "conditions", "S", elem=E("s", schema=acceptance_condition_schema)),
    F(3, "kind", "e", allowed={0, 1, 2}),
    F(4, "origin", "b", optional=True),
    F(5, "controllers", "b", optional=True),
])


def _roster_header_validator(node):
    kind = node.values[1]
    present = {i: node.values[i] is not None for i in range(2, 7)}
    if kind == 0:
        expected = {i: False for i in range(2, 7)}
    elif kind == 1:
        expected = {i: True for i in range(2, 7)}
    else:  # kind 2
        expected = {i: (i != 2) for i in range(2, 7)}
    for i in range(2, 7):
        if present[i] != expected[i]:
            raise FormatError("F11", node.meta[i].offset,
                              "roster field presence contradicts kind")


roster_header_schema = Schema("roster", [
    F(1, "kind", "e", allowed={0, 1, 2}),
    F(2, "issuer", "k", optional=True),
    F(3, "id", "t", optional=True),
    F(4, "version", "u", optional=True),
    F(5, "digest", "d", optional=True),
    F(6, "entry", "t", optional=True),
], validator=_roster_header_validator)


# ---- terms and offer-terms --------------------------------------------

terms_schema = Schema("terms", [
    F(1, "identifier", "t"),
    F(2, "salt", "b", fixed_len=16),
    F(3, "outcome", "b"),
    F(4, "stages", "L", list_min=1, elem=E("s", schema=stage_schema)),
    F(5, "owner", "s", schema=owner_schema),
    F(6, "same-authority", "b", optional=True),
    F(7, "change-permission", "e", allowed={0, 1, 2}),
    F(8, "grade", "t"),
    F(9, "points", "L", elem=E("s", schema=point_schema), optional=True),
    F(10, "reassignment", "e", allowed={0}),
    F(11, "dangerous", "s", schema=dangerous_schema),
    F(12, "policies", "S", elem=E("s", schema=policy_schema)),
    F(13, "envelope", "s", schema=envelope_schema, optional=True),
    F(14, "refusal-allowance", "u"),
    F(15, "overlap", "b", optional=True, must_absent=True),
    F(16, "dispute", "t"),
])

offer_terms_schema = Schema("offer-terms", [
    F(1, "salt", "b", fixed_len=16),
    F(2, "task", "b"),
    F(3, "outcome", "b"),
    F(4, "role", "t"),
    F(5, "points", "L", elem=E("s", schema=point_schema), optional=True),
    F(6, "declarations", "s", schema=declarations_schema),
    F(7, "limits", "s", schema=limits_schema),
    F(8, "exposed", "S", elem=E("s", schema=exposed_schema)),
    F(9, "end", "t"),
    F(10, "dispute", "t"),
    F(11, "retention", "t"),
    F(12, "overlap", "b", optional=True, must_absent=True),
])


# ---- bodies -----------------------------------------------------------

def _salt_field():
    return F(1, "salt", "b", fixed_len=16)


body_origin_schema = Schema("body-origin", [
    _salt_field(),
    F(2, "terms", "s", schema=terms_schema),
])

body_offer_schema = Schema("body-offer", [
    _salt_field(),
    F(2, "stage", "u"),
    F(3, "role", "t"),
    F(4, "offer-terms", "s", schema=offer_terms_schema, optional=True),
    F(5, "grants", "S", elem=E("d")),
    F(6, "window", "s", schema=window_schema, optional=True),
])

body_acceptance_schema = Schema("body-acceptance", [
    _salt_field(),
    F(2, "role", "t"),
    F(3, "conditions", "S", elem=E("s", schema=acceptance_condition_schema)),
    F(4, "permission", "s", schema=permission_schema),
    F(5, "claim", "s", schema=claim_schema, optional=True),
    F(6, "offer-terms", "d", optional=True),
    F(7, "checking", "e", allowed={1}, optional=True),
    F(8, "synthesis", "b", optional=True),
])

body_refusal_schema = Schema("body-refusal", [
    _salt_field(),
    F(2, "reason", "b", optional=True),
])

body_release_request_schema = Schema("body-release-request", [
    _salt_field(),
    F(2, "reason", "b", optional=True),
])

body_release_schema = Schema("body-release", [
    _salt_field(),
    F(2, "reason", "b", optional=True),
])

body_completion_schema = Schema("body-completion", [
    _salt_field(),
    F(2, "result", "d"),
    F(3, "criteria", "S", elem=E("t")),
])

body_report_schema = Schema("body-report", [
    _salt_field(),
    F(2, "text", "b", optional=True),
    F(3, "refs", "S", elem=E("d"), optional=True),
])

body_closure_schema = Schema("body-closure", [
    _salt_field(),
    F(2, "note", "b", optional=True),
])

body_binding_schema = Schema("body-binding", [
    _salt_field(),
    F(2, "facts", "L", list_exact=6, elem=E("s", schema=fact_schema)),
])

body_grant_schema = Schema("body-grant", [
    _salt_field(),
    F(2, "scope", "s", schema=scope_schema),
    F(3, "target", "s", schema=target_schema, optional=True),
])

body_withdrawal_schema = Schema("body-withdrawal", [
    _salt_field(),
    F(2, "reason", "b", optional=True),
])

body_assertion_schema = Schema("body-assertion", [
    _salt_field(),
    F(2, "freshness", "s", schema=freshness_schema, optional=True),
])

roster_role_schema = Schema("roster-role", [
    F(1, "role", "t"),
    F(2, "level", "e", allowed={0, 1, 2, 3}),
    F(3, "conditions", "S", elem=E("s", schema=stage_condition_schema)),
])


def _roster_body_validator(node):
    anchored = node.values[3]
    if anchored is not None and anchored == 1 and node.values[2] != 2:
        raise FormatError("F11", node.meta[3].offset,
                          "anchored is only valid with grade 2")


body_roster_schema = Schema("body-roster", [
    _salt_field(),
    F(2, "grade", "e", allowed={0, 1, 2, 3, 4}),
    F(3, "anchored", "e", allowed={1}, optional=True),
    F(4, "roles", "S", elem=E("s", schema=roster_role_schema)),
    F(5, "source", "d"),
    F(6, "freshness", "s", schema=freshness_schema, optional=True),
    F(7, "effective", "s", schema=window_schema, optional=True),
], validator=_roster_body_validator)


BODY_SCHEMAS = {
    "origin": body_origin_schema,
    "offer": body_offer_schema,
    "acceptance": body_acceptance_schema,
    "refusal": body_refusal_schema,
    "release-request": body_release_request_schema,
    "release": body_release_schema,
    "completion": body_completion_schema,
    "report": body_report_schema,
    "closure": body_closure_schema,
    "binding": body_binding_schema,
    "grant": body_grant_schema,
    "withdrawal": body_withdrawal_schema,
    "assertion": body_assertion_schema,
    "roster": body_roster_schema,
}


# ---- headers ----------------------------------------------------------

TYPE_IDS = {
    "origin": 1,
    "offer": 2,
    "acceptance": 3,
    "refusal": 4,
    "release-request": 5,
    "release": 6,
    "completion": 7,
    "report": 8,
    "closure": 9,
    "binding": 16,
    "grant": 17,
    "withdrawal": 18,
    "assertion": 19,
    "roster": 20,
}
ID_TYPES = {v: k for k, v in TYPE_IDS.items()}

_COMMON_HEADER = [
    F(1, "v", "u", allowed={1}),
    F(2, "type", "e", allowed=set(ID_TYPES)),
    F(3, "item", "t", text_regex=ITEM_RE.pattern),
    F(4, "terms", "d"),
    F(5, "signer", "k"),
    F(6, "binding", "d"),
    F(7, "prev", "S", elem=E("d")),
    F(8, "roster", "s", schema=roster_header_schema),
    F(9, "hlevel", "e", allowed={1, 2, 3}),
    F(10, "blevel", "e", allowed={0, 1, 2, 3}),
    F(11, "body", "d"),
]

_HEADER_EXTRA = {
    "origin": [
        F(16, "policies", "S", elem=E("s", schema=policy_schema)),
    ],
    "offer": [
        F(16, "kind", "e", allowed={1, 2}),
        F(17, "basis", "d"),
        F(18, "prior", "k"),
        F(19, "receiver", "k"),
        F(20, "point", "t", optional=True),
    ],
    "acceptance": [
        F(16, "offer", "d"),
    ],
    "refusal": [
        F(16, "offer", "d"),
    ],
    "release-request": [
        F(16, "offer", "d"),
    ],
    "release": [
        F(16, "offer", "d"),
        F(17, "request", "d", optional=True),
    ],
    "completion": [
        F(16, "basis", "d"),
    ],
    "report": [
        F(16, "point", "t"),
        F(17, "basis", "d"),
    ],
    "closure": [
        F(16, "outcome", "e", allowed={1, 2, 3}),
        F(17, "basis", "d"),
    ],
    "binding": [
        F(16, "party", "t"),
        F(17, "node", "t", optional=True),
    ],
    "grant": [
        F(16, "grantee", "k"),
        F(17, "count", "e", allowed={1, 2, 3}),
        F(18, "source", "d"),
        F(19, "revocation", "e", allowed={1}),
        F(20, "lifetime", "s", schema=lifetime_schema),
    ],
    "withdrawal": [
        F(16, "grant", "d"),
    ],
    "assertion": [
        F(16, "subject", "k"),
        F(17, "principal", "t"),
        F(18, "kind", "e", allowed={1, 2}),
        F(19, "node", "t", optional=True),
    ],
    "roster": [
        F(16, "subject", "k"),
        F(17, "principal", "t"),
        F(18, "kind", "e", allowed={1, 2}),
        F(19, "node", "t", optional=True),
    ],
}

ZERO32 = b"\x00" * 32


def _make_header_validator(type_name):
    def validate(node):
        vals = node.values
        # item value special rules
        item = vals[3]
        if type_name in ("binding", "assertion", "roster"):
            if item != "-":
                raise FormatError("F11", node.meta[3].offset,
                                  "item must be '-' for this type")
        else:
            if item == "-":
                raise FormatError("F11", node.meta[3].offset,
                                  "item '-' reserved for standing types")
        # terms digest zero for binding/assertion/roster, nonzero otherwise
        terms = vals[4]
        if type_name in ("binding", "assertion", "roster"):
            if terms != ZERO32:
                raise FormatError("F11", node.meta[4].offset,
                                  "terms digest must be zero")
        else:
            if terms == ZERO32:
                raise FormatError("F11", node.meta[4].offset,
                                  "terms digest must be nonzero")
        # binding forward reference: zero only in a binding
        binding = vals[6]
        if type_name == "binding":
            if binding != ZERO32:
                raise FormatError("F11", node.meta[6].offset,
                                  "binding field must be zero in a binding")
        else:
            if binding == ZERO32:
                raise FormatError("F11", node.meta[6].offset,
                                  "binding field must be nonzero")
        # prev may be empty only for origin and standing records
        if len(vals[7]) == 0 and type_name not in (
            "origin", "binding", "grant", "withdrawal", "assertion", "roster"
        ):
            raise FormatError("F11", node.meta[7].offset,
                              "prev must not be empty for this type")
        # offer return must name a point
        if type_name == "offer" and vals[16] == 2 and vals[20] is None:
            raise FormatError("F11", node.meta[20].offset,
                              "return offer requires a point")
        # roster extract specifics
        if type_name == "roster":
            roster = vals[8]
            if roster.values[1] != 1:
                raise FormatError("F11", roster.meta[1].offset,
                                  "roster extract requires roster kind 1")
            if roster.values[2] != vals[5]:
                raise FormatError("F11", roster.meta[2].offset,
                                  "roster issuer must equal signer")
            if len(vals[7]) != 0:
                raise FormatError("F11", node.meta[7].offset,
                                  "roster extract prev must be empty")
    return validate


HEADER_SCHEMAS = {}
for _tname in ID_TYPES.values():
    _fields = list(_COMMON_HEADER) + list(_HEADER_EXTRA[_tname])
    HEADER_SCHEMAS[_tname] = Schema(
        "header-" + _tname, _fields, validator=_make_header_validator(_tname)
    )


# ---- standalone struct vector types ----------------------------------

STRUCT_SCHEMAS = {
    "terms": terms_schema,
    "offer-terms": offer_terms_schema,
    "envelope": envelope_schema,
    "limits": limits_schema,
    "effort": effort_schema,
    "time": time_limit_schema,
    "disclosure": disclosure_schema,
    "declarations": declarations_schema,
    "exposed": exposed_schema,
    "owner": owner_schema,
    "point": point_schema,
    "policy": policy_schema,
    "roster": roster_header_schema,
    "stage": stage_schema,
    "condition": stage_condition_schema,
    "acceptance-condition": acceptance_condition_schema,
    "claim": claim_schema,
    "permission": permission_schema,
    "dangerous": dangerous_schema,
    "scope": scope_schema,
    "grant-act": grant_act_schema,
    "target": target_schema,
    "lifetime": lifetime_schema,
    "freshness": freshness_schema,
    "fact": fact_schema,
    "window": window_schema,
}


# ---- conversion and encoding -----------------------------------------

def _check_enum(val, allowed, off):
    if allowed is not None and val not in allowed:
        raise FormatError("F11", off, "enum out of range")


def _convert_scalar(field, spec, off):
    kind = spec.kind
    if kind == "u":
        val = int(field.value)
        if getattr(spec, "allowed", None) is not None and val not in spec.allowed:
            raise FormatError("F11", off, "uint out of range")
        return val
    if kind == "t":
        val = field.value.decode("ascii")
        if spec.fixed_len is not None and len(val) != spec.fixed_len:
            raise FormatError("F11", off, "text length mismatch")
        if spec.text_regex is not None and not spec.text_regex.fullmatch(val):
            raise FormatError("F11", off, "text does not match item syntax")
        return val
    if kind in ("b", "d", "k"):
        val = bytes(field.value)
        if spec.fixed_len is not None and len(val) != spec.fixed_len:
            raise FormatError("F11", off, "byte value length mismatch")
        if spec.min_len is not None and len(val) < spec.min_len:
            raise FormatError("F11", off, "byte value too short")
        if spec.max_len is not None and len(val) > spec.max_len:
            raise FormatError("F11", off, "byte value too long")
        return val
    if kind == "e":
        val = int(field.value)
        _check_enum(val, spec.allowed, off)
        return val
    raise AssertionError("not scalar: " + kind)


def _convert_element(efield, elem):
    off = efield.offset
    if efield.kind != KIND_CODE[elem.kind]:
        raise FormatError("F09", off, "wrong list element kind")
    if elem.kind == "s":
        return _apply_schema_fields(
            efield.value.fields, efield.raw_value, efield.value_offset, elem.schema
        )
    if elem.kind in ("L", "S"):
        # nested lists are generic-only; not used by v1 schemas
        vals = []
        for sub in efield.value.elements:
            vals.append(_convert_element(sub, elem))
        return vals
    kind = elem.kind
    if kind == "u":
        return int(efield.value)
    if kind == "t":
        val = efield.value.decode("ascii")
        if elem.text_regex is not None and not elem.text_regex.fullmatch(val):
            raise FormatError("F11", off, "text does not match item syntax")
        return val
    if kind in ("b", "d", "k"):
        val = bytes(efield.value)
        if elem.fixed_len is not None and len(val) != elem.fixed_len:
            raise FormatError("F11", off, "byte value length mismatch")
        return val
    if kind == "e":
        val = int(efield.value)
        _check_enum(val, elem.allowed, off)
        return val
    raise AssertionError("bad elem kind")


def _convert_field(field, spec):
    off = field.offset
    kind = spec.kind
    if kind in ("L", "S"):
        elements = field.value.elements
        n = len(elements)
        if spec.list_exact is not None and n != spec.list_exact:
            raise FormatError("F11", off, "list element count mismatch")
        if spec.list_min is not None and n < spec.list_min:
            raise FormatError("F11", off, "list too short")
        if spec.list_max is not None and n > spec.list_max:
            raise FormatError("F11", off, "list too long")
        vals = []
        prev_raw = None
        for e in elements:
            if e.kind != KIND_CODE[spec.elem.kind]:
                raise FormatError("F09", e.offset, "wrong list element kind")
            if kind == "S":
                if prev_raw is not None and e.raw <= prev_raw:
                    raise FormatError("F12", e.offset,
                                      "set disordered or duplicate")
                prev_raw = e.raw
            vals.append(_convert_element(e, spec.elem))
        return vals
    if kind == "s":
        return _apply_schema_fields(
            field.value.fields, field.raw_value, field.value_offset, spec.schema
        )
    return _convert_scalar(field, spec, off)


def _encode_typed(val, spec):
    kind = spec.kind
    if kind == "s":
        return _encode_node(val)
    if kind in ("L", "S"):
        out = bytearray()
        for item in val:
            if spec.elem.kind == "s":
                payload = _encode_node(item)
            elif spec.elem.kind == "u":
                payload = b"" if item == 0 else item.to_bytes(
                    (item.bit_length() + 7) // 8, "big")
            elif spec.elem.kind == "t":
                payload = item.encode("ascii")
            elif spec.elem.kind in ("b", "d", "k"):
                payload = bytes(item)
            elif spec.elem.kind == "e":
                payload = bytes([item])
            else:
                raise AssertionError("unsupported elem encode")
            out += bytes([0, KIND_CODE[spec.elem.kind]]) + encode_leb(len(payload)) + payload
        return bytes(out)
    if kind == "u":
        return b"" if val == 0 else val.to_bytes((val.bit_length() + 7) // 8, "big")
    if kind == "t":
        return val.encode("ascii")
    if kind in ("b", "d", "k"):
        return bytes(val)
    if kind == "e":
        return bytes([val])
    raise AssertionError("bad typed kind")


def _encode_node(node):
    out = bytearray()
    for spec in node.schema.fields:
        val = node.values[spec.tag]
        if val is None:
            out += bytes([spec.tag, 0, 0])
        else:
            payload = _encode_typed(val, spec)
            out += bytes([spec.tag, KIND_CODE[spec.kind]]) + encode_leb(len(payload)) + payload
    return bytes(out)


def _first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def _apply_schema_fields(fields, raw, base, schema):
    values = {}
    meta = {}
    i = 0
    last_tag = 0
    for field in fields:
        tag = field.tag
        off = field.offset
        if tag not in schema.by_tag:
            raise FormatError("F05", off, "unknown tag")
        if tag < last_tag:
            raise FormatError("F08", off, "misordered tag")
        if tag == last_tag:
            raise FormatError("F07", off, "repeated tag")
        if i >= len(schema.fields):
            raise FormatError("F08", off, "extra schema field")
        expected = schema.fields[i].tag
        if tag > expected:
            raise FormatError("F06", off, "missing tag")
        if tag < expected:
            raise FormatError("F08", off, "misordered tag")
        spec = schema.fields[i]
        if field.kind == K_ABSENT:
            if spec.must_absent or spec.optional:
                val = None
            else:
                raise FormatError("F09", off, "required field is absent")
        else:
            if spec.must_absent:
                raise FormatError("F11", off, "field must be absent")
            if field.kind != KIND_CODE[spec.kind]:
                raise FormatError("F09", off, "wrong kind")
            val = _convert_field(field, spec)
        values[tag] = val
        meta[tag] = field
        last_tag = tag
        i += 1
    if i < len(schema.fields):
        raise FormatError("F06", base + len(raw), "missing tag")
    node = Node(values, meta, schema)
    if schema.validator is not None:
        schema.validator(node)
    enc = _encode_node(node)
    if enc != raw:
        d = _first_diff(enc, raw)
        raise FormatError("F10", base + d, "re-encode mismatch")
    return node


def decode_struct_schema(raw, schema, base=0):
    """Decode a bare struct body with the given schema (implicit depth 1)."""
    sv = parse_sequence(raw, base=base, depth=1)
    return _apply_schema_fields(sv.fields, bytes(raw), base, schema)


def decode_header_fields(fields, raw, base):
    """Apply the header schema selected by field 2 (type)."""
    # Locate the type field before choosing the full schema.
    type_field = None
    for f in fields:
        if f.tag == 2:
            type_field = f
            break
    if type_field is None:
        # Let the schema matching report the missing tag. We cannot know the
        # type-specific tail, so report F06 at the end of the header.
        raise FormatError("F06", base + len(raw), "missing type field")
    if type_field.kind != K_ENUM:
        raise FormatError("F09", type_field.offset, "type field has wrong kind")
    type_id = int(type_field.value)
    if type_id not in ID_TYPES:
        raise FormatError("F11", type_field.offset, "type out of range")
    tname = ID_TYPES[type_id]
    return _apply_schema_fields(fields, raw, base, HEADER_SCHEMAS[tname]), tname


def decode_header(raw, base=0):
    sv = parse_sequence(raw, base=base, depth=1)
    return decode_header_fields(sv.fields, bytes(raw), base)
