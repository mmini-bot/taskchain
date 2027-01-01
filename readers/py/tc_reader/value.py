"""Schema-free TC1 value layer (SPEC 3.2).

Kinds:
  0 absent, 1 bytes, 2 text, 3 uint, 4 digest, 5 key, 6 enum,
  7 list, 8 struct.

A bare value sequence is an implicit depth-1 struct; each struct or list
inside adds one, up to depth 8.
"""

from .errors import FormatError

K_ABSENT = 0
K_BYTES = 1
K_TEXT = 2
K_UINT = 3
K_DIGEST = 4
K_KEY = 5
K_ENUM = 6
K_LIST = 7
K_STRUCT = 8

MAX_DEPTH = 8
MAX_LIST = 256


def encode_leb(n):
    if n < 0:
        raise ValueError("negative LEB128")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_leb(data, pos, end, abs_base):
    start = pos
    shift = 0
    val = 0
    count = 0
    while True:
        if pos >= end:
            raise FormatError("F10", abs_base + start, "truncated LEB128 length")
        b = data[pos]
        pos += 1
        count += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        if count >= 3:
            raise FormatError("F10", abs_base + start, "LEB128 length over 3 bytes")
        shift += 7
    minimal = 1 if val == 0 else (val.bit_length() + 6) // 7
    if count != minimal:
        raise FormatError("F10", abs_base + start, "non-minimal LEB128 length")
    return val, pos


class Field:
    __slots__ = (
        "tag", "kind", "offset", "len_offset", "value_offset",
        "value_len", "raw", "raw_value", "value",
    )

    def __init__(self, tag, kind, offset, len_offset, value_offset,
                 value_len, raw, raw_value, value):
        self.tag = tag
        self.kind = kind
        self.offset = offset          # absolute offset of the tag byte
        self.len_offset = len_offset  # absolute offset of the length LEB
        self.value_offset = value_offset
        self.value_len = value_len
        self.raw = raw                # full encoded field
        self.raw_value = raw_value    # encoded value bytes
        self.value = value


class StructValue:
    __slots__ = ("fields",)

    def __init__(self, fields):
        self.fields = fields


class ListValue:
    __slots__ = ("elements",)

    def __init__(self, elements):
        self.elements = elements


def _parse_one(data, pos, end, base, container_depth, allow_tag0=False):
    """Parse one field at data[pos:end]. base is absolute offset of data[0]."""
    field_start = pos
    abs_off = base + field_start
    if pos + 2 > end:
        raise FormatError("F11", abs_off, "truncated field header")
    tag = data[pos]
    kind = data[pos + 1]
    pos += 2
    if allow_tag0:
        if tag != 0:
            raise FormatError("F05", abs_off, "list element tag must be 0")
    else:
        if tag == 0 or tag > 127:
            raise FormatError("F05", abs_off, "unknown tag")
    if kind > K_STRUCT:
        raise FormatError("F09", abs_off, "unknown kind")
    len_pos = pos
    length, pos = _read_leb(data, pos, end, base)
    value_offset = pos
    value_end = value_offset + length
    if value_end > end:
        raise FormatError("F11", abs_off, "field value overruns container")
    raw_value = data[value_offset:value_end]
    if kind == K_ABSENT:
        if length != 0:
            raise FormatError("F11", abs_off, "absent field has nonzero length")
        value = None
    elif kind == K_BYTES:
        value = bytes(raw_value)
    elif kind == K_TEXT:
        if not (1 <= length <= 256):
            raise FormatError("F11", abs_off, "text length out of range")
        for b in raw_value:
            if b < 0x20 or b > 0x7E:
                raise FormatError("F11", abs_off, "text byte out of range")
        value = bytes(raw_value)
    elif kind == K_UINT:
        if length > 8:
            raise FormatError("F11", abs_off, "uint longer than 8 bytes")
        if length > 0 and raw_value[0] == 0:
            raise FormatError("F10", base + value_offset, "uint leading zero")
        value = int.from_bytes(raw_value, "big") if length else 0
    elif kind in (K_DIGEST, K_KEY):
        if length != 32:
            raise FormatError("F11", abs_off, "digest/key not 32 bytes")
        value = bytes(raw_value)
    elif kind == K_ENUM:
        if length != 1:
            raise FormatError("F11", abs_off, "enum not 1 byte")
        value = raw_value[0]
    elif kind == K_LIST:
        new_depth = container_depth + 1
        if new_depth > MAX_DEPTH:
            raise FormatError("F13", abs_off, "depth exceeded")
        elements = []
        p = 0
        elem_kind = None
        vlen = len(raw_value)
        while p < vlen:
            if len(elements) >= MAX_LIST:
                raise FormatError("F11", abs_off, "list has over 256 elements")
            elem_start = p
            elem_abs = base + value_offset + elem_start
            if p + 2 > vlen:
                raise FormatError("F11", elem_abs, "truncated list element")
            if raw_value[p] != 0:
                raise FormatError("F05", elem_abs, "list element tag must be 0")
            ek = raw_value[p + 1]
            if ek == K_ABSENT:
                raise FormatError("F09", elem_abs, "absent list element")
            if ek > K_STRUCT:
                raise FormatError("F09", elem_abs, "unknown kind")
            if elem_kind is None:
                elem_kind = ek
            elif ek != elem_kind:
                raise FormatError("F09", elem_abs, "mixed list element kinds")
            # Parse element field with tag 0.
            efield, _ = _parse_one(
                raw_value, p, vlen, base + value_offset, new_depth,
                allow_tag0=True,
            )
            elements.append(efield)
            p += len(efield.raw)
        value = ListValue(elements)
    else:  # K_STRUCT
        new_depth = container_depth + 1
        if new_depth > MAX_DEPTH:
            raise FormatError("F13", abs_off, "depth exceeded")
        value = parse_sequence(raw_value, base + value_offset, new_depth)
    pos = value_end
    raw = bytes(data[field_start:pos])
    return Field(tag, kind, abs_off, base + len_pos, base + value_offset,
                 length, raw, bytes(raw_value), value), pos


def parse_sequence(data, base=0, depth=1):
    """Parse a bare value sequence as a struct at the given depth."""
    fields = []
    pos = 0
    end = len(data)
    while pos < end:
        f, pos = _parse_one(data, pos, end, base, depth, allow_tag0=False)
        fields.append(f)
    return StructValue(fields)


def _encode_field_generic(f):
    if f.kind == K_ABSENT:
        payload = b""
    elif f.kind in (K_BYTES, K_TEXT, K_DIGEST, K_KEY):
        payload = bytes(f.value)
    elif f.kind == K_UINT:
        n = int(f.value)
        payload = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    elif f.kind == K_ENUM:
        payload = bytes([int(f.value)])
    elif f.kind == K_LIST:
        payload = b"".join(_encode_field_generic(e) for e in f.value.elements)
    else:
        payload = encode_struct_generic(f.value)
    return bytes([f.tag, f.kind]) + encode_leb(len(payload)) + payload


def encode_struct_generic(sv):
    return b"".join(_encode_field_generic(f) for f in sv.fields)


def decode_bare(data, base=0):
    """Decode a bare value sequence (implicit depth-1 struct) and re-encode."""
    sv = parse_sequence(data, base=base, depth=1)
    enc = encode_struct_generic(sv)
    if enc != bytes(data):
        for i in range(min(len(enc), len(data))):
            if enc[i] != data[i]:
                raise FormatError("F10", base + i, "re-encode mismatch")
        raise FormatError("F10", base + min(len(enc), len(data)),
                          "re-encode mismatch")
    return sv
