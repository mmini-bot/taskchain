"""TC1 record framing, digests and signature verification (SPEC 3.1, 3.4)."""

import hashlib

from .errors import FormatError
from .value import parse_sequence, encode_leb
from . import schema as sch
from . import ed25519

MAGIC = b"TC1"
MAX_HEADER = 8192
MAX_BODY = 1024 * 1024


def digest(domain, x):
    """D(dom, x) = SHA-256(dom, 0x00, x)."""
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + x).digest()


def body_digest(type_name, body):
    return digest("taskchain/v1/body/" + type_name, body)


def terms_digest(terms_bytes):
    return digest("taskchain/v1/terms", terms_bytes)


def offer_terms_digest(bytes_):
    return digest("taskchain/v1/offer-terms", bytes_)


def material_digest(salt, material):
    return digest("taskchain/v1/material", salt + material)


def signing_input(type_name, header_bytes):
    return b"taskchain/v1/rec/" + type_name.encode("ascii") + b"\x00" + header_bytes


def record_digest(type_name, header_bytes):
    return hashlib.sha256(signing_input(type_name, header_bytes)).digest()


class Record:
    def __init__(self, type_name, type_id, header_raw, header,
                 body_raw, body, signature, digest_bytes):
        self.type_name = type_name
        self.type_id = type_id
        self.header_raw = header_raw
        self.header = header
        self.body_raw = body_raw
        self.body = body
        self.signature = signature
        self.digest = digest_bytes


def _read_header_length(data, pos):
    start = pos
    val = 0
    shift = 0
    count = 0
    while True:
        if pos >= len(data):
            raise FormatError("F02", start, "truncated header length")
        b = data[pos]
        pos += 1
        count += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        if count >= 3:
            raise FormatError("F02", start, "header length over 3 bytes")
        shift += 7
    minimal = 1 if val == 0 else (val.bit_length() + 6) // 7
    if count != minimal:
        raise FormatError("F10", start, "non-minimal header length")
    if val < 1 or val > MAX_HEADER:
        raise FormatError("F02", start, "header length out of range")
    return val, pos


def _read_body_length(data, pos):
    start = pos
    val = 0
    shift = 0
    count = 0
    while True:
        if pos >= len(data):
            raise FormatError("F03", start, "truncated body length")
        b = data[pos]
        pos += 1
        count += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        if count >= 3:
            raise FormatError("F10", start, "body length over 3 bytes")
        shift += 7
    minimal = 1 if val == 0 else (val.bit_length() + 6) // 7
    if count != minimal:
        raise FormatError("F10", start, "non-minimal body length")
    if val > MAX_BODY:
        raise FormatError("F03", start, "body length over 1 MiB")
    return val, pos


def decode_record(data):
    data = bytes(data)
    if len(data) < 3 or data[:3] != MAGIC:
        raise FormatError("F01", 0, "bad magic")
    pos = 3
    hlen, pos = _read_header_length(data, pos)
    header_start = pos
    header_end = header_start + hlen
    if header_end > len(data):
        raise FormatError("F02", 3, "header length overruns file")
    header_raw = data[header_start:header_end]

    sig_start = header_end
    if len(data) < sig_start + 64:
        raise FormatError("F03", sig_start, "signature overruns file")
    signature = data[sig_start:sig_start + 64]

    body_len_pos = sig_start + 64
    blen, body_len_end = _read_body_length(data, body_len_pos)
    body_start = body_len_end
    if blen > 0 and body_start + blen > len(data):
        raise FormatError("F03", body_start, "body overruns file")
    if blen == 0:
        body_end = body_start
        if len(data) > body_end:
            raise FormatError("F04", body_end, "trailing bytes")
        body_raw = b""
    else:
        body_end = body_start + blen
        if len(data) > body_end:
            raise FormatError("F04", body_end, "trailing bytes")
        body_raw = data[body_start:body_end]

    header, type_name = sch.decode_header(header_raw, base=header_start)
    type_id = header.values[2]

    s_input = signing_input(type_name, header_raw)
    signer = header.values[5]
    if not ed25519.verify(signer, s_input, signature):
        raise FormatError("F14", sig_start, "invalid signature")
    rec_digest = hashlib.sha256(s_input).digest()

    body_node = None
    if blen > 0:
        if body_digest(type_name, body_raw) != header.values[11]:
            raise FormatError("F16", body_start, "body does not match header 11")
        body_node = sch.decode_struct_schema(
            body_raw, sch.BODY_SCHEMAS[type_name], base=body_start
        )
        _record_cross_checks(type_name, header, body_node)

    return Record(type_name, type_id, header_raw, header, body_raw,
                  body_node, signature, rec_digest)


def _record_cross_checks(type_name, header, body):
    roster_kind = header.values[8].values[1]
    if type_name == "offer":
        ot = body.values[4]
        if roster_kind == 0 and ot is None:
            raise FormatError("F11", body.meta[4].offset,
                              "offer-terms required without roster")
        if roster_kind in (1, 2) and ot is not None:
            raise FormatError("F11", body.meta[4].offset,
                              "offer-terms absent with roster")
    elif type_name == "acceptance":
        if roster_kind == 0:
            if body.values[6] is None:
                raise FormatError("F11", body.meta[6].offset,
                                  "offer-terms digest required without roster")
            if body.values[7] is None:
                raise FormatError("F11", body.meta[7].offset,
                                  "checking required without roster")
    elif type_name == "grant":
        count = header.values[17]
        if count in (1, 2) and body.values[3] is None:
            raise FormatError("F11", body.meta[3].offset,
                              "target required on single count")
