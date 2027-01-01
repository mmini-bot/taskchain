"""Pure-Python Ed25519 verification (RFC 8032), standard library only.

Strict verification:
  * canonical field elements for A and R
  * S < L
  * small-order public keys rejected
  * cofactorless verification [S]B == R + [h]A
"""

import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
D2 = (2 * D) % P
I = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x % P, P - 2, P)


def _recover_x(y, sign):
    if y >= P:
        return None
    y2 = (y * y) % P
    # x^2 = (y^2 - 1) / (d*y^2 + 1)
    u = (y2 - 1) % P
    v = (D * y2 + 1) % P
    x2 = (u * _inv(v)) % P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


# Extended coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, xy = T/Z.
IDENTITY = (0, 1, 1, 0)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * D2 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _double(p):
    x1, y1, z1, t1 = p
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    d = (-a) % P
    e = ((x1 + y1) * (x1 + y1) - a - b) % P
    g = (d + b) % P
    f = (g - c) % P
    h = (d - b) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(p, n):
    q = IDENTITY
    for bit in bin(n)[2:]:
        q = _double(q)
        if bit == "1":
            q = _add(q, p)
    return q


def _decode_point(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


def _encode_point(p):
    x, y, z, _ = p
    zi = _inv(z)
    x = (x * zi) % P
    y = (y * zi) % P
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return bytes(out)


def _is_identity(p):
    x, y, z, _ = p
    return x % P == 0 and (y - z) % P == 0


def _is_small_order(p):
    return _is_identity(_scalar_mult(p, 8))


def _point_equal(p, q):
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


_BASE = _decode_point(bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"
))


def verify(public_key, message, signature):
    """Return True iff signature is a valid Ed25519 signature of message."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _decode_point(public_key)
    if a_point is None:
        return False
    if _is_small_order(a_point):
        return False
    r_bytes = signature[:32]
    r_point = _decode_point(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(
        hashlib.sha512(r_bytes + public_key + message).digest(), "little"
    ) % L
    lhs = _scalar_mult(_BASE, s)
    rhs = _add(r_point, _scalar_mult(a_point, h))
    return _point_equal(lhs, rhs)
