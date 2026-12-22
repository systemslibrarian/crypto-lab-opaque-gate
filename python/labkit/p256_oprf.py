"""The OPRF of RFC 9497 for P-256 and SHA-256, written in plain Python.

This file is for this classroom game only. It is slow, and its running time depends on the secret
key. Real software needs a reviewed library. The tests of this kit compare it with the values
printed in RFC 9497, Appendix A.3.1, and RFC 9807, Appendix C.1.5.
"""

import hashlib

# The curve P-256: y^2 = x^3 - 3x + B over the numbers modulo P. Its group has N points.
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
Z = P - 10  # a constant from RFC 9380, section 8.2
CONTEXT = b"OPRFV1-\x00-P256-SHA256"


def _double(point):
    x, y, z = point
    zz, yy = z * z % P, y * y % P
    beta, alpha = x * yy % P, 3 * (x - zz) * (x + zz) % P
    x3 = (alpha * alpha - 8 * beta) % P
    return x3, (alpha * (4 * beta - x3) - 8 * yy * yy) % P, 2 * y * z % P


def _add(first, second):
    """Add two points in the form (x, y, z), which stands for (x / z^2, y / z^3). z = 0 is the neutral point."""
    if first[2] == 0:
        return second
    if second[2] == 0:
        return first
    x1, y1, z1 = first
    x2, y2, z2 = second
    zz1, zz2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * zz2 % P, x2 * zz1 % P
    s1, s2 = y1 * z2 * zz2 % P, y2 * z1 * zz1 % P
    if u1 == u2:
        return _double(first) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh, v = h * hh % P, u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, h * z1 * z2 % P


def _multiply(number, point):
    total = (1, 1, 0)
    for bit in bin(number)[2:]:
        total = _double(total)
        if bit == "1":
            total = _add(total, point)
    return total


def _compress(point):
    """The 33-byte form of a point: 2 or 3, then x."""
    x, y, z = point
    inverse = pow(z, -1, P)
    x, y = x * inverse**2 % P, y * inverse**3 % P
    return bytes([2 + y % 2]) + x.to_bytes(32, "big")


def _expand_message(message, label, length):
    """expand_message_xmd with SHA-256 from RFC 9380, section 5.3.1."""
    label += bytes([len(label)])
    start = hashlib.sha256(bytes(64) + message + length.to_bytes(2, "big") + b"\0" + label).digest()
    block = hashlib.sha256(start + b"\x01" + label).digest()
    out = block
    for number in range(2, (length + 31) // 32 + 1):
        mixed = bytes(a ^ b for a, b in zip(start, block))
        block = hashlib.sha256(mixed + bytes([number]) + label).digest()
        out += block
    return out[:length]


def _map_to_curve(u):
    """The simplified SWU map from RFC 9380, section 6.6.2: one number becomes one point."""
    square = Z * u * u % P
    t = (square * square + square) % P
    if t == 0:
        x = B * pow(Z * A, -1, P) % P
    else:
        x = -B * pow(A, -1, P) * (1 + pow(t, -1, P)) % P
    right = (x**3 + A * x + B) % P
    y = pow(right, (P + 1) // 4, P)
    if y * y % P != right:  # no square root, so take the second candidate
        x = square * x % P
        y = pow((x**3 + A * x + B) % P, (P + 1) // 4, P)
    if y % 2 != u % 2:
        y = P - y
    return x, y, 1


def _hash_to_group(message):
    """Turn any bytes into a point of the curve."""
    data = _expand_message(message, b"HashToGroup-" + CONTEXT, 96)
    first, second = (int.from_bytes(part, "big") % P for part in (data[:48], data[48:]))
    return _add(_map_to_curve(first), _map_to_curve(second))


def is_key(key):
    """True for 32 bytes that hold a number from 1 to N - 1."""
    return isinstance(key, bytes) and len(key) == 32 and 1 <= int.from_bytes(key, "big") < N


def public_key(key):
    """The 33-byte public key for a private key."""
    return _compress(_multiply(int.from_bytes(key, "big"), (*G, 1)))


def evaluate(key, message):
    """F(key, message): the 32-byte OPRF output.

    This is `Evaluate` from RFC 9497, section 3.3.1. Whoever has the key needs no blinding.
    """
    element = _compress(_multiply(int.from_bytes(key, "big"), _hash_to_group(message)))
    parts = len(message).to_bytes(2, "big") + message + len(element).to_bytes(2, "big") + element
    return hashlib.sha256(parts + b"Finalize").digest()


def derive_key(seed, info):
    """Make a private key from a seed: DeriveKeyPair from RFC 9497, section 3.2.1."""
    for counter in range(256):
        message = seed + len(info).to_bytes(2, "big") + info + bytes([counter])
        number = int.from_bytes(_expand_message(message, b"DeriveKeyPair" + CONTEXT, 48), "big") % N
        if number:
            return number.to_bytes(32, "big")
    raise ValueError("no key can be made from this seed")
