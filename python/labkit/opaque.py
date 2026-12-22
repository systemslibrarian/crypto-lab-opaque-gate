"""The registration record of OPAQUE (RFC 9807, sections 4.1.2 and 5.2.3), in plain Python.

This file is for this classroom game only. It leaves out the key stretching, as the test vectors in
RFC 9807 do. The tests of this kit compare it with Appendix C.1.5 and C.1.6.
"""

import hashlib
import hmac

from labkit import p256_oprf


def hkdf_extract(data):
    """HKDF-Extract with an empty salt (RFC 5869)."""
    return hmac.new(b"", data, hashlib.sha256).digest()


def hkdf_expand(key, label):
    """32 bytes of HKDF-Expand (RFC 5869)."""
    return hmac.new(key, label + b"\x01", hashlib.sha256).digest()


def randomized_password(oprf_output):
    """With stretching, the second half would be stretch(oprf_output)."""
    return hkdf_extract(oprf_output + oprf_output)


def _with_length(data):
    return len(data).to_bytes(2, "big") + data


def make_record(password, oprf_key, server_public_key, envelope_nonce, client_identity=b"", server_identity=b""):
    """What the client sends to the server at registration. An empty identity stands for the public key."""
    secret = randomized_password(p256_oprf.evaluate(oprf_key, password))
    client_key = p256_oprf.derive_key(hkdf_expand(secret, envelope_nonce + b"PrivateKey"), b"OPAQUE-DeriveDiffieHellmanKeyPair")
    client_public_key = p256_oprf.public_key(client_key)
    credentials = (
        server_public_key
        + _with_length(server_identity or server_public_key)
        + _with_length(client_identity or client_public_key)
    )
    auth_key = hkdf_expand(secret, envelope_nonce + b"AuthKey")
    tag = hmac.new(auth_key, envelope_nonce + credentials, hashlib.sha256).digest()
    return {
        "client_public_key": client_public_key,
        "masking_key": hkdf_expand(secret, b"MaskingKey"),
        "envelope": envelope_nonce + tag,
    }
