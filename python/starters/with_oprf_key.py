import hashlib
import hmac


def hkdf_extract(salt: bytes, data: bytes) -> bytes:
    """HKDF-Extract (RFC 5869): mix the data into one 32-byte key."""
    return hmac.new(salt, data, hashlib.sha256).digest()


def hkdf_expand(key: bytes, label: bytes) -> bytes:
    """HKDF-Expand (RFC 5869): make a new 32-byte key for the purpose that the label names."""
    return hmac.new(key, label + b"\x01", hashlib.sha256).digest()


def recover(oracle) -> str:
    info = oracle.info()
    record = info["record"]
    for name, value in record.items():
        print(name + ":", value.hex() if isinstance(value, bytes) else value)
    print(len(info["words"]), "words, the first is", info["words"][0])

    # oracle.oprf(key, words) returns a list with one 32-byte OPRF output for each word.
    # TODO: find the password of this user in info["words"].
    # For now this returns a text that is nobody's password, so it wins no games.
    return "not found"
