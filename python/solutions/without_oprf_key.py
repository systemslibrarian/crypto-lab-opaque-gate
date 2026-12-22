import hashlib
import hmac
import secrets


def hkdf_extract(salt: bytes, data: bytes) -> bytes:
    return hmac.new(salt, data, hashlib.sha256).digest()


def hkdf_expand(key: bytes, label: bytes) -> bytes:
    return hmac.new(key, label + b"\x01", hashlib.sha256).digest()


def recover(oracle) -> str:
    info = oracle.info()
    record = info["record"]

    # The user's key is missing, so this program tries the same attack with a key of its own.
    # The right word gives a wrong output too, and so no word fits the record.
    outputs = oracle.oprf(secrets.token_bytes(32), info["words"])
    for word, output in zip(info["words"], outputs):
        randomized_password = hkdf_extract(b"", output + output)
        if hkdf_expand(randomized_password, b"MaskingKey") == record["masking_key"]:
            return word

    # The other choice is to try every possible key, and there are about 2**256 of them.
    # Nothing here makes one word more likely than another. One blind guess is all that is left.
    return secrets.choice(info["words"])
