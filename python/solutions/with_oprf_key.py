import hashlib
import hmac


def hkdf_extract(salt: bytes, data: bytes) -> bytes:
    return hmac.new(salt, data, hashlib.sha256).digest()


def hkdf_expand(key: bytes, label: bytes) -> bytes:
    return hmac.new(key, label + b"\x01", hashlib.sha256).digest()


def recover(oracle) -> str:
    info = oracle.info()
    record = info["record"]

    # The server's only secret in the OPRF is this key. You have it now, so you can
    # get the OPRF output for every word without asking the server.
    outputs = oracle.oprf(record["oprf_key"], info["words"])

    for word, output in zip(info["words"], outputs):
        # Do what the user's own computer does next. This game has no key stretching,
        # so the data is the OPRF output twice.
        randomized_password = hkdf_extract(b"", output + output)

        # The user's computer sent the masking key to the server at registration, so it is
        # in the record. Only the right word makes the same masking key again.
        if hkdf_expand(randomized_password, b"MaskingKey") == record["masking_key"]:
            return word

    return "not found"
