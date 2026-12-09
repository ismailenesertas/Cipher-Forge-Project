"""HKDF with SHA-256 (RFC 5869)."""

from crypto.hmac import hmac_sha256

HASH_LEN = 32
MAX_OUTPUT_LEN = 255 * HASH_LEN


def _bytes(value: bytes, name: str) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    return value


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    salt = _bytes(salt, "salt")
    ikm = _bytes(ikm, "ikm")
    if not salt:
        salt = b"\x00" * HASH_LEN
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    prk = _bytes(prk, "prk")
    info = _bytes(info, "info")
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("length must be an integer")
    if length < 0 or length > MAX_OUTPUT_LEN:
        raise ValueError("HKDF output length must be between 0 and 8160 bytes")
    if length == 0:
        return b""

    blocks = (length + HASH_LEN - 1) // HASH_LEN
    output = bytearray()
    previous = b""
    for counter in range(1, blocks + 1):
        previous = hmac_sha256(prk, previous + info + bytes([counter]))
        output.extend(previous)
    return bytes(output[:length])


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)
