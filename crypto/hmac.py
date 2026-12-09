"""Manual HMAC-SHA-256 (RFC 2104, RFC 4231)."""

import secrets

from crypto.sha256 import sha256

_BLOCK_SIZE = 64


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    if not isinstance(key, bytes) or not isinstance(msg, bytes):
        raise TypeError("key and msg must be bytes")
    if len(key) > _BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(_BLOCK_SIZE, b"\x00")
    inner_key = bytes(byte ^ 0x36 for byte in key)
    outer_key = bytes(byte ^ 0x5C for byte in key)
    return sha256(outer_key + sha256(inner_key + msg))


def verify_hmac_sha256(key: bytes, msg: bytes, expected_mac: bytes) -> bool:
    if not isinstance(expected_mac, bytes):
        return False
    return secrets.compare_digest(hmac_sha256(key, msg), expected_mac)
