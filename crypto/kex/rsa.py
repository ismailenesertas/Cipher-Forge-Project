"""RSA-2048 key transport with RSAES-OAEP/SHA-256 (RFC 8017 §7.1)."""

import secrets

from crypto.kex import base
from crypto.number_theory import generate_prime, is_probable_prime, mod_inverse, mod_pow
from crypto.sha256 import sha256

PUBLIC_EXPONENT = 65537
MODULUS_BYTES = 256
HASH_LEN = 32
_LABEL = b""


def mgf1(seed: bytes, length: int) -> bytes:
    if not isinstance(seed, bytes):
        raise TypeError("seed must be bytes")
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError("length must be a non-negative integer")
    if length > (1 << 32) * HASH_LEN:
        raise ValueError("mask too long")
    output = bytearray()
    for counter in range((length + HASH_LEN - 1) // HASH_LEN):
        output.extend(sha256(seed + counter.to_bytes(4, "big")))
    return bytes(output[:length])


def _xor(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError("byte strings must have equal length")
    return bytes(a ^ b for a, b in zip(left, right))


def oaep_encode(message: bytes, k: int, seed: bytes, label: bytes = _LABEL) -> bytes:
    if not isinstance(message, bytes) or not isinstance(label, bytes):
        raise TypeError("message and label must be bytes")
    if not isinstance(k, int) or isinstance(k, bool) or k < 2 * HASH_LEN + 2:
        raise ValueError("RSA modulus length is too small for OAEP")
    if not isinstance(seed, bytes) or len(seed) != HASH_LEN:
        raise ValueError("OAEP seed must be exactly 32 bytes")
    if len(message) > k - 2 * HASH_LEN - 2:
        raise ValueError("message too long for OAEP")
    db = sha256(label) + b"\x00" * (k - len(message) - 2 * HASH_LEN - 2) + b"\x01" + message
    db_mask = mgf1(seed, k - HASH_LEN - 1)
    masked_db = _xor(db, db_mask)
    seed_mask = mgf1(masked_db, HASH_LEN)
    masked_seed = _xor(seed, seed_mask)
    return b"\x00" + masked_seed + masked_db


def oaep_decode(encoded: bytes, label: bytes = _LABEL) -> bytes:
    """Decode OAEP; all malformed encodings use the same ValueError."""
    failure = False
    if not isinstance(encoded, bytes) or not isinstance(label, bytes):
        raise ValueError("decryption error")
    if len(encoded) < 2 * HASH_LEN + 2:
        raise ValueError("decryption error")
    failure |= encoded[0] != 0
    masked_seed = encoded[1:1 + HASH_LEN]
    masked_db = encoded[1 + HASH_LEN:]
    seed = _xor(masked_seed, mgf1(masked_db, HASH_LEN))
    db = _xor(masked_db, mgf1(seed, len(masked_db)))
    failure |= not secrets.compare_digest(db[:HASH_LEN], sha256(label))

    delimiter = -1
    bad_padding = False
    for index, value in enumerate(db[HASH_LEN:], HASH_LEN):
        if delimiter < 0:
            if value == 1:
                delimiter = index
            elif value != 0:
                bad_padding = True
    failure |= bad_padding or delimiter < 0
    if failure:
        raise ValueError("decryption error")
    return db[delimiter + 1:]


def oaep_encrypt(n: int, e: int, message: bytes, seed: bytes, label: bytes = _LABEL) -> bytes:
    if type(n) is not int or type(e) is not int or n <= 0 or e <= 0:
        raise ValueError("invalid RSA public key")
    k = (n.bit_length() + 7) // 8
    encoded = oaep_encode(message, k, seed, label)
    value = int.from_bytes(encoded, "big")
    if value >= n:
        raise ValueError("encoded message is outside RSA modulus")
    return mod_pow(value, e, n).to_bytes(k, "big")


def oaep_decrypt(n: int, d: int, ciphertext: bytes, label: bytes = _LABEL) -> bytes:
    if type(n) is not int or type(d) is not int or n <= 0 or d <= 0:
        raise ValueError("decryption error")
    k = (n.bit_length() + 7) // 8
    if not isinstance(ciphertext, bytes) or len(ciphertext) != k:
        raise ValueError("decryption error")
    value = int.from_bytes(ciphertext, "big")
    if value >= n:
        raise ValueError("decryption error")
    encoded = mod_pow(value, d, n).to_bytes(k, "big")
    try:
        return oaep_decode(encoded, label)
    except (TypeError, ValueError) as exc:
        raise ValueError("decryption error") from exc


def rsa_keygen(p: int, q: int, e: int = PUBLIC_EXPONENT) -> tuple[int, int, int]:
    if any(not isinstance(value, int) or isinstance(value, bool) for value in (p, q, e)):
        raise TypeError("RSA key parameters must be integers")
    if p == q or p <= 2 or q <= 2 or e <= 1:
        raise ValueError("invalid RSA key parameters")
    if p.bit_length() != 1024 or q.bit_length() != 1024:
        raise ValueError("RSA primes must each be 1024 bits")
    if not is_probable_prime(p) or not is_probable_prime(q):
        raise ValueError("RSA factors must be probable primes")
    phi = (p - 1) * (q - 1)
    a, b = e, phi
    while b:
        a, b = b, a % b
    if a != 1:
        raise ValueError("RSA public exponent is not coprime to phi")
    n = p * q
    if n.bit_length() != 2048:
        raise ValueError("RSA modulus must be exactly 2048 bits")
    return n, e, mod_inverse(e, phi)


def generate_keypair() -> tuple[int, int, int]:
    while True:
        p = generate_prime(1024)
        q = generate_prime(1024)
        if p == q:
            continue
        try:
            return rsa_keygen(p, q)
        except ValueError:
            continue


@base.register
class RSAKeyExchange(base.KeyExchange):
    name = "RSA"

    def __init__(self):
        self._private_key = None
        self._server_started = False
        self._client_used = False

    def server_start(self) -> bytes:
        if self._server_started:
            raise ValueError("key-exchange object is single-use")
        n, e, d = generate_keypair()
        server_msg = n.to_bytes(MODULUS_BYTES, "big") + e.to_bytes(4, "big")
        self._private_key = (n, d)
        self._server_started = True
        return server_msg

    def client_respond(self, server_msg: bytes) -> tuple[bytes, bytes]:
        if self._client_used:
            raise ValueError("key-exchange object is single-use")
        if not isinstance(server_msg, bytes) or len(server_msg) != MODULUS_BYTES + 4:
            raise ValueError("invalid RSA server message")
        n = int.from_bytes(server_msg[:MODULUS_BYTES], "big")
        e = int.from_bytes(server_msg[MODULUS_BYTES:], "big")
        if n.bit_length() != 2048 or e != PUBLIC_EXPONENT:
            raise ValueError("invalid RSA public key")
        aes_key = secrets.token_bytes(base.AES_KEY_LEN)
        ciphertext = oaep_encrypt(n, e, aes_key, secrets.token_bytes(HASH_LEN))
        self._client_used = True
        return ciphertext, aes_key

    def server_finish(self, client_msg: bytes) -> bytes:
        if self._private_key is None:
            raise ValueError("server_start must be called before server_finish")
        n, d = self._private_key
        try:
            key = oaep_decrypt(n, d, client_msg)
            if len(key) != base.AES_KEY_LEN:
                raise ValueError("decryption error")
        except (TypeError, ValueError) as exc:
            self._private_key = None
            raise ValueError("decryption error") from exc
        self._private_key = None
        return key
