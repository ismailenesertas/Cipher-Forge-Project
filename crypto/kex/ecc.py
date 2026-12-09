"""ECDH over NIST P-256 / secp256r1 (SEC 2, NIST SP 800-186)."""

import secrets

from crypto.hkdf import hkdf
from crypto.kex import base

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (GX, GY)
INFINITY = None
POINT_LEN = 65


def _mod_inverse(value: int, modulus: int) -> int:
    old_r, r = value % modulus, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("modular inverse does not exist")
    return old_s % modulus


def is_on_curve(point) -> bool:
    if point is INFINITY:
        return True
    if (not isinstance(point, tuple) or len(point) != 2
            or any(not isinstance(coord, int) or isinstance(coord, bool) for coord in point)):
        return False
    x, y = point
    return (0 <= x < P and 0 <= y < P
            and (y * y - (x * x * x + A * x + B)) % P == 0)


def validate_point(point) -> tuple[int, int]:
    if point is INFINITY or not is_on_curve(point):
        raise ValueError("invalid P-256 point")
    return point


def point_add(left, right):
    if left is INFINITY:
        return right
    if right is INFINITY:
        return left
    if not is_on_curve(left) or not is_on_curve(right):
        raise ValueError("invalid P-256 point")
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return INFINITY
    if left == right:
        if y1 == 0:
            return INFINITY
        slope = ((3 * x1 * x1 + A) * _mod_inverse(2 * y1, P)) % P
    else:
        slope = ((y2 - y1) * _mod_inverse(x2 - x1, P)) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return x3, y3


def scalar_mult(scalar: int, point=G):
    if not isinstance(scalar, int) or isinstance(scalar, bool) or scalar < 0:
        raise ValueError("scalar must be a non-negative integer")
    if point is not INFINITY:
        validate_point(point)
    result = INFINITY
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def generate_keypair(private_scalar: int | None = None) -> tuple[int, tuple[int, int]]:
    if private_scalar is None:
        private_scalar = secrets.randbelow(N - 1) + 1
    if not isinstance(private_scalar, int) or isinstance(private_scalar, bool) or not 1 <= private_scalar < N:
        raise ValueError("private scalar must be in [1, n-1]")
    public_point = scalar_mult(private_scalar, G)
    if public_point is INFINITY:
        raise ValueError("private scalar produced point at infinity")
    return private_scalar, public_point


def encode_point(point) -> bytes:
    x, y = validate_point(point)
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def decode_point(encoded: bytes) -> tuple[int, int]:
    if not isinstance(encoded, bytes) or len(encoded) != POINT_LEN or encoded[0] != 0x04:
        raise ValueError("P-256 point must be 65-byte uncompressed SEC1")
    point = (int.from_bytes(encoded[1:33], "big"), int.from_bytes(encoded[33:], "big"))
    return validate_point(point)


def ecdh_shared(private_scalar: int, peer_public_point) -> bytes:
    """Return the 32-byte x-coordinate of the ECDH shared point."""
    if not isinstance(private_scalar, int) or isinstance(private_scalar, bool) or not 1 <= private_scalar < N:
        raise ValueError("private scalar must be in [1, n-1]")
    if isinstance(peer_public_point, bytes):
        peer_public_point = decode_point(peer_public_point)
    peer_public_point = validate_point(peer_public_point)
    shared_point = scalar_mult(private_scalar, peer_public_point)
    if shared_point is INFINITY:
        raise ValueError("ECDH shared point is at infinity")
    return shared_point[0].to_bytes(32, "big")


shared_secret = ecdh_shared


def _derive_aes_key(shared_x: bytes) -> bytes:
    return hkdf(shared_x, b"", b"cipherforge-kex-ecdh", base.AES_KEY_LEN)


@base.register
class ECCKeyExchange(base.KeyExchange):
    name = "ECC"

    def __init__(self):
        self._private_scalar = None
        self._client_used = False
        self._server_finished = False

    def server_start(self) -> bytes:
        if self._private_scalar is not None or self._server_finished:
            raise ValueError("key-exchange object is single-use")
        self._private_scalar, public_point = generate_keypair()
        return encode_point(public_point)

    def client_respond(self, server_msg: bytes) -> tuple[bytes, bytes]:
        if self._client_used:
            raise ValueError("key-exchange object is single-use")
        server_point = decode_point(server_msg)
        private_scalar, public_point = generate_keypair()
        key = _derive_aes_key(ecdh_shared(private_scalar, server_point))
        self._client_used = True
        return encode_point(public_point), key

    def server_finish(self, client_msg: bytes) -> bytes:
        if self._private_scalar is None or self._server_finished:
            raise ValueError("server_start must be called before server_finish")
        client_point = decode_point(client_msg)
        key = _derive_aes_key(ecdh_shared(self._private_scalar, client_point))
        self._private_scalar = None
        self._server_finished = True
        return key
