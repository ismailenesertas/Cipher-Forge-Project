"""Diffie-Hellman key exchange using RFC 3526 2048-bit MODP group 14."""

import secrets

from crypto.hkdf import hkdf
from crypto.kex import base
from crypto.number_theory import mod_pow

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2
P_BYTES = 256
_KDF_INFO = b"cipherforge-kex-dh"


def dh_public(private_exponent: int) -> int:
    if type(private_exponent) is not int:
        raise TypeError("private exponent must be an integer")
    if not 2**255 <= private_exponent < 2**256:
        raise ValueError("private exponent must be a 256-bit value")
    return mod_pow(G, private_exponent, P)


def validate_public(public_value: int) -> int:
    if type(public_value) is not int or not 2 <= public_value <= P - 2:
        raise ValueError("invalid DH public value")
    return public_value


def dh_shared(private_exponent: int, peer_public: int) -> bytes:
    if type(private_exponent) is not int:
        raise ValueError("invalid private exponent")
    if not 2**255 <= private_exponent < 2**256:
        raise ValueError("private exponent must be a 256-bit value")
    value = mod_pow(validate_public(peer_public), private_exponent, P)
    if value <= 1:
        raise ValueError("invalid DH shared value")
    return value.to_bytes(P_BYTES, "big")


def _derive_key(shared: bytes) -> bytes:
    return hkdf(shared, b"", _KDF_INFO, base.AES_KEY_LEN)


def _encode_public(value: int) -> bytes:
    return validate_public(value).to_bytes(P_BYTES, "big")


def _decode_public(data: bytes) -> int:
    if not isinstance(data, bytes) or len(data) != P_BYTES:
        raise ValueError("DH public value must be exactly 256 bytes")
    return validate_public(int.from_bytes(data, "big"))


@base.register
class DHKeyExchange(base.KeyExchange):
    name = "DH"

    def __init__(self):
        self._private = None
        self._server_started = False
        self._client_used = False

    def server_start(self) -> bytes:
        if self._server_started:
            raise ValueError("key-exchange object is single-use")
        private = secrets.randbelow(2**255) + 2**255
        server_msg = _encode_public(dh_public(private))
        self._private = private
        self._server_started = True
        return server_msg

    def client_respond(self, server_msg: bytes) -> tuple[bytes, bytes]:
        if self._client_used:
            raise ValueError("key-exchange object is single-use")
        server_public = _decode_public(server_msg)
        private = secrets.randbelow(2**255) + 2**255
        client_public = dh_public(private)
        key = _derive_key(dh_shared(private, server_public))
        self._client_used = True
        return _encode_public(client_public), key

    def server_finish(self, client_msg: bytes) -> bytes:
        if self._private is None:
            raise ValueError("server_start must be called before server_finish")
        private = self._private
        self._private = None
        client_public = _decode_public(client_msg)
        shared = dh_shared(private, client_public)
        return _derive_key(shared)
