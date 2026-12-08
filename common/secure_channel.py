"""Authenticated encryption envelope used by the secure transport mode.

The underlying SHA-256, HMAC, HKDF and AES implementations are deliberately
imported from this project's manual crypto modules.
"""

import secrets

from crypto.aes import cbc_decrypt, cbc_encrypt
from crypto.hkdf import hkdf
from crypto.hmac import hmac_sha256
from crypto.sha256 import sha256
from common import protocol

_ENC_INFO = b"cipherforge-v1-enc"
_MAC_INFO = b"cipherforge-v1-mac"
_TAG_PREFIX = b"CF1"
_HEADER_LEN = 8
_IV_LEN = 16
_TAG_LEN = 32
_BLOCK_LEN = 16
_MAX_SEQUENCE = (1 << 64) - 1

CLIENT_TO_SERVER = 0x01
SERVER_TO_CLIENT = 0x02


class SecureChannel:
    """Encrypt and authenticate frames with independent directional counters.

    ``transcript`` is SHA-256(kex_name || server_message || client_message),
    as defined by DEVELOPMENT_PLAN.md. ``role`` is ``"client"`` or ``"server"``.
    """

    def __init__(self, shared_key: bytes, transcript: bytes, role: str):
        if not isinstance(shared_key, bytes) or len(shared_key) != 16:
            raise ValueError("shared key must be exactly 16 bytes")
        if not isinstance(transcript, bytes) or len(transcript) != 32:
            raise ValueError("transcript must be a 32-byte SHA-256 digest")
        if role not in ("client", "server"):
            raise ValueError("role must be 'client' or 'server'")

        self.role = role
        self.k_enc = hkdf(shared_key, transcript, _ENC_INFO, 16)
        self.k_mac = hkdf(shared_key, transcript, _MAC_INFO, 32)
        self._send_direction = CLIENT_TO_SERVER if role == "client" else SERVER_TO_CLIENT
        self._recv_direction = SERVER_TO_CLIENT if role == "client" else CLIENT_TO_SERVER
        self._send_seq = 0
        self._recv_seq = 0

    @property
    def key_fingerprint(self) -> str:
        """Short display identifier; never exposes the encryption key."""
        return sha256(self.k_enc)[:8].hex()

    def seal(self, header: dict, payload: bytes = b"") -> bytes:
        """Return ``seq || IV || ciphertext || tag`` for an application frame."""
        return self._seal(header, payload, self._send_direction)

    def open(self, record: bytes) -> tuple[dict, bytes]:
        """Authenticate, sequence-check, then decrypt one incoming record."""
        return self._open(record, self._recv_direction)

    def _seal(self, header: dict, payload: bytes, direction: int) -> bytes:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if self._send_seq > _MAX_SEQUENCE:
            raise ValueError("secure channel sequence exhausted")
        seq = self._send_seq.to_bytes(_HEADER_LEN, "big")
        iv = secrets.token_bytes(_IV_LEN)
        inner_frame = protocol.encode_frame(header, payload)
        ciphertext = cbc_encrypt(self.k_enc, iv, inner_frame)
        tag = hmac_sha256(self.k_mac, _TAG_PREFIX + bytes([direction]) + seq + iv + ciphertext)
        self._send_seq += 1
        return seq + iv + ciphertext + tag

    def _open(self, record: bytes, direction: int) -> tuple[dict, bytes]:
        if not isinstance(record, bytes):
            raise ValueError("secure record must be bytes")
        min_len = _HEADER_LEN + _IV_LEN + _BLOCK_LEN + _TAG_LEN
        if len(record) < min_len:
            raise ValueError("invalid secure record")
        seq, iv = record[:8], record[8:24]
        ciphertext, tag = record[24:-_TAG_LEN], record[-_TAG_LEN:]
        if not ciphertext or len(ciphertext) % _BLOCK_LEN:
            raise ValueError("invalid secure record")

        expected = hmac_sha256(self.k_mac, _TAG_PREFIX + bytes([direction]) + seq + iv + ciphertext)
        if not secrets.compare_digest(expected, tag):
            raise ValueError("secure record authentication failed")
        if int.from_bytes(seq, "big") != self._recv_seq:
            raise ValueError("unexpected secure record sequence")

        try:
            inner_frame = cbc_decrypt(self.k_enc, iv, ciphertext)
            if len(inner_frame) < 4:
                raise ValueError("inner frame is truncated")
            frame_len = int.from_bytes(inner_frame[:4], "big")
            if frame_len != len(inner_frame) - 4:
                raise ValueError("inner frame length mismatch")
            header, payload = protocol.decode_body(inner_frame[4:])
        except (ValueError, protocol.ProtocolError) as exc:
            raise ValueError("secure record authentication failed") from exc

        self._recv_seq += 1
        return header, payload
