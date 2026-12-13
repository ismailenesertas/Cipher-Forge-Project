"""Manual AES-128 block cipher and CBC mode with PKCS#7 padding.

Round keys are cached per key, and CBC reuses one expanded schedule for the
whole message. MixColumns uses precomputed GF(2^8) multiplication tables.
"""

from functools import lru_cache

_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(value: int) -> int:
    value <<= 1
    if value & 0x100:
        value ^= 0x11B
    return value & 0xFF


def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


# MixColumns only uses these six field multipliers. Build each 256-entry table
# once at module load; block processing then needs table lookups and XORs.
_MUL2 = tuple(_mul(value, 2) for value in range(256))
_MUL3 = tuple(_mul(value, 3) for value in range(256))
_MUL9 = tuple(_mul(value, 9) for value in range(256))
_MUL11 = tuple(_mul(value, 11) for value in range(256))
_MUL13 = tuple(_mul(value, 13) for value in range(256))
_MUL14 = tuple(_mul(value, 14) for value in range(256))


def _check_key_block(key: bytes, block: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    if not isinstance(block, bytes) or len(block) != 16:
        raise ValueError("AES block must be exactly 16 bytes")


@lru_cache(maxsize=128)
def _expand_key(key: bytes) -> bytes:
    words = list(key)
    generated = 16
    rcon_index = 1
    while generated < 176:
        temp = words[generated - 4:generated]
        if generated % 16 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[rcon_index]
            rcon_index += 1
        for byte in temp:
            words.append(words[generated - 16] ^ byte)
            generated += 1
    return bytes(words)


def _add_round_key(state: list[int], round_key: bytes) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: list[int], box: tuple[int, ...]) -> None:
    for i in range(16):
        state[i] = box[state[i]]


def _shift_rows(state: list[int]) -> None:
    old = state[:]
    for row in range(4):
        for col in range(4):
            state[row + 4 * col] = old[row + 4 * ((col + row) % 4)]


def _inv_shift_rows(state: list[int]) -> None:
    old = state[:]
    for row in range(4):
        for col in range(4):
            state[row + 4 * col] = old[row + 4 * ((col - row) % 4)]


def _mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i + 4]
        state[i] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
        state[i + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
        state[i + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
        state[i + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]


def _inv_mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i:i + 4]
        state[i] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
        state[i + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
        state[i + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
        state[i + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]


def _encrypt_block_with_schedule(round_keys: bytes, block16: bytes) -> bytes:
    state = list(block16)
    _add_round_key(state, round_keys[:16])
    for rnd in range(1, 10):
        _sub_bytes(state, _SBOX)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[16 * rnd:16 * (rnd + 1)])
    _sub_bytes(state, _SBOX)
    _shift_rows(state)
    _add_round_key(state, round_keys[160:176])
    return bytes(state)


def encrypt_block(key16: bytes, block16: bytes) -> bytes:
    _check_key_block(key16, block16)
    return _encrypt_block_with_schedule(_expand_key(key16), block16)


def _decrypt_block_with_schedule(round_keys: bytes, block16: bytes) -> bytes:
    state = list(block16)
    _add_round_key(state, round_keys[160:176])
    for rnd in range(9, 0, -1):
        _inv_shift_rows(state)
        _sub_bytes(state, _INV_SBOX)
        _add_round_key(state, round_keys[16 * rnd:16 * (rnd + 1)])
        _inv_mix_columns(state)
    _inv_shift_rows(state)
    _sub_bytes(state, _INV_SBOX)
    _add_round_key(state, round_keys[:16])
    return bytes(state)


def decrypt_block(key16: bytes, block16: bytes) -> bytes:
    _check_key_block(key16, block16)
    return _decrypt_block_with_schedule(_expand_key(key16), block16)


def pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(block, int) or isinstance(block, bool) or not 1 <= block <= 255:
        raise ValueError("block size must be between 1 and 255")
    pad_len = block - len(data) % block
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(block, int) or isinstance(block, bool) or not 1 <= block <= 255:
        raise ValueError("block size must be between 1 and 255")
    if not data or len(data) % block:
        raise ValueError("invalid PKCS#7 padding")
    pad_len = data[-1]
    if not 1 <= pad_len <= block or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad_len]


def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    if not isinstance(iv, bytes) or len(iv) != 16:
        raise ValueError("CBC IV must be exactly 16 bytes")
    padded = pkcs7_pad(plaintext)
    output = bytearray()
    previous = iv
    round_keys = _expand_key(key)
    for offset in range(0, len(padded), 16):
        block = bytes(a ^ b for a, b in zip(padded[offset:offset + 16], previous))
        previous = _encrypt_block_with_schedule(round_keys, block)
        output.extend(previous)
    return bytes(output)


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    if not isinstance(iv, bytes) or len(iv) != 16:
        raise ValueError("CBC IV must be exactly 16 bytes")
    if not isinstance(ciphertext, bytes) or not ciphertext or len(ciphertext) % 16:
        raise ValueError("CBC ciphertext must be a non-empty multiple of 16 bytes")
    output = bytearray()
    previous = iv
    round_keys = _expand_key(key)
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        decrypted = _decrypt_block_with_schedule(round_keys, block)
        output.extend(a ^ b for a, b in zip(decrypted, previous))
        previous = block
    return pkcs7_unpad(bytes(output))
