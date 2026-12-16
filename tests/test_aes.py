"""AES-128 FIPS-197 and CBC NIST SP 800-38A vectors."""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.aes import (cbc_decrypt, cbc_encrypt, decrypt_block, encrypt_block,
                        pkcs7_pad, pkcs7_unpad)  # noqa: E402
import crypto.aes as aes  # noqa: E402


class AesBlockTests(unittest.TestCase):
    def test_fips_197_appendix_c1(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(encrypt_block(key, plain), cipher)
        self.assertEqual(decrypt_block(key, cipher), plain)


class AesCbcTests(unittest.TestCase):
    def test_cbc_reuses_one_key_schedule_per_message(self):
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        data = b"scheduled once " * 100

        original_expand = aes._expand_key
        with patch.object(aes, "_expand_key", wraps=original_expand) as expand:
            encrypted = cbc_encrypt(key, iv, data)
            self.assertEqual(expand.call_count, 1)

        with patch.object(aes, "_expand_key", wraps=original_expand) as expand:
            self.assertEqual(cbc_decrypt(key, iv, encrypted), data)
            self.assertEqual(expand.call_count, 1)

    def test_mix_column_tables_match_gf_multiplication(self):
        for multiplier, table in (
            (2, aes._MUL2), (3, aes._MUL3), (9, aes._MUL9),
            (11, aes._MUL11), (13, aes._MUL13), (14, aes._MUL14),
        ):
            with self.subTest(multiplier=multiplier):
                self.assertEqual(
                    table,
                    tuple(aes._mul(value, multiplier) for value in range(256)),
                )

    def test_nist_sp_800_38a_f2_1(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710")
        expected = bytes.fromhex(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7")
        ciphertext = cbc_encrypt(key, iv, plaintext)
        self.assertEqual(ciphertext[:len(expected)], expected)
        self.assertEqual(cbc_decrypt(key, iv, ciphertext), plaintext)

    def test_pkcs7_boundaries_and_bad_padding(self):
        for size in (0, 15, 16, 17):
            data = bytes(range(size))
            padded = pkcs7_pad(data)
            self.assertEqual(len(padded) % 16, 0)
            self.assertEqual(pkcs7_unpad(padded), data)
        for data in (b"", b"x" * 15, b"A" * 15 + b"\x00",
                     b"A" * 14 + b"\x01\x02"):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    pkcs7_unpad(data)

    def test_rejects_invalid_lengths(self):
        with self.assertRaises(ValueError):
            encrypt_block(b"k" * 15, b"b" * 16)
        with self.assertRaises(ValueError):
            cbc_decrypt(b"k" * 16, b"i" * 16, b"")


if __name__ == "__main__":
    unittest.main()
