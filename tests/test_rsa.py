"""RSA-OAEP/SHA-256 checks (RFC 8017); Python pow is test-only oracle."""

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.kex import base  # noqa: E402
from crypto.kex import rsa  # noqa: E402


class Mgf1Tests(unittest.TestCase):
    def test_masks_match_independent_sha256_reference(self):
        seed = b"MGF1 reference seed"
        reference = b"".join(
            hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
            for counter in range(7)
        )
        for length in (0, 1, 31, 32, 33, 64, 65, 223):
            with self.subTest(length=length):
                mask = rsa.mgf1(seed, length)
                self.assertEqual(len(mask), length)
                self.assertEqual(mask, reference[:length])

    def test_rejects_invalid_mask_lengths(self):
        for length in (-1, False, True, 1.5, "32", None):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    rsa.mgf1(b"seed", length)

    def test_rejects_non_bytes_seeds(self):
        for seed in ("seed", bytearray(b"seed"), memoryview(b"seed"), None):
            with self.subTest(seed=seed):
                with self.assertRaises(TypeError):
                    rsa.mgf1(seed, 1)

    def test_rejects_mask_over_rfc_limit_before_hashing(self):
        with patch("crypto.kex.rsa.sha256", side_effect=AssertionError("unexpected hashing")):
            with self.assertRaises(ValueError):
                rsa.mgf1(b"seed", (1 << 32) * 32 + 1)


class RsaOaepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n, cls.e, cls.d = rsa.generate_keypair()

    def test_oaep_encode_decode(self):
        message = b"sixteen-byte-key"
        encoded = rsa.oaep_encode(message, 256, b"S" * 32)
        self.assertEqual(len(encoded), 256)
        self.assertEqual(rsa.oaep_decode(encoded), message)
        self.assertEqual(rsa.oaep_decrypt(
            self.n, self.d, rsa.oaep_encrypt(self.n, self.e, message, b"S" * 32)), message)

    def test_oaep_rejects_bad_data_with_one_error(self):
        for encoded in (b"", b"\x01" * 256, b"\x00" * 256):
            with self.subTest(length=len(encoded)):
                with self.assertRaisesRegex(ValueError, "^decryption error$"):
                    rsa.oaep_decode(encoded)
        with self.assertRaises(ValueError):
            rsa.oaep_encode(b"x" * 191, 256, b"S" * 32)

    def test_fixed_seed_encoding_and_encryption_are_deterministic(self):
        message = b"fixed-seed message"
        seed = bytes(range(32))
        self.assertEqual(rsa.oaep_encode(message, 256, seed),
                         rsa.oaep_encode(message, 256, seed))
        self.assertEqual(rsa.oaep_encrypt(self.n, self.e, message, seed),
                         rsa.oaep_encrypt(self.n, self.e, message, seed))

    def test_round_trip_at_message_boundaries(self):
        for length in (0, 16, 190):
            with self.subTest(length=length):
                message = bytes(range(length))
                ciphertext = rsa.oaep_encrypt(self.n, self.e, message, b"S" * 32)
                self.assertEqual(len(ciphertext), 256)
                self.assertEqual(rsa.oaep_decrypt(self.n, self.d, ciphertext), message)

    def test_encrypt_rejects_oversized_message(self):
        with self.assertRaises(ValueError):
            rsa.oaep_encrypt(self.n, self.e, b"x" * 191, b"S" * 32)

    def test_encode_rejects_invalid_seeds(self):
        for seed in (b"", b"S" * 31, b"S" * 33, bytearray(b"S" * 32)):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    rsa.oaep_encode(b"message", 256, seed)

    def test_decrypt_rejects_invalid_ciphertext_length_and_type(self):
        for ciphertext in (b"", bytes(255), bytes(257), bytearray(256)):
            with self.subTest(kind=type(ciphertext).__name__, length=len(ciphertext)):
                with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                    rsa.oaep_decrypt(self.n, self.d, ciphertext)

    def test_decrypt_rejects_ciphertext_at_or_above_modulus(self):
        for representative in (self.n, self.n + 1):
            with self.subTest(offset=representative - self.n):
                ciphertext = representative.to_bytes(256, "big")
                with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                    rsa.oaep_decrypt(self.n, self.d, ciphertext)

    def test_decrypt_rejects_malformed_oaep_block(self):
        encoded = rsa.oaep_encode(b"message", 256, b"S" * 32)
        malformed = b"\x01" + encoded[1:]
        representative = int.from_bytes(malformed, "big")
        ciphertext = pow(representative, self.e, self.n).to_bytes(256, "big")
        with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
            rsa.oaep_decrypt(self.n, self.d, ciphertext)

    def test_encrypt_and_decrypt_reject_invalid_rsa_key_components(self):
        class IntSubclass(int):
            pass

        message = b"message"
        seed = b"S" * 32
        ciphertext = rsa.oaep_encrypt(self.n, self.e, message, seed)
        for component in (True, "1", 1.5, None, 0, -1, IntSubclass(self.n)):
            with self.subTest(component=component, kind=type(component).__name__):
                with self.assertRaises(ValueError):
                    rsa.oaep_encrypt(component, self.e, message, seed)
                with self.assertRaises(ValueError):
                    rsa.oaep_encrypt(self.n, component, message, seed)
                with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                    rsa.oaep_decrypt(component, self.d, ciphertext)
                with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                    rsa.oaep_decrypt(self.n, component, ciphertext)

    def test_wycheproof_rsa_oaep_sha256_vectors(self):
        # Source: C2SP/wycheproof testvectors_v1, RSAES-OAEP SHA-256/MGF1-SHA-256.
        vector_path = Path(__file__).parent / "vectors" / "rsa_oaep_2048_sha256_mgf1sha256_test.json"
        vectors = json.loads(vector_path.read_text(encoding="utf-8"))
        checked = 0
        for group in vectors["testGroups"]:
            private_key = group["privateKey"]
            n = int(private_key["modulus"], 16)
            d = int(private_key["privateExponent"], 16)
            for case in group["tests"]:
                ciphertext = bytes.fromhex(case["ct"])
                label = bytes.fromhex(case.get("label", ""))
                with self.subTest(tc_id=case["tcId"], result=case["result"]):
                    if case["result"] == "valid":
                        self.assertEqual(rsa.oaep_decrypt(n, d, ciphertext, label),
                                         bytes.fromhex(case["msg"]))
                    else:
                        with self.assertRaisesRegex(ValueError, "^decryption error$"):
                            rsa.oaep_decrypt(n, d, ciphertext, label)
                checked += 1
        self.assertEqual(checked, vectors["numberOfTests"])

    def test_rsa_modulus_and_key_generation(self):
        self.assertEqual(self.n.bit_length(), 2048)
        self.assertEqual(self.e, 65537)
        self.assertEqual(len(self.n.to_bytes(256, "big")), 256)

    def test_key_exchange_contract(self):
        with patch("crypto.kex.rsa.generate_keypair", return_value=(self.n, self.e, self.d)):
            server = rsa.RSAKeyExchange()
            client = rsa.RSAKeyExchange()
            server_msg = server.server_start()
            client_msg, client_key = client.client_respond(server_msg)
            self.assertEqual(server.server_finish(client_msg), client_key)
            self.assertEqual(len(client_key), base.AES_KEY_LEN)
            self.assertIn("RSA", base.REGISTRY)

if __name__ == "__main__":
    unittest.main()
