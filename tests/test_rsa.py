"""RSA-OAEP/SHA-256 checks (RFC 8017); Python pow is test-only oracle."""

import os
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.kex import base  # noqa: E402
from crypto.kex import rsa  # noqa: E402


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
