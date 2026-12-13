"""RSA-OAEP/SHA-256 checks (RFC 8017); Python pow is test-only oracle."""

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import call, patch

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
        with self._mock_keypair():
            server = base.create("RSA")
            client = base.create("RSA")
            self.assertIsNot(server, client)
            self.assertIsInstance(server, rsa.RSAKeyExchange)
            self.assertIsInstance(client, rsa.RSAKeyExchange)
            server_msg = server.server_start()
            self.assertIsInstance(server_msg, bytes)
            self.assertEqual(len(server_msg), 260)
            modulus = int.from_bytes(server_msg[:256], "big")
            exponent = int.from_bytes(server_msg[256:], "big")
            self.assertEqual(modulus, self.n)
            self.assertEqual(modulus.bit_length(), 2048)
            self.assertEqual(exponent, 65537)
            client_msg, client_key = client.client_respond(server_msg)
            self.assertIsInstance(client_msg, bytes)
            self.assertEqual(len(client_msg), 256)
            self.assertEqual(len(server_msg) + len(client_msg), 516)
            self.assertIsInstance(client_key, bytes)
            self.assertEqual(server.server_finish(client_msg), client_key)
            self.assertEqual(len(client_key), 16)
            self.assertEqual(len(client_key), base.AES_KEY_LEN)
            self.assertIn("RSA", base.REGISTRY)
            self.assertIs(base.REGISTRY["RSA"], rsa.RSAKeyExchange)
            self.assertIsNone(server._private_key)

    def _mock_keypair(self):
        return patch("crypto.kex.rsa.generate_keypair", return_value=(self.n, self.e, self.d))

    def test_server_finish_requires_start(self):
        with self.assertRaisesRegex(ValueError, "server_start must be called"):
            rsa.RSAKeyExchange().server_finish(bytes(256))

    def test_server_start_rejects_second_start_before_finish(self):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair() as generate:
            server.server_start()
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            generate.assert_called_once_with()

    def test_server_finish_rejects_second_finish_after_success(self):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair():
            server_msg = server.server_start()
        client_msg, _ = rsa.RSAKeyExchange().client_respond(server_msg)
        server.server_finish(client_msg)
        with self.assertRaises(ValueError):
            server.server_finish(client_msg)

    def test_server_start_rejects_restart_after_success(self):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair() as generate:
            server_msg = server.server_start()
            client_msg, _ = rsa.RSAKeyExchange().client_respond(server_msg)
            server.server_finish(client_msg)
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            generate.assert_called_once_with()

    def test_server_finish_rejects_second_finish_after_failure(self):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair():
            server.server_start()
        with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
            server.server_finish(b"")
        with self.assertRaisesRegex(ValueError, "server_start must be called"):
            server.server_finish(b"")

    def test_server_start_rejects_restart_after_failure(self):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair() as generate:
            server.server_start()
            with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                server.server_finish(b"")
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            generate.assert_called_once_with()

    def test_client_respond_rejects_second_response_after_success(self):
        with self._mock_keypair():
            server_msg = rsa.RSAKeyExchange().server_start()
        client = rsa.RSAKeyExchange()
        client.client_respond(server_msg)
        with self.assertRaisesRegex(ValueError, "single-use"):
            client.client_respond(server_msg)

    def test_independent_sessions_request_their_own_aes_keys_and_seeds(self):
        aes_keys = (b"A" * 16, b"B" * 16)
        seeds = (b"S" * 32, b"T" * 32)
        with self._mock_keypair() as generate, patch(
            "crypto.kex.rsa.secrets.token_bytes",
            side_effect=(aes_keys[0], seeds[0], aes_keys[1], seeds[1]),
        ) as token_bytes:
            for aes_key, seed in zip(aes_keys, seeds):
                server = base.create("RSA")
                client = base.create("RSA")
                server_msg = server.server_start()
                ciphertext, client_key = client.client_respond(server_msg)
                self.assertEqual(client_key, aes_key)
                self.assertEqual(ciphertext, rsa.oaep_encrypt(self.n, self.e, aes_key, seed))
                self.assertEqual(server.server_finish(ciphertext), aes_key)
        self.assertEqual(generate.call_args_list, [call(), call()])
        self.assertEqual(token_bytes.call_args_list, [call(base.AES_KEY_LEN), call(32)] * 2)

    def test_client_respond_rejects_invalid_server_messages_before_encrypting(self):
        modulus = self.n.to_bytes(256, "big")
        exponent = self.e.to_bytes(4, "big")
        server_msg = modulus + exponent
        invalid_messages = {
            "empty": b"",
            "short": server_msg[:-1],
            "long": server_msg + b"\0",
            "non-bytes": bytearray(server_msg),
            "small modulus": (self.n >> 1).to_bytes(256, "big") + exponent,
            "invalid exponent": modulus + (3).to_bytes(4, "big"),
        }
        with patch("crypto.kex.rsa.secrets.token_bytes") as token_bytes, patch(
            "crypto.kex.rsa.oaep_encrypt"
        ) as encrypt:
            for case, message in invalid_messages.items():
                with self.subTest(case=case):
                    with self.assertRaises(ValueError):
                        rsa.RSAKeyExchange().client_respond(message)
            token_bytes.assert_not_called()
            encrypt.assert_not_called()

    def _assert_invalid_finish_consumes_server(self, ciphertext):
        server = rsa.RSAKeyExchange()
        with self._mock_keypair() as generate:
            server.server_start()
            with self.assertRaisesRegex(ValueError, r"\Adecryption error\Z"):
                server.server_finish(ciphertext)
            self.assertIsNone(server._private_key)
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            generate.assert_called_once_with()
            with self.assertRaisesRegex(ValueError, "server_start must be called"):
                server.server_finish(ciphertext)

    def test_server_finish_rejects_invalid_ciphertexts_and_cleans_up(self):
        invalid_ciphertexts = {
            "empty": b"",
            "short": bytes(255),
            "long": bytes(257),
            "non-bytes": bytearray(256),
            "invalid OAEP": bytes(256),
        }
        for case, ciphertext in invalid_ciphertexts.items():
            with self.subTest(case=case):
                self._assert_invalid_finish_consumes_server(ciphertext)

    def test_server_finish_rejects_valid_oaep_with_wrong_key_length(self):
        ciphertext = rsa.oaep_encrypt(self.n, self.e, b"K" * 15, b"S" * 32)
        self._assert_invalid_finish_consumes_server(ciphertext)


if __name__ == "__main__":
    unittest.main()
