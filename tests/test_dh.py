"""Diffie-Hellman tests for RFC 3526 group 14."""

import hmac
import os
import sys
import unittest
from unittest.mock import call, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.kex import base  # noqa: E402
from crypto.kex import dh  # noqa: E402
from crypto.number_theory import is_probable_prime  # noqa: E402


class IntSubclass(int):
    pass


class DhTests(unittest.TestCase):
    def test_rfc3526_group_14_parameters(self):
        # RFC 3526 Section 3: https://www.rfc-editor.org/rfc/rfc3526.html#section-3
        reference_hex = """
            FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
            29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
            EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
            E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
            EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
            C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
            83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
            670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
            E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
            DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
            15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
        """
        reference_hex = "".join(reference_hex.split())
        self.assertEqual(len(reference_hex), 512)
        self.assertEqual(f"{dh.P:X}", reference_hex)
        self.assertEqual(dh.P.to_bytes(256, "big"), bytes.fromhex(reference_hex))
        self.assertEqual(dh.P.bit_length(), 2048)
        self.assertEqual(dh.P_BYTES, 256)
        self.assertEqual(dh.G, 2)
        q = (dh.P - 1) // 2
        self.assertEqual(dh.P, 2 * q + 1)
        self.assertTrue(is_probable_prime(dh.P, rounds=5))
        self.assertTrue(is_probable_prime(q, rounds=5))

    def test_public_matches_pow_for_valid_private_exponents(self):
        for private in (2**255, 2**255 + 19, 2**256 - 1):
            with self.subTest(private=private):
                public = dh.dh_public(private)
                self.assertEqual(public, pow(dh.G, private, dh.P))
                self.assertEqual(dh.dh_public(private), public)
                self.assertLessEqual(2, public)
                self.assertLessEqual(public, dh.P - 2)

    def test_rejects_private_exponents_outside_256_bit_range(self):
        for private in (-1, 0, 1, 2**255 - 1, 2**256, 2**256 + 1):
            with self.subTest(private=private), patch.object(dh, "mod_pow") as mod_pow:
                with self.assertRaises(ValueError):
                    dh.dh_public(private)
                with self.assertRaises(ValueError):
                    dh.dh_shared(private, 2)
                mod_pow.assert_not_called()

    def test_rejects_invalid_private_exponent_types(self):
        for private in (True, False, 2.0, "2", None, b"2", IntSubclass(2**255)):
            with self.subTest(private=private), patch.object(dh, "mod_pow") as mod_pow:
                with self.assertRaises(TypeError):
                    dh.dh_public(private)
                with self.assertRaises(ValueError):
                    dh.dh_shared(private, 2)
                mod_pow.assert_not_called()

    def test_public_and_shared_secret(self):
        alice_private = 2**255 + 19
        bob_private = 2**255 + 41
        alice_public = dh.dh_public(alice_private)
        bob_public = dh.dh_public(bob_private)
        self.assertEqual(dh.dh_shared(alice_private, bob_public),
                         dh.dh_shared(bob_private, alice_public))
        self.assertEqual(len(dh.dh_shared(alice_private, bob_public)), 256)

    def test_shared_secret_matches_big_endian_pow_reference(self):
        cases = (
            (2**255, 2**256 - 1, False),
            (2**255 + 19, 2**255 + 1309, True),
        )
        for alice_private, bob_private, has_leading_zero in cases:
            with self.subTest(leading_zero=has_leading_zero):
                alice_public = dh.dh_public(alice_private)
                bob_public = dh.dh_public(bob_private)
                reference = pow(bob_public, alice_private, dh.P).to_bytes(256, "big")
                self.assertEqual(reference, pow(alice_public, bob_private, dh.P).to_bytes(256, "big"))
                if has_leading_zero:
                    self.assertEqual(reference[0], 0)
                alice_shared = dh.dh_shared(alice_private, bob_public)
                bob_shared = dh.dh_shared(bob_private, alice_public)
                self.assertEqual(alice_shared, bob_shared)
                for shared in (alice_shared, bob_shared):
                    self.assertIsInstance(shared, bytes)
                    self.assertEqual(len(shared), 256)
                    self.assertEqual(shared, reference)
                    if has_leading_zero:
                        self.assertEqual(shared[0], 0)

    def test_rejects_degenerate_shared_values(self):
        for shared_value in (0, 1):
            with self.subTest(shared_value=shared_value), patch.object(
                dh, "mod_pow", return_value=shared_value
            ):
                with self.assertRaisesRegex(ValueError, "invalid DH shared value"):
                    dh.dh_shared(2**255, 2)

    def test_key_exchange_contract(self):
        self.assertIs(base.REGISTRY["DH"], dh.DHKeyExchange)
        server, client = base.create("DH"), base.create("DH")
        self.assertIsNot(server, client)
        self.assertIsInstance(server, dh.DHKeyExchange)
        self.assertIsInstance(client, dh.DHKeyExchange)
        limit = 2**255
        with patch.object(dh.secrets, "randbelow", side_effect=[19, 1309]) as randbelow:
            with patch.object(dh, "hkdf", wraps=dh.hkdf) as hkdf:
                server_msg = server.server_start()
                client_msg, client_key = client.client_respond(server_msg)
                server_key = server.server_finish(client_msg)

        for message, private in ((server_msg, limit + 19), (client_msg, limit + 1309)):
            self.assertIsInstance(message, bytes)
            self.assertEqual(len(message), 256)
            self.assertEqual(int.from_bytes(message, "big"), pow(dh.G, private, dh.P))
        self.assertEqual(len(server_msg) + len(client_msg), 512)
        self.assertEqual(server_key, client_key)
        self.assertEqual(len(client_key), base.AES_KEY_LEN)
        self.assertEqual(len(client_key), 16)
        self.assertIsInstance(client_key, bytes)

        shared = pow(int.from_bytes(client_msg, "big"), limit + 19, dh.P).to_bytes(256, "big")
        self.assertEqual(shared[0], 0)
        info = b"cipherforge-kex-dh"
        hkdf.assert_has_calls([call(shared, b"", info, 16)] * 2)
        self.assertEqual(hkdf.call_count, 2)
        prk = hmac.digest(bytes(32), shared, "sha256")
        self.assertEqual(client_key, hmac.digest(prk, info + b"\x01", "sha256")[:16])
        self.assertEqual(randbelow.call_args_list, [call(limit)] * 2)
        self._assert_server_consumed(server, client_msg)

    def _assert_server_consumed(self, server, client_msg):
        self.assertIsNone(server._private)
        with self.assertRaisesRegex(ValueError, "server_start must be called"):
            server.server_finish(client_msg)
        with patch.object(dh.secrets, "randbelow") as randbelow:
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            randbelow.assert_not_called()

    def test_private_exponent_boundaries_across_independent_sessions(self):
        limit = 2**255
        with patch.object(dh.secrets, "randbelow", side_effect=[0, limit - 1, limit - 1, 0]) as rng:
            for server_offset, client_offset in ((0, limit - 1), (limit - 1, 0)):
                with self.subTest(server_uses_lower_bound=server_offset == 0):
                    server, client = base.create("DH"), base.create("DH")
                    offer = server.server_start()
                    reply, key = client.client_respond(offer)
                    self.assertEqual(offer, pow(dh.G, limit + server_offset, dh.P).to_bytes(256, "big"))
                    self.assertEqual(reply, pow(dh.G, limit + client_offset, dh.P).to_bytes(256, "big"))
                    self.assertEqual(server.server_finish(reply), key)
        self.assertEqual(rng.call_args_list, [call(limit)] * 4)

    def test_server_finish_requires_start(self):
        with self.assertRaisesRegex(ValueError, "server_start must be called"):
            dh.DHKeyExchange().server_finish(bytes(256))

    def test_pending_server_rejects_second_start_before_randomness(self):
        server = dh.DHKeyExchange()
        with patch.object(dh.secrets, "randbelow", return_value=0) as rng:
            server.server_start()
            with self.assertRaisesRegex(ValueError, "single-use"):
                server.server_start()
            rng.assert_called_once_with(2**255)

    def test_failed_server_start_leaves_instance_available(self):
        server = dh.DHKeyExchange()
        with patch.object(dh, "_encode_public", side_effect=ValueError("encoding failed")):
            with self.assertRaisesRegex(ValueError, "encoding failed"):
                server.server_start()
        self.assertIsNone(server._private)
        self.assertFalse(server._server_started)
        offer = server.server_start()
        reply, key = dh.DHKeyExchange().client_respond(offer)
        self.assertTrue(server.server_finish(reply) == key)

    def test_invalid_messages_fail_before_crypto_and_consume_active_server(self):
        invalid_messages = [
            ("non-bytes", bytearray(256)), ("none", None), ("empty", b""),
            ("short", bytes(255)), ("long", bytes(257)),
        ]
        invalid_messages.extend(
            (name, value.to_bytes(256, "big"))
            for name, value in (("zero", 0), ("one", 1), ("P-1", dh.P - 1), ("P", dh.P),
                                ("P+1", dh.P + 1), ("maximum", 2**2048 - 1))
        )
        for name, message in invalid_messages:
            with self.subTest(message=name):
                server, client = dh.DHKeyExchange(), dh.DHKeyExchange()
                server.server_start()
                with (
                    patch.object(dh.secrets, "randbelow") as rng,
                    patch.object(dh, "mod_pow") as mod_pow,
                    patch.object(dh, "hkdf") as hkdf,
                ):
                    with self.assertRaises(ValueError):
                        client.client_respond(message)
                    with self.assertRaises(ValueError):
                        server.server_finish(message)
                    rng.assert_not_called()
                    mod_pow.assert_not_called()
                    hkdf.assert_not_called()
                self._assert_server_consumed(server, message)

    def test_public_message_boundaries_are_accepted_in_both_roles(self):
        for name, value in (("lower", 2), ("upper", dh.P - 2)):
            with self.subTest(boundary=name):
                message = value.to_bytes(256, "big")
                server, client = dh.DHKeyExchange(), dh.DHKeyExchange()
                server.server_start()
                reply, client_key = client.client_respond(message)
                self.assertEqual(len(reply), 256)
                self.assertEqual(len(client_key), 16)
                self.assertEqual(len(server.server_finish(message)), 16)

    def test_shared_secret_and_hkdf_errors_consume_active_server(self):
        for operation in ("dh_shared", "hkdf"):
            with self.subTest(operation=operation):
                server = dh.DHKeyExchange()
                server.server_start()
                peer_message = (2).to_bytes(256, "big")

                def fail_after_reference_cleanup(*args):
                    self.assertIsNone(server._private)
                    raise ValueError("injected failure")

                with patch.object(dh, operation, side_effect=fail_after_reference_cleanup) as fail:
                    with self.assertRaisesRegex(ValueError, "injected failure"):
                        server.server_finish(peer_message)
                    fail.assert_called_once()
                self._assert_server_consumed(server, peer_message)

    def test_client_retry_and_cross_role_usage(self):
        server, client = dh.DHKeyExchange(), dh.DHKeyExchange()
        offer = server.server_start()
        with self.assertRaises(ValueError):
            client.client_respond(b"")
        reply, key = client.client_respond(offer)
        with self.assertRaisesRegex(ValueError, "single-use"):
            client.client_respond(offer)
        self.assertEqual(len(server.client_respond(offer)[0]), 256)
        self.assertEqual(len(client.server_start()), 256)
        self.assertTrue(server.server_finish(reply) == key)

    def test_accepts_public_value_boundaries(self):
        for value in (2, dh.P - 2):
            with self.subTest(value=value):
                self.assertEqual(dh.validate_public(value), value)

    def test_rejects_invalid_public_values(self):
        invalid_values = (
            -1, 0, 1, dh.P - 1, dh.P, dh.P + 1, 2 * dh.P,
            True, False, 2.0, "2", None, b"2", IntSubclass(2),
        )
        for value in invalid_values:
            with self.subTest(value=value), patch.object(dh, "mod_pow") as mod_pow:
                with self.assertRaises(ValueError):
                    dh.validate_public(value)
                with self.assertRaises(ValueError):
                    dh.dh_shared(2**255, value)
                mod_pow.assert_not_called()
        with self.assertRaises(ValueError):
            dh._decode_public(b"\x00")


if __name__ == "__main__":
    unittest.main()
