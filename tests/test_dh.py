"""Diffie-Hellman tests for RFC 3526 group 14."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.kex import base  # noqa: E402
from crypto.kex import dh  # noqa: E402
from crypto.number_theory import is_probable_prime  # noqa: E402


class DhTests(unittest.TestCase):
    def test_rfc3526_group_14_parameters(self):
        self.assertEqual(dh.P.bit_length(), 2048)
        self.assertTrue(is_probable_prime(dh.P, rounds=5))
        self.assertTrue(is_probable_prime((dh.P - 1) // 2, rounds=5))

    def test_public_and_shared_secret(self):
        alice_private = 2**255 + 19
        bob_private = 2**255 + 41
        alice_public = dh.dh_public(alice_private)
        bob_public = dh.dh_public(bob_private)
        self.assertEqual(dh.dh_shared(alice_private, bob_public),
                         dh.dh_shared(bob_private, alice_public))
        self.assertEqual(len(dh.dh_shared(alice_private, bob_public)), 256)

    def test_key_exchange_contract(self):
        server = dh.DHKeyExchange()
        client = dh.DHKeyExchange()
        server_msg = server.server_start()
        client_msg, client_key = client.client_respond(server_msg)
        self.assertEqual(server.server_finish(client_msg), client_key)
        self.assertEqual(len(client_key), base.AES_KEY_LEN)

    def test_rejects_invalid_public_values(self):
        for value in (0, 1, dh.P - 1, dh.P):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    dh.validate_public(value)
        with self.assertRaises(ValueError):
            dh._decode_public(b"\x00")


if __name__ == "__main__":
    unittest.main()
