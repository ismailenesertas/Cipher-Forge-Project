"""P-256 ECDH checks based on SEC 2 / NIST SP 800-186 curve parameters."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.kex import base  # noqa: E402
from crypto.kex import ecc  # noqa: E402


class EcdhP256Tests(unittest.TestCase):
    def test_generator_and_known_double(self):
        self.assertTrue(ecc.is_on_curve(ecc.G))
        self.assertEqual(ecc.scalar_mult(2), (
            0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978,
            0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1,
        ))

    def test_deterministic_key_generation_and_shared_secret(self):
        alice_private, alice_public = ecc.generate_keypair(2)
        bob_private, bob_public = ecc.generate_keypair(3)
        self.assertEqual(alice_private, 2)
        self.assertEqual(alice_public, ecc.scalar_mult(2, ecc.G))
        self.assertEqual(ecc.ecdh_shared(alice_private, bob_public),
                         ecc.ecdh_shared(bob_private, alice_public))
        self.assertEqual(ecc.shared_secret(1, ecc.G), ecc.GX.to_bytes(32, "big"))

    def test_sec1_round_trip_and_invalid_points(self):
        encoded = ecc.encode_point(ecc.G)
        self.assertEqual(len(encoded), 65)
        self.assertEqual(encoded[0], 4)
        self.assertEqual(ecc.decode_point(encoded), ecc.G)
        for bad in (b"", b"\x02" + encoded[1:], b"\x04" + b"\x00" * 64,
                    b"\x04" + ecc.P.to_bytes(32, "big") + ecc.GY.to_bytes(32, "big")):
            with self.subTest(point=bad[:3]):
                with self.assertRaises(ValueError):
                    ecc.decode_point(bad)
        with self.assertRaises(ValueError):
            ecc.ecdh_shared(1, ecc.INFINITY)
        with self.assertRaises(ValueError):
            ecc.generate_keypair(0)

    def test_key_exchange_contract(self):
        server = ecc.ECCKeyExchange()
        client = ecc.ECCKeyExchange()
        server_msg = server.server_start()
        client_msg, client_key = client.client_respond(server_msg)
        server_key = server.server_finish(client_msg)
        self.assertEqual(client_key, server_key)
        self.assertEqual(len(client_key), base.AES_KEY_LEN)
        self.assertIn("ECC", base.REGISTRY)
        with self.assertRaises(ValueError):
            server.server_finish(client_msg)
        with self.assertRaises(ValueError):
            client.client_respond(server_msg)


if __name__ == "__main__":
    unittest.main()
