"""RSA-2048 üretimi ve iç tam sayı işlemi için testler."""

import unittest
from math import gcd
from time import perf_counter
from unittest.mock import patch

from crypto.kex.rsa import _rsa_transform, generate_keypair


class RSAKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        start = perf_counter()
        cls.key = generate_keypair()
        cls.elapsed = perf_counter() - start

    def test_prime_sizes_and_product(self):
        key = self.key
        self.assertNotEqual(key.p, key.q)
        for prime in (key.p, key.q):
            self.assertEqual(prime.bit_length(), 1024)
            self.assertEqual(prime >> 1022, 3)
            self.assertEqual(prime & 1, 1)
        self.assertEqual(key.n, key.p * key.q)
        self.assertEqual(key.n.bit_length(), 2048)

    def test_exponents(self):
        key = self.key
        phi = (key.p - 1) * (key.q - 1)
        self.assertEqual(key.e, 65537)
        self.assertEqual(gcd(key.e, phi), 1)
        self.assertEqual((key.e * key.d) % phi, 1)

    def test_retry_invalid_pairs(self):
        p, q = self.key.p, self.key.q
        # Bu test çifti, e ile phi arasında ortak çarpan oluşturur.
        incompatible = p - (p - 1) % 65537
        with patch("crypto.kex.rsa.generate_prime",
                   side_effect=[p, p, 3, 5, incompatible, q, p, q]) as draw:
            self.assertEqual(generate_keypair(), self.key)
            self.assertEqual(draw.call_count, 8)
            self.assertTrue(all(call.args == (1024,) for call in draw.call_args_list))

    def test_round_trip_and_reference(self):
        key = self.key
        for message in (0, 1, 42, key.p, key.n - 1):
            cipher = _rsa_transform(key.n, key.e, message)
            self.assertEqual(cipher, pow(message, key.e, key.n))
            recovered = _rsa_transform(key.n, key.d, cipher)
            self.assertEqual(recovered, pow(cipher, key.d, key.n))
            self.assertEqual(recovered, message)

    def test_key_generation_time(self):
        print(f"\nRSA-2048 anahtar üretimi: {self.elapsed:.3f} sn")
        self.assertLess(self.elapsed, 10.0)


class RSAArithmeticTests(unittest.TestCase):
    def test_small_example(self):
        # p=61 ve q=53 için klasik küçük RSA örneği.
        self.assertEqual(_rsa_transform(3233, 17, 65), 2790)
        self.assertEqual(_rsa_transform(3233, 2753, 2790), 65)

    def test_invalid_representatives(self):
        for value in (-1, 3233, 3234):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _rsa_transform(3233, 17, value)

    def test_invalid_parameters(self):
        for n, exponent in ((-1, 3), (0, 3), (1, 3), (7, 0), (7, -1)):
            with self.subTest(n=n, exponent=exponent), self.assertRaises(ValueError):
                _rsa_transform(n, exponent, 0)

    def test_invalid_types(self):
        for pos in range(3):
            for invalid in (True, 1.0, "1", None):
                args = [3233, 17, 65]
                args[pos] = invalid
                with self.subTest(pos=pos, invalid=invalid), self.assertRaises(TypeError):
                    _rsa_transform(*args)
