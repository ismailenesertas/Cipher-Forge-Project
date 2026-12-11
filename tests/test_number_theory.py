"""Number-theory tests; Python pow is used only as an oracle."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.number_theory import generate_prime, is_probable_prime, mod_inverse, mod_pow  # noqa: E402


class NumberTheoryTests(unittest.TestCase):
    def test_mod_pow_matches_oracle(self):
        for index in range(100):
            base_value = (index - 50) * 98765432101234567
            exponent = (index * 37) % 500
            modulus = 1 + (index + 1) * 9876543211
            self.assertEqual(mod_pow(base_value, exponent, modulus), pow(base_value, exponent, modulus))

    def test_mod_inverse_matches_oracle(self):
        for a, modulus in ((3, 11), (17, 3120), (1234567, 10000019), (-3, 11)):
            self.assertEqual(mod_inverse(a, modulus), pow(a, -1, modulus))
        with self.assertRaises(ValueError):
            mod_inverse(6, 15)

    def test_miller_rabin_known_primes_and_carmichael_numbers(self):
        for value in (2, 3, 97, 65537, 104729):
            self.assertTrue(is_probable_prime(value), value)
        for value in (-1, 0, 1, 4, 561, 41041, 825265):
            self.assertFalse(is_probable_prime(value), value)

    def test_generate_prime_sets_top_two_bits(self):
        prime = generate_prime(32)
        self.assertEqual(prime.bit_length(), 32)
        self.assertTrue(prime & (1 << 30))
        self.assertTrue(prime & 1)
        self.assertTrue(is_probable_prime(prime))


if __name__ == "__main__":
    unittest.main()
