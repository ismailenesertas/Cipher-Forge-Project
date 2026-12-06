"""Modüler aritmetik için örnek, sınır ve karşılaştırma testleri."""

# Örnekler: Cipher Forge ana geliştirme talimatı, Aşama 1.
# Bağımsız doğrulama: https://docs.python.org/3/library/functions.html#pow
# EBOB: https://docs.python.org/3/library/math.html#math.gcd

import math
import secrets
import unittest

from crypto.number_theory import _extended_gcd, mod_inverse, mod_pow


class TestModPow(unittest.TestCase):
    def test_known_values(self):
        for base, exp, mod, expected in [
            (4, 13, 497, 445), (-3, 3, 7, 1), (-3, 2, 7, 2),
            (0, 5, 11, 0), (22, 1, 11, 0), (20, 1, 7, 6),
        ]:
            with self.subTest(base=base, exp=exp, mod=mod):
                self.assertEqual(mod_pow(base, exp, mod), expected)

    def test_zero_exponent_and_unit_modulus(self):
        for base in (-5, 0, 8):
            with self.subTest(base=base):
                self.assertEqual(mod_pow(base, 0, 7), 1)
                self.assertEqual(mod_pow(base, 0, 1), 0)
                self.assertEqual(mod_pow(base, 9, 1), 0)

    def test_large_integers(self):
        args = (-(1 << 4096) + 17, (1 << 1024) - 1, (1 << 2048) - 159)
        self.assertEqual(mod_pow(*args), pow(*args))

    def test_random_inputs(self):
        for _ in range(100):
            base = secrets.randbits(257) - (1 << 256)
            exp = secrets.randbits(64)
            mod = secrets.randbits(128) + 1
            with self.subTest(base=base, exp=exp, mod=mod):
                self.assertEqual(mod_pow(base, exp, mod), pow(base, exp, mod))

    def test_invalid_values(self):
        for args in [(2, -1, 7), (2, -1, 1), (2, 0, 0), (2, 3, -7)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                mod_pow(*args)


class TestExtendedGcd(unittest.TestCase):
    def test_bezout_identity_and_gcd(self):
        # Sıfır, eşit sayılar ve her iki girdinin tüm işaret birleşimleri.
        for a in range(-12, 13):
            for b in range(-12, 13):
                with self.subTest(a=a, b=b):
                    g, x, y = _extended_gcd(a, b)
                    self.assertEqual(g, math.gcd(a, b))
                    self.assertEqual(a * x + b * y, g)

    def test_large_common_factor(self):
        factor = (1 << 1024) + 1
        a, b = 17 * factor, -23 * factor
        g, x, y = _extended_gcd(a, b)
        self.assertEqual(g, factor)
        self.assertEqual(a * x + b * y, g)


class TestModInverse(unittest.TestCase):
    def test_known_values(self):
        for a, m, expected in [
            (17, 3120, 2753), (3, 11, 4), (-3, 11, 7),
            (25, 11, 4), (1, 2, 1), (-1, 10, 9),
        ]:
            with self.subTest(a=a, m=m):
                self.assertEqual(mod_inverse(a, m), expected)

    def test_large_integers(self):
        m = 1 << 2048
        a = (1 << 2047) - 17
        self.assertEqual(mod_inverse(a, m), pow(a, -1, m))

    def test_random_coprime_inputs(self):
        for _ in range(100):
            m = secrets.randbits(128) + 2
            a = secrets.randbelow(2 * m) - m
            while math.gcd(a, m) != 1:
                a = secrets.randbelow(2 * m) - m
            with self.subTest(a=a, m=m):
                inverse = mod_inverse(a, m)
                self.assertEqual(inverse, pow(a, -1, m))
                self.assertEqual((a * inverse) % m, 1)

    def test_no_inverse(self):
        for a, m in [(0, 7), (6, 9), (-6, 9), (11, 11)]:
            with self.subTest(a=a, m=m), self.assertRaises(ValueError):
                mod_inverse(a, m)

    def test_invalid_modulus(self):
        for m in (-5, 0, 1):
            with self.subTest(m=m), self.assertRaises(ValueError):
                mod_inverse(3, m)


class TestInputTypes(unittest.TestCase):
    def test_non_integer_arguments(self):
        for function, valid in [
            (mod_pow, (2, 3, 7)), (_extended_gcd, (3, 7)), (mod_inverse, (3, 7)),
        ]:
            for index in range(len(valid)):
                for invalid in (True, 2.0, "2", None):
                    args = list(valid)
                    args[index] = invalid
                    with self.subTest(function=function.__name__, args=args):
                        with self.assertRaises(TypeError):
                            function(*args)
