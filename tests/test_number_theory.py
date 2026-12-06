"""Sayı teorisi için örnek, sınır ve karşılaştırma testleri."""

# Örnekler: Cipher Forge ana geliştirme talimatı, Aşama 1 ve 2.
# Miller-Rabin: Handbook of Applied Cryptography, algoritma 4.24.
# Bağımsız doğrulama: https://docs.python.org/3/library/functions.html#pow
# EBOB: https://docs.python.org/3/library/math.html#math.gcd

import math
import secrets
import unittest
from unittest.mock import patch

from crypto.number_theory import (
    _extended_gcd,
    generate_prime,
    is_probable_prime,
    mod_inverse,
    mod_pow,
)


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


class TestMillerRabin(unittest.TestCase):
    def test_known_primes(self):
        for n in (2, 3, 5, 97, 101, 65537, (1 << 127) - 1):
            with self.subTest(n=n):
                self.assertTrue(is_probable_prime(n))

    def test_small_divisors_and_carmichael_numbers(self):
        with patch("crypto.number_theory.secrets.randbelow") as draw:
            for n in (-11, -2, 0, 1, 4, 100, 49, 561, 41041, 825265):
                with self.subTest(n=n):
                    self.assertFalse(is_probable_prime(n))
            draw.assert_not_called()

    def test_default_rounds_and_squaring(self):
        # 257 - 1 = 2**8. Taban 2 için ilk kalan 2, üçüncü kare 256'dır.
        with patch("crypto.number_theory.secrets.randbelow", return_value=0) as draw:
            with patch("crypto.number_theory.mod_pow", wraps=mod_pow) as power:
                self.assertTrue(is_probable_prime(257))
                self.assertEqual(power.call_count, 40)
                power.assert_called_with(2, 1, 257)
            self.assertEqual(draw.call_count, 40)
            draw.assert_called_with(254)

    def test_later_witness_detects_composite(self):
        # 1373653 = 829 * 1657. Taban 2 ilk turu geçirir, taban 5 eler.
        with patch("crypto.number_theory.secrets.randbelow", side_effect=[0, 3]) as draw:
            self.assertFalse(is_probable_prime(1373653, rounds=3))
            self.assertEqual(draw.call_count, 2)

    def test_custom_rounds_and_upper_base(self):
        with patch("crypto.number_theory.secrets.randbelow", return_value=99) as draw:
            self.assertTrue(is_probable_prime(103, rounds=3))
            self.assertEqual(draw.call_count, 3)
            draw.assert_called_with(100)

    def test_invalid_rounds(self):
        for rounds in (0, -1):
            with self.subTest(rounds=rounds), self.assertRaises(ValueError):
                is_probable_prime(2, rounds)

    def test_invalid_types(self):
        for invalid in (True, 3.0, "3", None):
            with self.subTest(value=invalid):
                with self.assertRaises(TypeError):
                    is_probable_prime(invalid)
                with self.assertRaises(TypeError):
                    is_probable_prime(2, invalid)


class TestGeneratePrime(unittest.TestCase):
    def assert_bit_pattern(self, n, bits):
        self.assertEqual(n.bit_length(), bits)
        self.assertEqual(n >> (bits - 2), 3)
        self.assertEqual(n & 1, 1)

    def test_small_sizes_by_trial_division(self):
        for bits in range(2, 17):
            with self.subTest(bits=bits):
                n = generate_prime(bits)
                self.assert_bit_pattern(n, bits)
                for divisor in range(2, math.isqrt(n) + 1):
                    self.assertNotEqual(n % divisor, 0)

    def test_retry_after_composite(self):
        # Dört bitte 15 elenir. Sonraki çekiliş 0 olsa da maske 13 üretir.
        with patch("crypto.number_theory.secrets.randbits", side_effect=[15, 0]) as draw:
            self.assertEqual(generate_prime(4), 13)
            self.assertEqual(draw.call_count, 2)

    def test_1024_bits(self):
        n = generate_prime(1024)
        self.assert_bit_pattern(n, 1024)

        # Bağımsız kontrol: her üssü doğrudan yerleşik pow ile hesapla.
        # Üretimdeki mod_pow ve kare alma döngüsü burada kullanılmaz.
        exponents = []
        exponent = n - 1
        while exponent % 2 == 0:
            exponent //= 2
            exponents.append(exponent)
        for _ in range(40):
            base = secrets.randbelow(n - 3) + 2
            if pow(base, exponents[-1], n) != 1:
                self.assertTrue(any(pow(base, e, n) == n - 1 for e in exponents))

    def test_invalid_sizes(self):
        for bits in (-1, 0, 1):
            with self.subTest(bits=bits), self.assertRaises(ValueError):
                generate_prime(bits)

    def test_invalid_types(self):
        for bits in (True, 4.0, "4", None):
            with self.subTest(bits=bits), self.assertRaises(TypeError):
                generate_prime(bits)
