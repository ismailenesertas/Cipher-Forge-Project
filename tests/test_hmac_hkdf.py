"""HMAC RFC 4231 and HKDF RFC 5869 test vectors; stdlib is test oracle only."""

import hashlib
import hmac as stdlib_hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.hmac import hmac_sha256, verify_hmac_sha256  # noqa: E402
from crypto.hkdf import hkdf, hkdf_expand, hkdf_extract  # noqa: E402


class HmacSha256Tests(unittest.TestCase):
    def test_rfc_4231_cases_1_to_7(self):
        cases = (
            (bytes.fromhex("0b" * 20), b"Hi There",
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32),
            (b"Jefe", b"what do ya want for nothing?",
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32),
            (bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50),
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32),
            (bytes(range(1, 26)), bytes.fromhex("cd" * 50),
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32),
            (bytes.fromhex("0c" * 20), b"Test With Truncation",
             "a3b6167473100ee06e0c796c2955552b", 16),
            (bytes.fromhex("aa" * 131), b"Test Using Larger Than Block-Size Key - Hash Key First",
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32),
            (bytes.fromhex("aa" * 131),
             b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32),
        )
        for index, (key, msg, expected, length) in enumerate(cases, 1):
            with self.subTest(rfc4231_case=index):
                actual = hmac_sha256(key, msg)
                self.assertEqual(actual[:length].hex(), expected)
                self.assertEqual(actual, stdlib_hmac.new(key, msg, hashlib.sha256).digest())

    def test_verify_uses_expected_digest(self):
        mac = hmac_sha256(b"key", b"message")
        self.assertTrue(verify_hmac_sha256(b"key", b"message", mac))
        self.assertFalse(verify_hmac_sha256(b"key", b"message", b"x" * 32))


class HkdfTests(unittest.TestCase):
    def test_rfc_5869_sha256_cases_1_to_3(self):
        vectors = (
            (bytes.fromhex("0b" * 22), bytes.fromhex("000102030405060708090a0b0c"),
             bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42,
             "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
             "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            (bytes(range(0x00, 0x50)), bytes(range(0x60, 0xb0)), bytes(range(0xb0, 0x100)), 82,
             "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
             "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
            (bytes.fromhex("0b" * 22), b"", b"", 42,
             "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
             "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
        )
        for index, (ikm, salt, info, length, expected_prk, expected_okm) in enumerate(vectors, 1):
            with self.subTest(rfc5869_case=index):
                prk = hkdf_extract(salt, ikm)
                self.assertEqual(prk.hex(), expected_prk)
                self.assertEqual(hkdf_expand(prk, info, length).hex(), expected_okm)
                self.assertEqual(hkdf(ikm, salt, info, length).hex(), expected_okm)

    def test_expand_length_limits(self):
        prk = b"p" * 32
        self.assertEqual(hkdf_expand(prk, b"", 0), b"")
        with self.assertRaises(ValueError):
            hkdf_expand(prk, b"", 8161)


if __name__ == "__main__":
    unittest.main()
