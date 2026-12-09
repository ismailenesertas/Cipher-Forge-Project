"""SHA-256 checks from FIPS 180-4, with hashlib used only as a test oracle."""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from crypto.sha256 import sha256  # noqa: E402


class Sha256Tests(unittest.TestCase):
    def test_fips_180_4_examples(self):
        vectors = (
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            (b"a" * 1_000_000,
             "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
        )
        for message, expected in vectors:
            with self.subTest(length=len(message)):
                self.assertEqual(sha256(message).hex(), expected)

    def test_block_boundaries_match_hashlib(self):
        for size in (0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1000):
            data = bytes(i % 251 for i in range(size))
            with self.subTest(size=size):
                self.assertEqual(sha256(data), hashlib.sha256(data).digest())

    def test_rejects_non_bytes(self):
        with self.assertRaises(TypeError):
            sha256("abc")


if __name__ == "__main__":
    unittest.main()
