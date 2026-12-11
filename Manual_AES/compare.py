"""Compare our AES-CBC output with PyCryptodome (comparison only)."""

import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from Crypto import __version__ as cryptodome_version  # noqa: E402
from Crypto.Cipher import AES  # noqa: E402

from crypto.aes import cbc_decrypt, cbc_encrypt, pkcs7_pad  # noqa: E402


def main():
    key = bytes(range(16))
    iv = bytes(range(16, 32))
    plaintext = b"Cipher Forge manual AES comparison."
    padded = pkcs7_pad(plaintext)

    manual_ciphertext = cbc_encrypt(key, iv, plaintext)
    reference_ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    print(f"PyCryptodome version: {cryptodome_version}")
    print(f"Manual AES matches PyCryptodome: {manual_ciphertext == reference_ciphertext}")
    print(f"Manual AES decrypts correctly: {cbc_decrypt(key, iv, manual_ciphertext) == plaintext}")
    if manual_ciphertext != reference_ciphertext:
        raise SystemExit("AES-CBC comparison failed")


if __name__ == "__main__":
    main()
