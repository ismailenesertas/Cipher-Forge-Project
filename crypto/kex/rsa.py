"""RSA-2048 anahtar üretimi ve OAEP katmanında kullanılacak iç işlem."""

from dataclasses import dataclass
from math import gcd

from crypto.number_theory import generate_prime, mod_inverse, mod_pow


@dataclass(frozen=True, repr=False)
class RSAKeyPair:
    """Bir anahtar çiftinin bileşenleri. Özel değerler repr çıktısına girmez."""

    n: int
    e: int
    d: int
    p: int
    q: int


def generate_keypair() -> RSAKeyPair:
    """Farklı iki 1024 bit olası asaldan RSA-2048 anahtar çifti üretir."""
    e = 65537
    while True:
        # generate_prime iki üst biti ve en alt biti 1 olan adaylar üretir.
        p = generate_prime(1024)
        q = generate_prime(1024)
        n = p * q
        if p == q or n.bit_length() != 2048:
            continue

        # Özel üs ancak e ile phi aralarında asal olduğunda vardır.
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            return RSAKeyPair(n=n, e=e, d=mod_inverse(e, phi), p=p, q=q)


def _rsa_transform(n: int, exponent: int, representative: int) -> int:
    """Açık veya özel üs ile yalnızca iç RSA tam sayı işlemini uygular."""
    if any(type(value) is not int for value in (n, exponent, representative)):
        raise TypeError("RSA bileşenleri ve temsilci tam sayı olmalıdır.")
    if n <= 1 or exponent <= 0:
        raise ValueError("Modül 1'den büyük ve üs pozitif olmalıdır.")
    if not 0 <= representative < n:
        raise ValueError("Temsilci [0, n) aralığında olmalıdır.")
    return mod_pow(representative, exponent, n)
