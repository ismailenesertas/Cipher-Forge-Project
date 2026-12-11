"""Small, manually implemented number-theory helpers for RSA and DH."""

import secrets

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


def mod_pow(base: int, exp: int, mod: int) -> int:
    if any(not isinstance(v, int) or isinstance(v, bool) for v in (base, exp, mod)):
        raise TypeError("base, exp, and mod must be integers")
    if exp < 0 or mod <= 0:
        raise ValueError("exp must be non-negative and mod must be positive")
    result = 1 % mod
    base %= mod
    while exp:
        if exp & 1:
            result = result * base % mod
        base = base * base % mod
        exp >>= 1
    return result


def mod_inverse(a: int, m: int) -> int:
    if any(not isinstance(v, int) or isinstance(v, bool) for v in (a, m)):
        raise TypeError("a and m must be integers")
    if m <= 1:
        raise ValueError("modulus must be greater than one")
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("modular inverse does not exist")
    return old_s % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if not isinstance(n, int) or isinstance(n, bool):
        raise TypeError("n must be an integer")
    if not isinstance(rounds, int) or isinstance(rounds, bool) or rounds < 1:
        raise ValueError("rounds must be a positive integer")
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    if not isinstance(bits, int) or isinstance(bits, bool) or bits < 2:
        raise ValueError("bits must be an integer of at least 2")
    while True:
        candidate = (1 << (bits - 1)) | (1 << (bits - 2)) | secrets.randbits(bits - 2) | 1
        if is_probable_prime(candidate):
            return candidate
