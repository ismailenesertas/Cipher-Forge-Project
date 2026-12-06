"""Modüler aritmetik, Miller-Rabin testi ve olası asal üretimi."""

import secrets


_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41,
    43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


def mod_pow(base: int, exp: int, mod: int) -> int:
    """Tabanın negatif olmayan kuvvetinin pozitif modüle göre kalanını bulur."""
    if any(type(value) is not int for value in (base, exp, mod)):
        raise TypeError("Taban, üs ve modül tam sayı olmalıdır.")
    if exp < 0:
        raise ValueError("Üs negatif olamaz.")
    if mod <= 0:
        raise ValueError("Modül pozitif olmalıdır.")

    # Üs sıfırsa sonuç 1'in kalanıdır. Modül 1 ise bu kalan 0'dır.
    result = 1 % mod
    base %= mod
    while exp:
        # En düşük bit 1 ise bu bite karşılık gelen kuvveti çarpıma kat.
        if exp & 1:
            result = (result * base) % mod
        # Kare almak bir sonraki bitin kuvvetini verir: a, a², a⁴, ...
        base = (base * base) % mod
        exp >>= 1
    return result


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """a*x + b*y = g olacak şekilde (g, x, y) döndürür. g, EBOB'dur."""
    if type(a) is not int or type(b) is not int:
        raise TypeError("Öklid algoritmasının girdileri tam sayı olmalıdır.")

    # İlk iki kalan a = 1*a + 0*b ve b = 0*a + 1*b biçimindedir.
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        quotient, remainder = divmod(old_r, r)
        # Yeni kalan old_r - quotient*r olduğundan katsayılara da
        # aynı işlemi uygulayarak Bézout eşitliğini koruruz.
        old_r, r = r, remainder
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y

    # EBOB negatif olamaz. Eşitliği korumak için üç işareti birlikte çevir.
    if old_r < 0:
        return -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """m > 1 için a'nın [0, m) aralığındaki tersini bulur."""
    if type(a) is not int or type(m) is not int:
        raise TypeError("Sayı ve modül tam sayı olmalıdır.")
    if m <= 1:
        raise ValueError("Ters bulmak için modül 1'den büyük olmalıdır.")

    gcd, x, _ = _extended_gcd(a, m)
    if gcd != 1:
        raise ValueError("Sayı ve modül aralarında asal değil, modüler ters yok.")
    # a*x + m*y = 1 eşitliğinde m*y modül altında sıfır olur.
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Küçük bölenleri eler, ardından Miller-Rabin ile olası asallığı sınar."""
    if type(n) is not int or type(rounds) is not int:
        raise TypeError("Sayı ve tur sayısı tam sayı olmalıdır.")
    if rounds < 1:
        raise ValueError("Tur sayısı pozitif olmalıdır.")
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime

    # n - 1 = 2**s * d olacak şekilde tüm 2 çarpanlarını ayır. d tektir.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        base = 2 + secrets.randbelow(n - 3)  # 2 <= base <= n - 2
        x = mod_pow(base, d, n)
        if x == 1 or x == n - 1:
            continue

        # Her kare üssü ikiye katlar. Zincirde -1 (mod n) aranır.
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            # Döngü break olmadan bitti. Bu taban bileşikliğin tanığıdır.
            return False
    return True


def generate_prime(bits: int) -> int:
    """Üst iki biti ve son biti 1 olan, bits uzunluğunda olası asal üretir."""
    if type(bits) is not int:
        raise TypeError("Bit uzunluğu tam sayı olmalıdır.")
    if bits < 2:
        raise ValueError("Bit uzunluğu en az 2 olmalıdır.")

    # 2 ve 3 bitte maske tek başına sırasıyla 3 ve 7'yi belirler.
    mask = (3 << (bits - 2)) | 1
    while True:
        candidate = secrets.randbits(bits) | mask
        if is_probable_prime(candidate):
            return candidate
