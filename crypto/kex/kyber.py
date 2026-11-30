"""ML-KEM-768 (FIPS 203, Kyber) – sıfırdan yazılmıştır.

ML-KEM bir "anahtar kapsülleme" (KEM) yöntemidir:
  1. Sunucu (ek, dk) anahtar çiftini üretir ve kapsülleme anahtarı ek'i gönderir.
  2. İstemci ek ile rastgele bir ortak sır K üretir ve onu şifreli metin c içine "kapsüller".
  3. Sunucu dk ile c'yi açar ve aynı K'yı elde eder.

Güvenliği "Module-LWE" problemine dayanır: Z_q[X]/(X^256 + 1) halkasındaki
polinomlardan oluşan bir matris A, gizli küçük vektör s ve küçük gürültü e için
t = A·s + e verildiğinde s'yi bulmak zordur (kuantum bilgisayarlar için de).

Parametreler (ML-KEM-768): n = 256, q = 3329, k = 3, η1 = η2 = 2, du = 10, dv = 4.
Hash fonksiyonları crypto/sha3.py'den gelir:
  G = SHA3-512, H = SHA3-256, J = SHAKE256(·, 32), PRF = SHAKE256, XOF = SHAKE128.

Algoritma numaraları FIPS 203'teki (Ağustos 2024) numaralardır.
"""

import secrets

from . import base
from ..sha3 import Shake128, sha3_256, sha3_512, shake256

N = 256
Q = 3329
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_LEN = 384 * K + 32                    # 1184 bayt: kapsülleme anahtarı
DK_LEN = 768 * K + 96                    # 2400 bayt: kapsül açma anahtarı
CT_LEN = 32 * (DU * K + DV)              # 1088 bayt: şifreli metin
SHARED_LEN = 32                          # ortak sır K


# ---- sabitler -----------------------------------------------------------------

def _bitrev7(i):
    """7 bitlik sayının bitlerini ters çevirir (NTT'deki sıralama için)."""
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


def _mod_pow(base_, exp, mod):
    """Square-and-multiply ile modüler üs alma (sabit tabloları üretmek için)."""
    result = 1
    base_ %= mod
    while exp:
        if exp & 1:
            result = result * base_ % mod
        base_ = base_ * base_ % mod
        exp >>= 1
    return result


# 17, Z_q'da 256. dereceden ilkel birim köküdür (17^128 ≡ −1 mod q).
ZETAS = [_mod_pow(17, _bitrev7(i), Q) for i in range(128)]               # NTT için
GAMMAS = [_mod_pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]      # taban çarpımı için
N_INV = 3303                                                             # 128^-1 mod q


# ---- hash fonksiyonları ---------------------------------------------------------

def _G(data):
    out = sha3_512(data)
    return out[:32], out[32:]


def _H(data):
    return sha3_256(data)


def _J(data):
    return shake256(data, 32)


def _prf(eta, seed, nonce):
    return shake256(seed + bytes([nonce]), 64 * eta)


# ---- kodlama ve sıkıştırma (Alg. 4, 5 ve §4.2.1) -------------------------------

def _byte_encode(poly, d):
    """Her katsayıyı d bit olarak, düşük bitten başlayarak art arda dizer (32·d bayt)."""
    acc = 0
    for i, coeff in enumerate(poly):
        acc |= coeff << (d * i)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(data, d):
    """_byte_encode'un tersi. d = 12 için katsayılar mod q indirgenir (FIPS 203, Alg. 6)."""
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    modulus = Q if d == 12 else 1 << d
    return [((acc >> (d * i)) & mask) % modulus for i in range(N)]


def _compress(poly, d):
    """x -> round(2^d / q · x) mod 2^d. q tek olduğu için tam yarı durumu oluşmaz."""
    return [(((x << d) + Q // 2) // Q) & ((1 << d) - 1) for x in poly]


def _decompress(poly, d):
    """y -> round(q / 2^d · y)."""
    return [(y * Q + (1 << (d - 1))) >> d for y in poly]


def _encode_vector(vec, d):
    return b"".join(_byte_encode(p, d) for p in vec)


def _decode_vector(data, d):
    size = 32 * d
    return [_byte_decode(data[i * size:(i + 1) * size], d) for i in range(len(data) // size)]


# ---- örnekleme (Alg. 7, 8) ------------------------------------------------------

def _sample_ntt(seed):
    """SHAKE128 çıktısından reddetme yöntemiyle NTT alanında düzgün dağılımlı polinom üretir."""
    xof = Shake128(seed)
    coeffs = []
    while len(coeffs) < N:
        buf = xof.squeeze(168)
        for i in range(0, 168, 3):
            d1 = buf[i] | ((buf[i + 1] & 0x0F) << 8)
            d2 = (buf[i + 1] >> 4) | (buf[i + 2] << 4)
            if d1 < Q:
                coeffs.append(d1)
            if d2 < Q and len(coeffs) < N:
                coeffs.append(d2)
            if len(coeffs) == N:
                break
    return coeffs


def _sample_cbd(data, eta):
    """Merkezi binom dağılımı: η bitin toplamı eksi η bitin toplamı, değer aralığı [−η, η]."""
    bits = int.from_bytes(data, "little")
    poly = []
    for i in range(N):
        chunk = bits >> (2 * eta * i)
        x = sum((chunk >> j) & 1 for j in range(eta))
        y = sum((chunk >> (eta + j)) & 1 for j in range(eta))
        poly.append((x - y) % Q)
    return poly


def _gen_matrix(rho):
    """Â[i][j] = SampleNTT(ρ ‖ j ‖ i)."""
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


# ---- NTT (Alg. 9, 10, 11, 12) ---------------------------------------------------

def _ntt(poly):
    f = list(poly)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _ntt_inv(poly):
    f = list(poly)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * N_INV % Q for x in f]


def _multiply_ntts(f, g):
    """NTT alanında çarpım: 128 adet derece-1 polinomun X^2 − γ modunda çarpımı."""
    h = [0] * N
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def _dot(row, vec):
    """NTT alanında iç çarpım: Σ row[j] ∘ vec[j]."""
    acc = [0] * N
    for a, b in zip(row, vec):
        acc = _add(acc, _multiply_ntts(a, b))
    return acc


# ---- K-PKE: altta yatan açık anahtarlı şifreleme (Alg. 13, 14, 15) -------------

def _kpke_keygen(d):
    rho, sigma = _G(d + bytes([K]))
    a_hat = _gen_matrix(rho)
    nonce = 0
    s = []
    for _ in range(K):
        s.append(_sample_cbd(_prf(ETA1, sigma, nonce), ETA1))
        nonce += 1
    e = []
    for _ in range(K):
        e.append(_sample_cbd(_prf(ETA1, sigma, nonce), ETA1))
        nonce += 1
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = [_add(_dot(a_hat[i], s_hat), e_hat[i]) for i in range(K)]
    ek = _encode_vector(t_hat, 12) + rho
    dk = _encode_vector(s_hat, 12)
    return ek, dk


def _kpke_encrypt(ek, m, r):
    t_hat = _decode_vector(ek[:384 * K], 12)
    rho = ek[384 * K:]
    a_hat = _gen_matrix(rho)
    nonce = 0
    y = []
    for _ in range(K):
        y.append(_sample_cbd(_prf(ETA1, r, nonce), ETA1))
        nonce += 1
    e1 = []
    for _ in range(K):
        e1.append(_sample_cbd(_prf(ETA2, r, nonce), ETA2))
        nonce += 1
    e2 = _sample_cbd(_prf(ETA2, r, nonce), ETA2)
    y_hat = [_ntt(p) for p in y]
    # u = NTT^-1(Â^T ∘ ŷ) + e1   (Â'nın devriği: i. eleman için Â[j][i] sütunu)
    u = [_add(_ntt_inv(_dot([a_hat[j][i] for j in range(K)], y_hat)), e1[i]) for i in range(K)]
    mu = _decompress(_byte_decode(m, 1), 1)
    v = _add(_add(_ntt_inv(_dot(t_hat, y_hat)), e2), mu)
    c1 = b"".join(_byte_encode(_compress(p, DU), DU) for p in u)
    c2 = _byte_encode(_compress(v, DV), DV)
    return c1 + c2


def _kpke_decrypt(dk, c):
    c1, c2 = c[:32 * DU * K], c[32 * DU * K:]
    u = [_decompress(p, DU) for p in _decode_vector(c1, DU)]
    v = _decompress(_byte_decode(c2, DV), DV)
    s_hat = _decode_vector(dk, 12)
    w = _sub(v, _ntt_inv(_dot(s_hat, [_ntt(p) for p in u])))
    return _byte_encode(_compress(w, 1), 1)


# ---- girdi denetimleri (FIPS 203 §7.2, §7.3) ------------------------------------

def encapsulation_key_check(ek: bytes) -> bool:
    """Uzunluk ve modulus denetimi: kodlanmış her katsayı q'dan küçük olmalı."""
    if len(ek) != EK_LEN:
        return False
    t_bytes = ek[:384 * K]
    return _encode_vector(_decode_vector(t_bytes, 12), 12) == t_bytes


def decapsulation_key_check(dk: bytes) -> bool:
    """Uzunluk ve hash denetimi: dk içindeki H(ek) değeri gömülü ek ile tutarlı olmalı."""
    if len(dk) != DK_LEN:
        return False
    ek = dk[384 * K:768 * K + 32]
    return _H(ek) == dk[768 * K + 32:768 * K + 64]


# ---- ML-KEM (Alg. 16, 17, 18) ---------------------------------------------------

def ml_kem_keygen(d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Deterministik anahtar üretimi (ML-KEM.KeyGen_internal). (ek, dk) döner."""
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d ve z 32 bayt olmalı")
    ek, dk_pke = _kpke_keygen(d)
    dk = dk_pke + ek + _H(ek) + z
    return ek, dk


def ml_kem_encaps(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Deterministik kapsülleme (ML-KEM.Encaps_internal). (K, c) döner."""
    if len(m) != 32:
        raise ValueError("m 32 bayt olmalı")
    if not encapsulation_key_check(ek):
        raise ValueError("geçersiz kapsülleme anahtarı")
    shared, r = _G(m + _H(ek))
    return shared, _kpke_encrypt(ek, m, r)


def ml_kem_decaps(dk: bytes, c: bytes) -> bytes:
    """Kapsül açma (ML-KEM.Decaps_internal).

    Şifreli metin bozulmuşsa hata vermez; "örtük ret" ile J(z ‖ c) değerini döner.
    Böylece saldırgan, şifreli metnin geçerli olup olmadığını cevaptan öğrenemez.
    """
    if len(c) != CT_LEN:
        raise ValueError("şifreli metin uzunluğu geçersiz")
    if not decapsulation_key_check(dk):
        raise ValueError("geçersiz kapsül açma anahtarı")
    dk_pke = dk[:384 * K]
    ek_pke = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:]
    m_prime = _kpke_decrypt(dk_pke, c)
    shared, r_prime = _G(m_prime + h)
    rejected = _J(z + c)
    c_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return shared if secrets.compare_digest(c, c_prime) else rejected


# ---- anahtar dağıtım arayüzü ----------------------------------------------------

@base.register
class KyberKeyExchange(base.KeyExchange):
    """ML-KEM-768 ile AES anahtarı dağıtımı.

    sunucu mesajı = ek (1184 B), istemci mesajı = c (1088 B).
    AES anahtarı = K'nın ilk 16 baytı. ML-KEM'in K çıktısı zaten bir KDF çıktısıdır ve
    FIPS 203'e göre doğrudan simetrik anahtar olarak kullanılabilir.
    """

    name = "KYBER"

    def __init__(self):
        self._dk = None

    def server_start(self) -> bytes:
        ek, self._dk = ml_kem_keygen(secrets.token_bytes(32), secrets.token_bytes(32))
        return ek

    def client_respond(self, server_msg: bytes) -> tuple[bytes, bytes]:
        shared, c = ml_kem_encaps(server_msg, secrets.token_bytes(32))
        return c, shared[:base.AES_KEY_LEN]

    def server_finish(self, client_msg: bytes) -> bytes:
        if self._dk is None:
            raise ValueError("server_start() çağrılmadan server_finish() çağrıldı")
        dk, self._dk = self._dk, None   # tek kullanımlık
        return ml_kem_decaps(dk, client_msg)[:base.AES_KEY_LEN]
