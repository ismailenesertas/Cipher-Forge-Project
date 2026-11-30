# Cipher Forge – Ekip Bilgilendirmesi (Aşama 0)

**Kime:** Nehir Buket Polat, Reyyan Gezici
**Kimden:** İsmail Enes Ertaş (proje lideri)
**Tarih:** 30 Kasım 2026 · **Teslim:** 12 Aralık 2026 (13 gün)

Bu not, projenin şu anki durumunu, her birimizin ne teslim edeceğini ve kodlarımızın nerede birleşeceğini anlatır. Bir yer belirsizse kod yazmaya başlamadan önce bana sorun.

---

## 1. Şu an ne hazır?

| Parça | Durum | Test |
| --- | --- | --- |
| Ağ protokolü (`common/protocol.py`) | Hazır: çerçeve biçimi, HELLO / ACK / TEXT / FILE_CHUNK / ERROR | Geçiyor |
| Sunucu (`Server/server.py`) | Hazır, **yalnızca güvensiz mod** | Geçiyor |
| İstemci (`Client/`) | Hazır, komut satırından, **yalnızca güvensiz mod** | Geçiyor |
| SHA3 / SHAKE (`crypto/sha3.py`) | Hazır (Kyber için gerekiyor) | NIST vektörleriyle geçiyor |
| Anahtar yöntemi arayüzü (`crypto/kex/base.py`) | Hazır | Geçiyor |
| AES, SHA-256, HMAC, HKDF, RSA, DH, ECC, Kyber | **Henüz yok** | – |
| Güvenli mod, tkinter arayüzü, benchmark, Wireshark kayıtları | **Henüz yok** | – |

Toplam: 23 test, 23'ü de geçiyor (Python 3.10).

Not: README'de "algoritmalar sıfırdan yazılmıştır" yazıyor ama şu an yalnızca SHA3 var. README'yi ilerledikçe güncelleyeceğim.

---

## 2. Kim hangi dosyadan sorumlu?

| Kişi | Dosyalar |
| --- | --- |
| **Nehir** | `crypto/number_theory.py`, `crypto/kex/rsa.py`, `crypto/kex/dh.py`, `Client/gui.py`, `tests/test_number_theory.py`, `tests/test_rsa.py`, `tests/test_dh.py` |
| **Reyyan** | `crypto/sha256.py`, `crypto/hmac.py`, `crypto/hkdf.py`, `crypto/aes.py`, `crypto/kex/ecc.py`, `Manual_AES/`, `tests/test_sha256.py`, `tests/test_hmac_hkdf.py`, `tests/test_aes.py`, `tests/test_ecc.py` |
| **İsmail** | `Server/`, `Client/`, `common/`, `crypto/kex/kyber.py`, uçtan uca testler, Wireshark |

**Kural:** Başkasının dosyasını ya da ortak dosyaları (`crypto/kex/base.py`, `common/`, `README.md`, `.gitignore`) değiştirmeyin. Değişiklik gerekiyorsa bana yazın.

---

## 3. Bağımlılık sırası (önemli)

```
sha256 ──► hmac ──► hkdf ──► DH, ECC ve oturum anahtarları
   │
   └──────────────────────► RSA-OAEP (MGF1-SHA-256)

number_theory ──► RSA, DH
aes ──► güvenli mod (sunucu ve istemci)
```

**Reyyan'ın SHA-256, HMAC ve HKDF modülleri herkesin önünde duruyor.** RSA-OAEP için Nehir'in SHA-256'ya, DH/ECC ve oturum anahtarları için hepimizin HKDF'e ihtiyacı var. Bu üç modül **2 Aralık akşamına** kadar testleriyle `main`'e gelmeli.

Nehir beklerken `number_theory.py`, RSA anahtar üretimi ve DH ile başlayabilir. OAEP'te SHA-256 çağrısını tek bir fonksiyonda tutarsa Reyyan'ın modülü geldiğinde yalnızca orayı bağlar.

---

## 4. Anahtar yöntemi sözleşmesi (RSA, DH, ECC)

`crypto/kex/base.py` değişmeyecek. Her yöntem şu kurallara uyar:

```python
from crypto.kex import base

@base.register
class RSAKeyExchange(base.KeyExchange):
    name = "RSA"          # DH için "DH", ECC için "ECC"

    def server_start(self) -> bytes: ...
    def client_respond(self, server_msg: bytes) -> tuple[bytes, bytes]: ...
    def server_finish(self, client_msg: bytes) -> bytes: ...
```

1. **Yapıcı (constructor) parametre almaz.** Nesne tek kullanımlıktır: sunucu her istemci için yeni nesne üretir.
2. Girdi ve çıktılar yalnızca `bytes` türündedir. JSON, str ya da int döndürmeyin.
3. Dönen AES anahtarı **tam 16 bayt** olmalıdır (`base.AES_KEY_LEN`).
4. Geçersiz girdide (yanlış uzunluk, aralık dışı değer, eğri üstünde olmayan nokta, OAEP çözme hatası) **`ValueError`** fırlatın. Sessizce yanlış anahtar dönmeyin.
5. Rastgelelik için yalnızca `secrets` modülünü kullanın (`secrets.token_bytes`, `secrets.randbelow`). **`random` modülü yasak.**
6. Dosyanın sonunda modül yüklenince sınıf kayıt olmalı (`@base.register`).

### Bayt biçimleri (kesin hali `DEVELOPMENT_PLAN.md` §3.2'de)

| Yöntem | Sunucu mesajı | İstemci mesajı | AES anahtarı |
| --- | --- | --- | --- |
| RSA | `n` (256 B, big-endian) ‖ `e` (4 B) | RSA-OAEP şifreli metin (256 B) | İstemcinin `secrets.token_bytes(16)` ile ürettiği anahtar |
| DH | `y_s` (256 B, big-endian) | `y_c` (256 B) | `HKDF(ortak_sır_256B, info=b"cipherforge-dh")[:16]` |
| ECC | SEC1 sıkıştırılmamış nokta (65 B: `04‖X‖Y`) | aynı biçimde (65 B) | `HKDF(ortak_X_32B, info=b"cipherforge-ecdh")[:16]` |
| Kyber | kapsülleme anahtarı (1184 B) | şifreli metin (1088 B) | `K[:16]` (ML-KEM'in K'sı zaten KDF çıktısı) |

Not: AES ve HMAC anahtarlarının birbirinden ayrı türetilmesini ben oturum katmanında (`common/`) yapacağım. Sizin yöntemleriniz yalnızca 16 baytlık ortak anahtarı döner.

---

## 5. Nehir – teslim edilecekler

**Karar:** Tüm algoritmalar elle yazılır. Algoritma kodunda `pow(a, e, m)` ya da `pow(x, -1, m)` gibi hazır tek satırlık çağrılar kullanılmaz. Testlerde karşılaştırma için kullanılabilir.

**`crypto/number_theory.py`**
- `mod_pow(base, exp, mod)`: square-and-multiply (ölçtük: 2048 bitte 25 ms, yeterince hızlı)
- `mod_inverse(a, m)`: genişletilmiş Öklid ile; ters yoksa `ValueError`
- `is_probable_prime(n, rounds=40)`: Miller-Rabin; önce küçük asallarla bölme denemesi
- `generate_prime(bits)`: rastgele asal; en üst iki bit ve en alt bit 1 olsun

**`crypto/kex/rsa.py`** – RSA-2048 + **RSA-OAEP**
- `e = 65537`, `p` ve `q` 1024 bit, `gcd(e, φ(n)) = 1` kontrolü
- OAEP: SHA-256, MGF1-SHA-256, boş etiket (RFC 8017, bölüm 7.1)
- Ders kitabı (dolgusuz) RSA kullanmayın.

**`crypto/kex/dh.py`** – DH-2048
- Grup: **RFC 3526, grup 14 (2048-bit MODP), g = 2**. Sabit grup kullanıldığı için sunucunun parametre göndermesine gerek yok.
- Karşı tarafın açık değerini doğrulayın: `2 ≤ y ≤ p − 2` olmalı. Değilse `ValueError` fırlatın.
- Gizli üs en az 256 bit olmalı.
- Ortak sırrı 256 bayta sola sıfır doldurarak çevirin ve HKDF'ten geçirin.

**Testler (kabul ölçütü)**
- Miller-Rabin: bilinen asallar, Carmichael sayıları (561, 41041 vb.)
- RSA-OAEP: RFC 8017 / Wycheproof `rsa_oaep_2048_sha256_mgf1sha256` vektörleri (şifre çözme yönü)
- DH: RFC 3526 asalının doğru girildiğini kontrol eden test (bit uzunluğu, asallık)
- Her yöntem için: `server_start → client_respond → server_finish` sonucunda iki taraf aynı 16 baytı almalı
- Hatalı girdi testleri: yanlış uzunluk, `y = 1`, `y = p − 1`, bozulmuş OAEP şifreli metni

**`Client/gui.py`**: Modern görünümlü tkinter arayüzü
- **customtkinter** kullanılır (onaylandı): şık, modern görünüm; belirgin mod rozeti (kırmızı GÜVENSİZ / yeşil GÜVENLİ · yöntem)
- Sunumda iki mod da gösterilecek: **Ayrıl** düğmesinden sonra uygulama kapatılmadan mod ve yöntem değiştirilebilmeli (plan §4.5)
- Arayüz yalnızca `client_core.Client` API'sini kullanır. Ağ ve kripto koduna dokunmaz.
- 7 Aralık'a kadar sahte (mock) bir `Client` ile geliştirilebilir. İmzalar sabittir.
- Ekranlar, iş parçacığı modeli ve kabul ölçütü `DEVELOPMENT_PLAN.md` §6–§7'de

---

## 6. Reyyan – teslim edilecekler

**Öncelikli (2 Aralık'a kadar)**

| Dosya | Fonksiyonlar | Test vektörü |
| --- | --- | --- |
| `crypto/sha256.py` | `sha256(data) -> bytes` (32 B) | FIPS 180-4 örnekleri ("abc", 448 bitlik mesaj, 1 milyon "a") |
| `crypto/hmac.py` | `hmac_sha256(key, msg) -> bytes` | RFC 4231 test durumları 1–7 |
| `crypto/hkdf.py` | `hkdf_extract(salt, ikm)`, `hkdf_expand(prk, info, length)`, `hkdf(ikm, salt, info, length)` | RFC 5869 test durumları 1–3 |

Etiket (MAC) karşılaştırmasında `==` kullanmayın. `secrets.compare_digest` kullanın, çünkü sabit sürede çalışır.

Dikkat: Dosya adı `crypto/hmac.py`, standart kütüphanedeki `hmac` ile aynı. Her zaman `from crypto import hmac` ya da `from crypto.hmac import hmac_sha256` biçiminde içe aktarın. `crypto/` klasörünün içinden betik çalıştırmayın.

**`crypto/aes.py`** – AES-128, kütüphanesiz
- `encrypt_block(key16, block16)`, `decrypt_block(key16, block16)`
- `pkcs7_pad(data)`, `pkcs7_unpad(data)`: dolgu bozuksa `ValueError`
- `cbc_encrypt(key, iv, plaintext)`, `cbc_decrypt(key, iv, ciphertext)`
- IV'yi fonksiyon içinde **üretmeyin**, parametre olarak alın (test vektörleri için gerekli). Rastgele IV'yi ben oturum katmanında üreteceğim.
- Testler: FIPS-197 Ek C.1 (AES-128 blok), NIST SP 800-38A F.2.1 / F.2.2 (CBC), dolgu sınır durumları (0, 15, 16, 17 bayt)

**`crypto/kex/ecc.py`** – ECDH P-256
- Eğri parametreleri: NIST SP 800-186 / SEC 2 (secp256r1)
- Nokta toplama, nokta katlama, skaler çarpım
- **Nokta doğrulama zorunlu:** gelen nokta sonsuzdaki nokta olmamalı, koordinatlar `[0, p)` aralığında olmalı ve eğri denklemini sağlamalı. Değilse `ValueError` fırlatın.
- Testler: NIST CAVP "ECC CDH Primitive" P-256 vektörleri ya da RFC 5903 bölüm 8.1, ayrıca geçersiz nokta testleri

**`Manual_AES/`**
- Aynı anahtar, IV ve metin için elle yazılan AES-CBC çıktısını hazır bir kütüphaneyle (`pycryptodome` ya da `cryptography`) karşılaştıran betik
- Kütüphane sadece bu klasörde kullanılabilir. Kullanılan sürümü betiğin başında yazdırın.

---

## 7. Benimle buluşacağımız noktalar

- Güvenli mod akışı: `HELLO(mode=secure, kex=<RSA|DH|ECC|KYBER>)` → sunucu `server_start()` mesajını gönderir → istemci `client_respond()` mesajını döner → sunucu `server_finish()` çağırır. Bu akışı ben yazıyorum. Sizin sınıfınız arayüze uyduğu sürece başka bir şey yapmanız gerekmiyor.
- Her mesajda: rastgele IV + AES-128-CBC + HMAC-SHA256 (**önce şifrele, sonra MAC**). Alıcı **önce MAC'i doğrular**, sonra şifreyi çözer.
- Benchmark (`server_start` süresi, değişim süresi, paket boyutu, 10 ölçüm) sizin sınıflarınızı doğrudan çağıracak. Bu yüzden sınıflarda `print` ya da dosya yazma olmasın.

---

## 8. Takvim

| Tarih | Hedef |
| --- | --- |
| 30 Kas – 1 Ara | Mimari ve sözleşme kesinleşir (`DEVELOPMENT_PLAN.md`) |
| **2 Ara** | **SHA-256, HMAC, HKDF + testler (Reyyan)** · `number_theory` (Nehir) |
| 3 – 5 Ara | AES, ECC (Reyyan) · RSA, DH (Nehir) · Kyber (İsmail) |
| 6 – 8 Ara | Güvenli mod entegrasyonu, uçtan uca testler |
| 9 Ara | Benchmark (CSV) |
| 10 Ara | Wireshark kayıtları (güvensiz ve güvenli mod) |
| 11 – 12 Ara | Rapor, README, sunum, son kontroller |

Bir modülün **bittiğini söylemek için** testlerinin `python -m unittest discover -s tests` ile geçmesi gerekir.

---

## 9. Çalışma kuralları

- Herkes kendi dalında çalışır (ör. `aes`, `rsa-dh`, `kyber`). Testler geçmeden `main`'e birleştirme yapılmaz.
- Commit biçimi: `feat(aes): ShiftRows ekle`, `test(rsa): OAEP vektörleri`, `fix(dh): ...`
- Force push, `git reset --hard` ve başkasının commit'ini silmek yasaktır.
- Test vektörlerinin kaynağını (RFC numarası ya da NIST belgesi) test dosyasında yorum olarak yazın. Raporda kullanacağız.

---

## 10. Alınan kararlar

1. **Tüm algoritmalar elle yazılır** (AES, SHA-256, HMAC, HKDF, RSA-OAEP, DH, ECC, ML-KEM-768). Hazır kripto kütüphanesi yalnızca `Manual_AES/` karşılaştırma betiğinde kullanılır.
2. **Arayüz Nehir'de**, customtkinter ile, şık ve modern olacak. Güvenli ve güvensiz mod seçilebilir olacak, sunumda ikisi de gösterilecek.
3. Benchmark altyapısı İsmail'de.

Ayrıntılı sözleşme, protokol, API imzaları ve takvim için: **`DEVELOPMENT_PLAN.md`**.
