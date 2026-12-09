# Cipher Forge – Geliştirme Planı

**Sürüm:** 1 (Aşama 1, 30 Kasım 2026) · **Teslim:** 12 Aralık 2026
**Sahibi:** İsmail Enes Ertaş (teknik lider). Bu belgeyi yalnızca teknik lider değiştirir. Öneriler ona iletilir.

Bu belge şunları sabitler: nasıl bir mimari kuracağımız, anahtar yöntemlerinin uyacağı sözleşme, protokoldeki değişiklikler, kimin hangi dosyadan sorumlu olduğu ve kodların nerede birleştiği. Kod yazarken bir çelişki görürseniz kodu değil bu belgeyi esas alın ve teknik lidere sorun.

---

## 1. Alınan kararlar

| # | Karar | Durum |
| --- | --- | --- |
| K1 | Tüm algoritmalar **elle yazılır**: AES, SHA-256, HMAC, HKDF, RSA-OAEP, DH, ECC P-256, ML-KEM-768. `pow(a, e, m)`, `pow(x, -1, m)`, `hashlib`, `hmac` gibi hazır çağrılar **algoritma kodunda kullanılmaz**. | Onaylandı |
| K2 | Python'un büyük tamsayı aritmetiği (`+ - * // %`, bit işlemleri) serbesttir. Modüler üs alma ve modüler ters ise elle yazılır. | Onaylandı |
| K3 | Hazır kripto kütüphanesi **yalnızca** `Manual_AES/` içindeki karşılaştırma betiğinde kullanılır. | Onaylandı |
| K4 | **Testlerde** standart kütüphane (`hashlib`, `hmac`, `pow`) karşılaştırma kaynağı (oracle) olarak kullanılabilir. Algoritma kodunda kullanılamaz. | Öneri |
| K5 | Arayüz tkinter ile, **modern görünümlü** yapılır. Sorumlusu Nehir. | Onaylandı |
| K6 | Arayüz **customtkinter** ile yapılır (şık, modern görünüm). Kripto dışı tek dış bağımlılık budur ve `requirements.txt` dosyasında yer alır (bkz. §7). | Onaylandı |
| K7 | Güvenli modda **başlık da şifrelenir**: dosya adı ve mesaj tipi Wireshark'ta görünmez (bkz. §4). Böylece sunumda güvenli mod tamamen şifreli görünür. | Onaylandı |
| K8 | Mod her istemcide **seçilebilir** ve sunumda iki mod da gösterilir. Sunucu yeniden başlatılmadan modlar arasında geçilebilir. Aynı anda bağlı iki istemcinin **aynı modda** olması zorunludur: farklı moddaki ikinci istemci açıklayıcı bir `ERROR` ile reddedilir. Böylece güvenli istemcinin mesajı hiçbir zaman açık iletilmez. | Öneri (sunum şartından türetildi) |
| K9 | Rastgelelik için yalnızca `secrets` kullanılır. `random` modülü yasaktır. | Onaylandı |
| K10 | **Post-kuantum kriptografi zorunludur (hocanın şartı).** Bu şart **ML-KEM-768 (Kyber, NIST FIPS 203)** ile karşılanır. Sunumda güvenli mod önce Kyber ile gösterilir. Raporda ayrı bir bölümde RSA, DH ve ECC'nin neden kuantum bilgisayara karşı güvensiz olduğu (Shor algoritması) ve ML-KEM'in hangi problemi kullandığı (Module-LWE) anlatılır. | Zorunlu, karşılandı |

Ölçüm (30 Kasım): Elle yazılan square-and-multiply, yerleşik `pow` fonksiyonundan yaklaşık 1,3 kat yavaş (1024 bitte 3,7 ms, 2048 bitte 25 ms). K1 performans açısından risk oluşturmuyor.

---

## 2. Mimari

```
┌─────────────── İstemci ───────────────┐         ┌──────────────── Sunucu ─────────────────┐
│ Client/gui.py (tkinter)   [Nehir]     │         │ Server/server.py              [İsmail]  │
│ Client/client.py (CLI)    [İsmail]    │         │  · istemci başına oturum (SecureChannel)│
│        │                              │         │  · çöz → yaz/kaydet → alıcı anahtarıyla │
│ Client/client_core.py     [İsmail]    │  TCP    │    yeniden şifrele → ilet               │
│        │                              │◄───────►│                                         │
│ common/protocol.py        [İsmail]    │         │ common/protocol.py                      │
│ common/secure_channel.py  [İsmail]    │         │ common/secure_channel.py                │
└────────┬──────────────────────────────┘         └────────┬────────────────────────────────┘
         │                                                 │
         ▼                                                 ▼
  crypto/kex/  base.py (sözleşme) · rsa.py [Nehir] · dh.py [Nehir] · ecc.py [Reyyan] · kyber.py [İsmail]
  crypto/      aes.py · sha256.py · hmac.py · hkdf.py [Reyyan] · number_theory.py [Nehir] · sha3.py [İsmail]
```

**Katmanlar ve sorumlulukları:**
- **Ağ ve protokol** (`common/protocol.py`): Çerçeveleri okur ve yazar. Şifreleme bilmez.
- **Güvenli kanal** (`common/secure_channel.py`): HKDF ile anahtarları türetir, Encrypt-then-MAC uygular, sıra numarasını tutar.
- **Anahtar dağıtımı** (`crypto/kex/*`): Yalnızca 16 baytlık ortak anahtarı üretir. Ağı ve veri şifrelemeyi bilmez.
- **Temel algoritmalar** (`crypto/*`): Saf fonksiyonlardır. Ağ, dosya ya da `print` içermez.

---

## 3. Anahtar yöntemi sözleşmesi (kesin)

`crypto/kex/base.py` **değişmez.**

### 3.1 Sınıf kuralları
1. Sınıf `base.KeyExchange` sınıfından türer ve `@base.register` ile kaydolur. `name` değeri `"RSA"`, `"DH"`, `"ECC"` ya da `"KYBER"` olmalıdır.
2. **Yapıcı parametre almaz.** Nesne tek kullanımlıktır: her bağlantı için sunucu tarafında bir, istemci tarafında bir yeni nesne oluşturulur.
3. Mesajlar ve anahtar yalnızca `bytes` türündedir. Anahtar **tam 16 bayttır** (`base.AES_KEY_LEN`).
4. Geçersiz girdi `ValueError` fırlatır. Sessiz hata kabul edilmez.
5. Sınıfta `print`, dosya ve ağ işlemi bulunmaz (benchmark sınıfı doğrudan çağıracak).
6. **Test edilebilirlik:** Algoritmanın çekirdeği, rastgeleliği **parametre olarak** alan modül düzeyindeki fonksiyonlarda bulunur. Test vektörleri bu fonksiyonlarla çalıştırılır. Sınıf ise `secrets` ile rastgele değer üretip bu fonksiyonları çağırır. Örnekler:
   - `oaep_encrypt(n, e, message, seed)`
   - `ml_kem_keygen(d, z)`, `ml_kem_encaps(ek, m)`
   - `dh_public(x)`, `ecdh_shared(d, Q)`

### 3.2 Bayt biçimleri

| Yöntem | Sunucu mesajı | İstemci mesajı | Yöntemin döndürdüğü 16 B anahtar |
| --- | --- | --- | --- |
| RSA | `n` (256 B, big-endian) ‖ `e` (4 B) = 260 B | RSA-OAEP şifreli metni (256 B) | İstemcinin `secrets.token_bytes(16)` ile ürettiği anahtar (OAEP ile taşınır) |
| DH | `y_s` (256 B) | `y_c` (256 B) | `HKDF(ikm=Z_256B, salt=b"", info=b"cipherforge-kex-dh", L=16)` |
| ECC | SEC1 sıkıştırılmamış nokta `04‖X‖Y` (65 B) | aynı biçimde (65 B) | `HKDF(ikm=X_32B, salt=b"", info=b"cipherforge-kex-ecdh", L=16)` |
| KYBER | ML-KEM-768 kapsülleme anahtarı `ek` (1184 B) | ML-KEM-768 şifreli metni `c` (1088 B) | `K[:16]`: ML-KEM'in K çıktısı zaten tekdüze bir KDF çıktısıdır; FIPS 203'e göre doğrudan simetrik anahtar olarak kullanılabilir (HKDF bağımlılığı yok) |

Tüm tamsayılar big-endian ve **sabit uzunlukta** kodlanır; kısa olanlar soldan sıfırla doldurulur.

### 3.3 Yöntem ayrıntıları

**RSA-2048** ([Nehir]: `crypto/kex/rsa.py`, `crypto/number_theory.py`)
- `e = 65537`. `p` ve `q` 1024 bit; en üst iki bit ve en alt bit 1; `p ≠ q`; `gcd(e, (p−1)(q−1)) = 1`.
- Asal üretimi: önce küçük asallarla bölme denemesi, ardından Miller-Rabin (40 tur).
- Şifre çözmede CRT kullanılabilir (hızlandırır, elle yazılır).
- **RSA-OAEP** (RFC 8017 §7.1): SHA-256, MGF1-SHA-256, boş etiket. Dolgusuz RSA **yasak**.
- Çözme hatalarında tek tip `ValueError` fırlatılır (hata mesajı padding oracle'a ipucu vermemeli).

**DH-2048** ([Nehir]: `crypto/kex/dh.py`)
- Grup: **RFC 3526 grup 14** (2048-bit MODP), `g = 2`, sabit. Sunucu parametre göndermez.
- Grup doğrulaması: test sırasında `p`'nin 2048 bit olduğu, asal olduğu ve `(p−1)/2`'nin asal olduğu (güvenli asal) kontrol edilir.
- Gizli üs: `secrets.randbelow(2**256)`, en az 2^255 (en az 256 bit).
- Karşı tarafın açık değeri doğrulanır: `2 ≤ y ≤ p−2` olmalı. Değilse `ValueError`.
- Ortak sır `Z` 256 bayta soldan sıfırla doldurulur ve HKDF'e verilir.

**ECDH P-256** ([Reyyan]: `crypto/kex/ecc.py`)
- secp256r1 parametreleri (SEC 2 / NIST SP 800-186).
- Afin ya da Jacobian koordinatlar kullanılabilir. Skaler çarpım double-and-add ya da Montgomery ladder ile yapılır; modüler ters elle yazılır.
- **Nokta doğrulama zorunludur:** önek `0x04` olmalı, koordinatlar `[0, p)` aralığında olmalı, nokta eğri denklemini sağlamalı ve sonsuzdaki nokta olmamalı.
- Gizli skaler `[1, n−1]` aralığında seçilir. Ortak nokta sonsuzdaki noktaysa `ValueError` fırlatılır.

**ML-KEM-768: projenin zorunlu post-kuantum yöntemi (K10)** ([İsmail]: `crypto/kex/kyber.py`). Durum: tamamlandı, 80 NIST ACVP vektörü geçiyor.
- Güvenliği Module-LWE problemine dayanır. Shor algoritması bu problemi çözemez; RSA, DH ve ECC ise kuantum bilgisayarda çözülebilir.
- ML-KEM-768, NIST güvenlik kategorisi 3'tedir.
- FIPS 203'e göre `k = 3`, `η1 = η2 = 2`, `du = 10`, `dv = 4`, `q = 3329`.
- Hash fonksiyonları mevcut `crypto/sha3.py` modülünden alınır: G = SHA3-512, H = SHA3-256, J = SHAKE256, XOF = SHAKE128, PRF = SHAKE256.
- NTT, örnekleme, sıkıştırma ve kodlama elle yazılır. Kapsülleme anahtarı için FIPS 203'teki girdi kontrolleri (modulus check) uygulanır.
- **Kabul ölçütü:** NIST ACVP ML-KEM-768 `keyGen` ve `encapDecap` vektörlerinin tamamı geçer. Vektörler geçmezse yöntem "tamamlandı" sayılmaz.

---

## 4. Protokol ve güvenli kanal

### 4.1 Mesaj tipleri

| Tip | Yön | Durum |
| --- | --- | --- |
| `HELLO` | İ→S | Var. Güvenli modda `"kex": "RSA"|"DH"|"ECC"|"KYBER"` alanı eklenecek |
| `ACK`, `TEXT`, `FILE_CHUNK`, `ERROR` | – | Var. Değişmeyecek |
| `KEX_SERVER` | S→İ | **Yeni.** Yük = `server_start()` çıktısı |
| `KEX_CLIENT` | İ→S | **Yeni.** Yük = `client_respond()` mesajı |
| `SECURE` | ↔ | **Yeni.** Şifreli zarf (bkz. §4.3) |

**Güvensiz mod değişmez:** `HELLO(mode=insecure)` → `ACK`. Mevcut testler aynen geçmeye devam etmelidir.

### 4.2 Güvenli el sıkışma

```
İstemci                                         Sunucu
HELLO {name, mode:"secure", kex:"ECC"}   ─────►  kex = base.create("ECC")
                                         ◄─────  KEX_SERVER   yük = kex.server_start()
msg, k = kex.client_respond(yük)
KEX_CLIENT  yük = msg                    ─────►  k = kex.server_finish(yük)
                     her iki taraf: SecureChannel(k, transcript)
                                         ◄─────  SECURE{ ACK ref="hello" }   (anahtar onayı)
```

- Anahtarlar **istemci başına** ayrıdır. Sunucu, istemci adına göre `SecureChannel` nesnesi tutar. Bağlantı kopunca nesne silinir.
- `ValueError`, zaman aşımı ya da ilk `SECURE` mesajının MAC'inin tutmaması durumunda bağlantı `ERROR` ile kapatılır.
- Bilinmeyen `kex` adında sunucu `ERROR` döner.

### 4.3 Güvenli kanal (`common/secure_channel.py`, İsmail)

**Anahtar türetme** (AES ve HMAC anahtarları birbirinden bağımsız türetilir):
```
transcript = SHA-256(kex_adı ‖ sunucu_mesajı ‖ istemci_mesajı)
k_enc = HKDF(ikm=k, salt=transcript, info=b"cipherforge-v1-enc", L=16)   # AES-128
k_mac = HKDF(ikm=k, salt=transcript, info=b"cipherforge-v1-mac", L=32)   # HMAC-SHA256
```

**Kayıt biçimi** (`SECURE` çerçevesinin yükü):
```
seq (8 B) ‖ IV (16 B, rastgele) ‖ C ‖ TAG (32 B)

C   = AES-128-CBC(k_enc, IV, PKCS7(iç_çerçeve))
TAG = HMAC-SHA256(k_mac, b"CF1" ‖ yön (1 B) ‖ seq ‖ IV ‖ C)
iç_çerçeve = gerçek başlık (TEXT / FILE_CHUNK / ACK …) ve yük, protocol.encode_frame biçiminde
```

- Dış başlık yalnızca `{"type":"SECURE"}` içerir. Dosya adı ve mesaj tipi şifrelidir (K7).
- **Alıcı önce MAC'i doğrular** (`secrets.compare_digest`), sonra şifreyi çözer. MAC hatası ile dolgu hatası dışarıya aynı hata olarak görünür.
- `yön`: istemciden sunucuya `0x01`, sunucudan istemciye `0x02`. `seq` her yön için 0'dan başlar ve birer artar. Beklenen değer gelmezse bağlantı kapatılır (tekrar ve sıra değiştirme saldırılarına karşı).

### 4.4 Sunucuda aktarma
Gönderenin kanalıyla çözülür → sunucu ekrana yazar (dosyaysa kaydeder) → alıcının kanalıyla yeniden şifrelenir → iletilir (README'deki tasarım). İki istemci her zaman aynı moddadır (K8).

Sunum için `server.py --verbose` seçeneği: güvenli modda her mesajın şifreli yükünün ilk 32 baytı (hex) ile çözülmüş içerik yan yana kaydedilir. Böylece sunucu ekranında şifreli ve açık hal birlikte gösterilebilir. Anahtarlar hiçbir zaman kaydedilmez.

### 4.5 Sunum senaryosu (iki mod)

1. Sunucu başlatılır, Wireshark `tcp.port == 5000` ile kayda başlar.
2. **Güvensiz mod:** İki arayüz "Güvensiz" seçip bağlanır. Metin ve PDF gönderilir. Wireshark'ta metin ve `%PDF` açıkça görünür.
3. Her iki istemci **Ayrıl** düğmesine basar. Uygulama ve sunucu kapatılmaz.
4. **Güvenli mod:** İki arayüz "Güvenli" ve **önce Kyber** yöntemini seçip bağlanır. Böylece zorunlu post-kuantum yöntem ilk gösterilen olur (K10). Aynı metin ve PDF gönderilir. Wireshark'ta yalnızca `SECURE` zarfları görünür. Arayüzde yöntem, el sıkışma süresi ve anahtar parmak izi gösterilir.
5. İstenirse 3. ve 4. adımlar DH, ECC ve Kyber için tekrarlanır.

---

## 5. Dosya sahipliği ve entegrasyon noktaları

| Dosya | Sahibi | Kim kullanıyor | Teslim |
| --- | --- | --- | --- |
| `crypto/sha256.py` | Reyyan | hmac, rsa (OAEP/MGF1), secure_channel | **2 Ara** |
| `crypto/hmac.py` | Reyyan | hkdf, secure_channel | **2 Ara** |
| `crypto/hkdf.py` | Reyyan | dh, ecc, secure_channel | **2 Ara** |
| `crypto/number_theory.py` | Nehir | rsa, dh (ecc kendi modinv'ini kullanabilir ya da bunu çağırabilir) | **2 Ara** |
| `crypto/aes.py` | Reyyan | secure_channel, Manual_AES | 4 Ara |
| `crypto/kex/rsa.py`, `crypto/kex/dh.py` | Nehir | sunucu, istemci, benchmark | 5 Ara |
| `crypto/kex/ecc.py` | Reyyan | sunucu, istemci, benchmark | 5 Ara |
| `crypto/kex/kyber.py` | İsmail | sunucu, istemci, benchmark | 5 Ara |
| `common/protocol.py`, `common/secure_channel.py` | İsmail | sunucu, istemci | 7 Ara |
| `Server/`, `Client/client_core.py`, `Client/client.py` | İsmail | – | 8 Ara |
| **`Client/gui.py`** | **Nehir** | – (yalnızca `client_core` API'sini kullanır) | 8 Ara |
| `crypto/kex/__init__.py` | İsmail | Dört yöntemi içe aktararak registry'yi doldurur | 7 Ara |
| `requirements.txt` | İsmail | `customtkinter` (arayüz), karşılaştırma kütüphanesi (yalnızca `Manual_AES`) | 3 Ara |
| `Manual_AES/compare.py` | Reyyan | Rapor | 6 Ara |
| `benchmark/run_benchmark.py`, `benchmark/results.csv` | İsmail | Rapor | 9 Ara (betik hazır) |
| `captures/*.pcapng` | İsmail | Rapor | 10 Ara |

**Fonksiyon imzaları (entegrasyonun dayandığı API, değiştirilmez):**
```python
# crypto/sha256.py
def sha256(data: bytes) -> bytes                      # 32 B
# crypto/hmac.py
def hmac_sha256(key: bytes, msg: bytes) -> bytes      # 32 B
# crypto/hkdf.py
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes
def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes
# crypto/aes.py
def encrypt_block(key: bytes, block: bytes) -> bytes
def decrypt_block(key: bytes, block: bytes) -> bytes
def pkcs7_pad(data: bytes, block: int = 16) -> bytes
def pkcs7_unpad(data: bytes, block: int = 16) -> bytes   # bozuk dolguda ValueError
def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes   # dolguyu kendisi ekler
def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes  # dolguyu kendisi kaldırır
# crypto/number_theory.py
def mod_pow(base: int, exp: int, mod: int) -> int
def mod_inverse(a: int, m: int) -> int                # ters yoksa ValueError
def is_probable_prime(n: int, rounds: int = 40) -> bool
def generate_prime(bits: int) -> int
```

Not: `crypto/hmac.py` adı standart kütüphanedeki `hmac` ile çakışıyor. Her zaman `from crypto.hmac import hmac_sha256` biçiminde içe aktarın.

---

## 6. `client_core` API'si (arayüzün dayandığı sözleşme)

Arayüz yalnızca aşağıdaki API'yi kullanır. Ağ ve kripto koduna dokunmaz.

```python
client = Client(name, on_text=cb(sender, text), on_file=cb(sender, path),
                on_disconnect=cb(reason), out_dir="downloads")    # on_disconnect: yeni
await client.connect(host, port, mode="insecure"|"secure", kex="RSA"|"DH"|"ECC"|"KYBER")
await client.send_text(text)      -> bool   # True: karşı istemciye ulaştı
await client.send_file(path)      -> bool
await client.close()
client.session_info               -> dict   # yeni: {"mode", "kex", "handshake_ms", "key_fingerprint"}
```

- `key_fingerprint`, `SHA-256(k_enc)` değerinin ilk 8 baytının hex gösterimidir. Arayüz sunumda bunu gösterebilir. **Anahtarın kendisi asla gösterilmez.**
- Geri çağırmalar (callback) **asyncio iş parçacığından** gelir. Arayüz bunları kuyruk ve `root.after` ile ana iş parçacığına taşımak zorundadır.
- Arayüz asyncio döngüsünü ayrı bir iş parçacığında çalıştırır ve çağrıları `asyncio.run_coroutine_threadsafe` ile yapar.
- Bu API hazır olana kadar (7 Aralık) Nehir arayüzü sahte (mock) bir `Client` ile geliştirebilir. İmzalar yukarıdaki gibi kalacak.

---

## 7. Arayüz (Nehir) – gereksinimler

**Teknoloji:** **customtkinter** (K6). Kurulum: `pip install -r requirements.txt`. Sunumdan önce demo bilgisayarlarında kurulu olduğu kontrol edilmeli.

**Görünüm:**
- customtkinter koyu teması, yuvarlatılmış köşeli kartlar ve düğmeler, tek bir vurgu rengi
- Sistem fontu: Segoe UI (Windows) ya da customtkinter'ın varsayılan fontu
- Açık/koyu tema geçişi (`ctk.set_appearance_mode`)
- Pencere yeniden boyutlandırılınca düzen bozulmamalı (grid ağırlıkları)
- **Mod rozeti belirgin olmalı:** güvensiz modda kırmızı "GÜVENSİZ – şifresiz", güvenli modda yeşil "GÜVENLİ · RSA" gibi. Sunumda izleyici modu uzaktan görebilmeli.
- Mod ve yöntem seçimi bağlıyken kilitli olur. **Ayrıl** düğmesinden sonra yeniden açılır. Uygulama kapatılmadan mod değiştirilebilir (§4.5).

**Ekranlar:**
- **Bağlantı paneli:** sunucu IP, port, ad, mod anahtarı (güvensiz / güvenli), anahtar yöntemi seçimi (yalnızca güvenli modda aktif), Bağlan / Ayrıl düğmesi
- **Sohbet alanı:** gönderen adı ve saat, kendi mesajları sağda ve karşı tarafın mesajları solda balon şeklinde, alınan dosyalar için "Klasörde göster" bağlantısı
- **Gönderim:** metin kutusu (Enter tuşu gönderir) ve "PDF gönder" düğmesi (dosya seçicide `*.pdf` filtresi)
- **Durum çubuğu:**
  - Mod
  - Yöntem
  - El sıkışma süresi (ms)
  - Anahtar parmak izi
  - Bağlantı durumu; güvensiz modda kırmızı uyarı
- **Hatalar** mesaj kutusunda gösterilir; arayüz donmaz (ağ işlemleri ana iş parçacığında yapılmaz)

**Kabul ölçütü:** İki arayüz penceresi aynı sunucuya güvenli modda bağlanır, her dört yöntemle metin ve PDF alışverişi yapar, sunucu kapatıldığında arayüz çökmeden "bağlantı koptu" gösterir.

---

## 8. Test stratejisi

Modül "tamamlandı" sayılmak için `python -m unittest discover -s tests` komutunda kendi testleri ve mevcut testler geçmelidir.

| Modül | Test vektörü / kaynak |
| --- | --- |
| SHA-256 | FIPS 180-4 örnekleri ("abc", 448 bitlik mesaj, 1 milyon "a"); blok sınırı uzunluklarında `hashlib` ile karşılaştırma |
| HMAC-SHA256 | RFC 4231 test durumları 1–7 |
| HKDF | RFC 5869 test durumları 1–3 |
| AES-128 | FIPS-197 Ek C.1; NIST SP 800-38A F.2.1 / F.2.2 (CBC); dolgu sınırları (0, 15, 16, 17 B) |
| number_theory | Bilinen asallar, Carmichael sayıları (561, 41041, 825265); `mod_pow` ve `mod_inverse` için rastgele girdilerle `pow` karşılaştırması |
| RSA-OAEP | Wycheproof `rsa_oaep_2048_sha256_mgf1sha256_test.json` (çözme); şifrele → çöz gidiş-dönüşü; bozulmuş şifreli metin |
| DH | RFC 3526 grup 14 asalının doğruluğu (güvenli asal); iki tarafın aynı anahtarı bulması; `y ∈ {0, 1, p−1, p}` reddi |
| ECDH P-256 | NIST CAVP "KAS ECC CDH Primitive" P-256 vektörleri; RFC 5903 §8.1; eğri dışı nokta reddi |
| ML-KEM-768 | NIST ACVP-Server `ML-KEM-keyGen-FIPS203` ve `ML-KEM-encapDecap-FIPS203` (ML-KEM-768 grupları) |
| Güvenli kanal | Gidiş-dönüş; bozulmuş IV, C ya da TAG reddi; tekrarlanan veya atlanan `seq` reddi; **MAC hatasında şifre çözme hiç çağrılmaz** |
| Uçtan uca | Dört yöntemle 2 istemci: metin ve çok parçalı PDF; ACK; karşı istemci yok; bağlantı kopması; hatalı el sıkışma; **güvensiz mod testleri değişmeden geçer** |

- Büyük vektör dosyaları `tests/vectors/` altına konur. Her test dosyasının başında kaynak (RFC numarası, NIST belgesi ya da URL) yazılır.
- Yavaş testler (1 milyon "a", RSA anahtar üretimi) 10 saniyenin altında kalmalı.

---

## 9. Benchmark (Aşama 4)

`benchmark/run_benchmark.py` her yöntem için **10 ölçüm** yapar (`time.perf_counter`). Hazır olan tüm yöntemleri kendiliğinden bulur. Çalıştırma: `python benchmark/run_benchmark.py`.

| Ölçü | Tanım (`base.py` ile aynı) |
| --- | --- |
| Anahtar üretme süresi | `server_start()` süresi |
| Anahtar değişim süresi | `client_respond()` + `server_finish()` süresi |
| Paket boyutu | `len(sunucu_mesajı) + len(istemci_mesajı)`; ayrıca çerçeve başlıklarıyla birlikte ağdaki toplam bayt |

Çıktılar:
- `benchmark/results.csv`: yöntem, ortalama, standart sapma, en küçük ve en büyük değer
- `benchmark/runs.csv`: her ölçümün ham değeri

Raporda makine bilgisi (CPU, Python sürümü) de yer alır. RSA anahtar üretimi asal aramaya bağlı olduğu için süresi değişkendir; bu raporda yorumlanır.

---

## 10. Wireshark (Aşama 5)

- **Senaryo A, güvensiz mod:** metin ve küçük bir PDF. Wireshark'ta "Follow TCP Stream" ile metin ve `%PDF` imzası okunabilmeli.
- **Senaryo B, güvenli mod:** aynı içerik, her yöntem için bir kayıt. Yalnızca `{"type":"SECURE"}` ve rastgele görünen baytlar görülmeli. Metin, dosya adı ve `%PDF` aranınca bulunmamalı.
- Ayrıca el sıkışma paketlerinin boyutları benchmark'taki paket boyutlarıyla karşılaştırılır.
- Filtre: `tcp.port == 5000`. Kayıtlar `captures/` altına `insecure.pcapng`, `secure_rsa.pcapng` vb. adlarla konur.

---

## 11. Güvenlik sınırlamaları (raporda yer alacak)

1. **Anahtar değişiminde kimlik doğrulama yok.** Sunucunun açık anahtarı ya da DH/ECDH değerleri imzalanmıyor. Ağdaki bir saldırgan araya girebilir (MITM). Çözüm olarak sertifika ya da önceden paylaşılmış imza anahtarı gerekir; bu proje kapsamı dışında.
2. **Uçtan uca şifreleme yok.** Sunucu bilerek düz metni görüyor (tasarım gereği).
3. **Yan kanal koruması yok.** Saf Python'da sabit süreli modüler aritmetik garanti edilemiyor. Bu kod eğitim amaçlıdır.
4. **Güvensiz mod bilerek vardır:** Sunumda karşılaştırma yapmak içindir. Karışık mod sunucu tarafından engellenir (K8).
5. Şifreli zarfın boyutu mesaj uzunluğunu yaklaşık olarak ele verir.
6. **Post-kuantum kapsamı:** Kuantum dayanıklılığı yalnızca Kyber ile yapılan anahtar dağıtımı için geçerlidir. RSA, DH ve ECC karşılaştırma amacıyla vardır ve kuantum bilgisayara karşı güvenli değildir.
   - Veri, ödev şartı gereği AES-128 ile şifrelenir. Grover algoritması AES-128'in kuantum güvenliğini yaklaşık 64 bite indirir. Bu yüzden oturumun toplam kuantum güvenliği, ML-KEM-768'in kategori 3 düzeyinin altındadır.
   - Kimlik doğrulama yok (madde 1). Post-kuantum imza (ör. ML-DSA, FIPS 204) kapsam dışıdır.

---

## 12. Takvim

| Tarih | Aşama | Hedef |
| --- | --- | --- |
| 30 Kas – 1 Ara | 1 | Bu planın onayı |
| **2 Ara** | 2 | **SHA-256, HMAC, HKDF (Reyyan) · number_theory (Nehir)**: kritik yol |
| 3 – 5 Ara | 2 | AES, ECC (Reyyan) · RSA, DH (Nehir) · ML-KEM-768 (İsmail) · arayüz iskeleti mock ile (Nehir) |
| 6 – 8 Ara | 3 | Protokol, güvenli kanal, sunucu/istemci entegrasyonu, uçtan uca testler · arayüz bağlanır |
| 9 Ara | 4 | Benchmark CSV |
| 10 Ara | 5 | Wireshark kayıtları |
| 11 – 12 Ara | 6 | README, teknik rapor (hocanın şablon sırası), sunum, son kontroller |

## 13. Riskler

| Risk | Etkisi | Önlem |
| --- | --- | --- |
| SHA-256 / HKDF gecikmesi | RSA-OAEP, DH, ECC, Kyber ve güvenli kanal bekler | 2 Ara teslimi; geciken kod `hashlib` oracle'ı ile karşılaştırılarak hızla test edilir |
| ML-KEM vektörlerinin geçmemesi | Kyber "tamamlandı" sayılamaz | Erken başlanır (3 Ara); ara adımlar (NTT, sıkıştırma) için ayrı testler yazılır |
| Arayüz ile asyncio etkileşimi | Arayüz donar ya da çöker | §6'daki iş parçacığı modeline uyulur; mock ile erken deneme yapılır |
| Demo bilgisayarında customtkinter kurulu değil | Arayüz açılmaz | `requirements.txt`; komut satırı istemcisi (`client.py`) yedek olarak çalışır durumda tutulur |
| İki bilgisayarlı demoda güvenlik duvarı ya da ağ sorunu | Demo başarısız olur | 10 Ara'da gerçek ağda prova yapılır |
| Saf Python ECC/RSA yavaşlığı | Benchmark süresi uzar | Ölçüm: modexp 2048 bitte 25 ms, kabul edilebilir |
