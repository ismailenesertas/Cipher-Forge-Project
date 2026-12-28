# Cipher Forge – Sunum Taslağı

## Slayt 1 · Amaç

- İki istemci, bir sunucu üzerinden metin ve PDF aktarır.
- Güvensiz ve güvenli haberleşme kipleri Wireshark ile karşılaştırılır.
- RSA, DH, ECDH ve ML-KEM veriyi değil, AES oturum anahtarını taşır.
- Tüm kriptografik algoritmalar kütüphanesiz, elle yazıldı.

## Slayt 2 · Sistem akışı

- Sunucu ve istemciler `asyncio` TCP çerçeveleriyle haberleşir.
- Güvensiz kipte uygulama başlığı ve yük açık gider.
- Güvenli kipte `HELLO → KEX_SERVER → KEX_CLIENT → SECURE ACK` akışı izlenir.
- Sunucu, gönderenin anahtarıyla çözer ve alıcının anahtarıyla yeniden şifreler. Her istemcinin anahtarı ayrıdır.

## Slayt 3 · Post-kuantum: ML-KEM-768 (Kyber)

- RSA, DH ve ECC kuantum bilgisayarda Shor algoritmasıyla kırılabilir.
- ML-KEM-768 (NIST FIPS 203) Module-LWE problemine dayanır; NIST güvenlik kategorisi 3.
- NTT, örnekleme, sıkıştırma ve örtük ret elle yazıldı. SHA3/SHAKE da elle yazıldı.
- 80 NIST ACVP vektörünün tamamı geçiyor.
- Arayüzde varsayılan yöntem KYBER.
- Sınır: AES-128 Grover algoritmasına karşı yaklaşık 64 bit kuantum güvenliği sağlar.

## Slayt 4 · Anahtar yöntemleri

- RSA-2048 / OAEP-SHA-256: 16 baytlık AES anahtarı OAEP ile taşınır.
- DH-2048 grup 14 ve ECDH P-256: ortak sır HKDF-SHA-256 ile 16 bayta türetilir.
- ML-KEM-768: kapsülleme anahtarı (1184 B) ve şifreli metin (1088 B) ile 32 baytlık ortak sır.

| Yöntem | Anahtar üretme | Değişim | Paket |
| --- | ---: | ---: | ---: |
| RSA-2048 | 1256 ms | 30 ms | 516 B |
| DH-2048 | 3 ms | 14 ms | 512 B |
| ECDH P-256 | 14 ms | 46 ms | 130 B |
| ML-KEM-768 | 29 ms | 68 ms | 2272 B |

## Slayt 5 · Güvenli kayıt

- AES-128-CBC ve PKCS7, HMAC-SHA-256 ile Encrypt-then-MAC.
- Ayrı HKDF çıktıları şifreleme ve MAC anahtarlarıdır.
- MAC, şifre çözülmeden önce doğrulanır.
- Yön baytı ve monoton sıra numarası, kayıtların tekrarını ve sırasını denetler.
- Başlık ve dosya adı şifreli iç çerçevenin içindedir.

## Slayt 6 · Doğrulama

- 179 otomatik test (Windows'ta 178'i geçer; kalan test macOS klasör yolunu dener): FIPS 180-4, FIPS 197, FIPS 202, FIPS 203, SP 800-38A, RFC 4231, RFC 5869 ve Wycheproof vektörleri, ayrıca uçtan uca aktarımlar.
- Güvenli metin ve PDF aktarımı dört anahtar yöntemiyle doğrulandı.
- Manuel AES, PyCryptodome ile aynı şifreli metni üretiyor.

## Slayt 7 · Wireshark

| Kayıt | Metin açık | PDF açık | Dosya adı açık | `SECURE` |
| --- | ---: | ---: | ---: | ---: |
| Güvensiz | 2 paket | 2 paket | 2 paket | 0 |
| Güvenli (KYBER, RSA, DH, ECC) | 0 | 0 | 0 | 8 |

- Güvensiz kipte "Follow TCP Stream" ekranında mesaj doğrudan okunur.
- Güvenli kipte yalnızca `SECURE` zarfları ve el sıkışmadaki açık anahtar görünür.

## Slayt 8 · Canlı demo ve sınırlar

- Önce iki istemciyle güvensiz kipte metin ve küçük bir PDF gönderilir. Sonra **Ayrıl** ile çıkılır ve KYBER ile güvenli kipte yeniden bağlanılır.
- Arayüzde kip rozeti, el sıkışma süresi ve anahtar parmak izi görünür.
- Sınırlar:
  - Aktif MITM'e karşı kimlik doğrulama yoktur.
  - Sunucu düz metni görür.
  - Saf Python sabit zamanlı değildir.
  - Büyük PDF'ler güvenli kipte yavaştır (1 MB ≈ 39 sn).
