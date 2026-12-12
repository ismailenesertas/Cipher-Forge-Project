# Cipher Forge – Sunum Taslağı

## Slayt 1 · Amaç

- İki istemci, bir sunucu üzerinden metin ve PDF aktarır.
- Güvensiz ve güvenli haberleşme kipleri Wireshark ile karşılaştırılır.
- RSA, DH, ECDH ve ML-KEM veriyi değil, AES oturum anahtarını taşır.

## Slayt 2 · Sistem akışı

- Sunucu ve istemciler `asyncio` TCP çerçeveleriyle haberleşir.
- Güvensiz kipte uygulama başlığı ve yük açık gider.
- Güvenli kipte `HELLO → KEX_SERVER → KEX_CLIENT → SECURE ACK` akışı izlenir.

## Slayt 3 · Anahtar yöntemleri

- RSA-2048 / OAEP-SHA-256: 16 baytlık AES anahtarı OAEP ile taşınır.
- DH-2048 grup 14 ve ECDH P-256: ortak sır HKDF-SHA-256 ile 16 bayta türetilir.
- ML-KEM-768: FIPS 203 kapsülleme anahtarı ve ciphertext ile ortak anahtar verir.

## Slayt 4 · Güvenli kayıt

- AES-128-CBC ve PKCS7, HMAC-SHA-256 ile Encrypt-then-MAC.
- Ayrı HKDF çıktıları şifreleme ve MAC anahtarlarıdır.
- Yön baytı ve monoton sıra numarası kayıtların tekrarını/sırasını denetler.
- Başlık ve dosya adı şifreli iç çerçevenin içindedir.

## Slayt 5 · Doğrulama ve ölçüm

- 90 otomatik test: FIPS, RFC, NIST vektörleri ve uçtan uca aktarımlar.
- Güvenli metin akışı dört anahtar yöntemiyle; çok parçalı PDF ECDH ile doğrulandı.
- Benchmark tablosu için `RAPOR.md` ve `benchmark/results.csv` kullanın.

## Slayt 6 · Canlı demo ve sınırlar

- Önce iki istemciyle güvensiz kipte metin/PDF; ardından her iki istemciyi güvenli kipte yeniden bağlayın.
- Güvenli akışta yalnızca `SECURE` çerçevelerinin göründüğünü Wireshark'ta gösterin.
- Aktif MITM'e karşı kimlik doğrulama yoktur; sunucu düz metni görür; saf Python sabit zamanlı değildir.
- Wireshark kayıtları bu makinede üretilemedi; gerçek demo bilgisayarlarından `captures/` içine eklenmelidir.
