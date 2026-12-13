# Cipher Forge – Teknik Rapor Taslağı

## 1. Proje amacı

Cipher Forge, iki istemci arasındaki metin ve PDF aktarımını bir sunucu üzerinden gösteren eğitim amaçlı güvenli haberleşme uygulamasıdır. Güvensiz kipte çerçeveler açık taşınır. Güvenli kipte istemciler önce bir anahtar değişimi yapar; uygulama verisi AES-128-CBC ile şifrelenir ve HMAC-SHA-256 ile doğrulanır. Sunucu tasarım gereği mesajı açıp alıcı için yeniden şifreler.

## 2. Mimari

- `common/protocol.py`: uzunluk önekli JSON başlık ve ikili yük çerçeveleri.
- `crypto/kex/`: RSA-OAEP, DH grup 14, ECDH P-256 ve ML-KEM-768 için ortak `KeyExchange` akışı.
- `common/secure_channel.py`: transcript tabanlı HKDF anahtar ayrımı, AES-CBC, Encrypt-then-MAC, yön baytı ve sıra numarası.
- `Server/server.py`, `Client/client_core.py`: istemci başına oturum, şifre çözme/yeniden şifreleme, metin ve dosya aktarımı.
- `Client/gui.py`: customtkinter masaüstü arayüzü; ağ döngüsü arayüz iş parçacığından ayrıdır.

## 3. Algoritma uygulamaları ve doğrulama

| Modül | Doğrulama |
| --- | --- |
| SHA-256 | FIPS 180-4 örnekleri ve blok sınırlarında `hashlib` karşılaştırması |
| HMAC-SHA-256 | RFC 4231 test durumları 1–7 |
| HKDF-SHA-256 | RFC 5869 SHA-256 test durumları 1–3 |
| AES-128 | FIPS-197 blok vektörü, NIST SP 800-38A CBC vektörü, PKCS7 sınırları |
| Sayı teorisi | `mod_pow`/`mod_inverse` oracle karşılaştırması, bilinen asallar ve Carmichael sayıları |
| RSA-OAEP | OAEP encode/decode ve RSA-2048 gidiş-dönüşü; 37 Wycheproof SHA-256/MGF1-SHA-256 vektörü; hata durumlarında tek tip `ValueError` |
| DH | RFC 3526 grup 14 (2048-bit), güvenli asal kontrolü, ortak sır ve hatalı açık değerler |
| ECDH P-256 | SEC1 kodlama, bilinen eğri noktası, ortak sır eşleşmesi ve geçersiz nokta reddi |
| ML-KEM-768 | Depodaki NIST ACVP vektörleri |
| Güvenli kanal | MAC-before-decrypt, tekrar/sıra atlama reddi, dört yöntemle metin ve ECC ile çok parçalı PDF aktarımı |

Son doğrulamada `python -m unittest discover -s tests` **92 testte başarılı** oldu.

Manuel AES sonucu, PyCryptodome **3.24.1** ile karşılaştırıldı: şifreli metinler eşleşti ve çözme turu özgün metni verdi. Arayüz ayrıca gizli pencere oluşturma smoke kontrolünden geçti.

## 4. AES performans ölçümü

AES-128 CBC yerel ölçümü (Python 3.13.7 / Windows 11, tek çalıştırma; ağ ve protokol süresi dahil değildir):

| Veri | Şifreleme | Çözme | Toplam |
| --- | ---: | ---: | ---: |
| 256 KiB | 0.542 sn | 0.582 sn | 1.124 sn |
| 1 MiB | 2.194 sn | 2.283 sn | 4.477 sn |

Ölçüm sırasında anahtar programı her mesaj için bir kez üretildi. MixColumns çarpımları modül yüklenirken oluşturulan GF(2^8) tablolarından okundu. Ağ üzerinden PDF aktarımı bu ölçümün dışında kalır; canlı demo süresi bağlantı ve diğer bileşenlere göre değişir.

Ham AES ölçümleri `benchmark/aes_results.csv` dosyasındadır.

## 5. Benchmark

10 ölçümün ortalama değerleri (bu çalışma ortamında, Python 3.13.7 / Windows 11):

| Yöntem | Anahtar üretme (ms) | Değişim (ms) | Anahtar değişim verisi (bayt) |
| --- | ---: | ---: | ---: |
| RSA-2048 | 1038.34 | 25.52 | 516 |
| DH-2048 | 2.74 | 11.39 | 512 |
| ECDH P-256 | 8.71 | 27.87 | 130 |
| ML-KEM-768 | 17.49 | 41.45 | 2272 |

Ham ölçümler `benchmark/runs.csv`, özet `benchmark/results.csv` içindedir. Süreler makineye ve Python sürümüne göre değişir.

## 6. Demo adımları

1. Sunucuyu `python Server/server.py --host 0.0.0.0 --port 5000` ile çalıştırın.
2. İki istemciyi önce `--mode insecure` ile bağlayın; metin ve PDF aktarın.
3. İstemcileri kapatıp yeniden başlatın; ikisinde de `--mode secure` ve aynı `--kex` yöntemini seçin.
4. RSA, DH, ECC ve KYBER yöntemlerini sırayla deneyin. Güvenli kipte dış çerçeve başlığı `SECURE` olmalı, mesaj içeriği ve dosya adı açık görünmemelidir.
5. GUI için `pip install -r requirements.txt` ve ardından `python Client/gui.py` çalıştırın.

## 7. Güvenlik sınırları ve kalan demo kanıtı

- Anahtar değişimi tarafları kimlik doğrulamaz; aktif ağ saldırganı araya girebilir.
- Sunucu mesajları bilerek açar; uçtan uca şifreleme hedeflenmemiştir.
- Saf Python uygulaması sabit zamanlı değildir ve yan kanal koruması sağlamaz.
- Şifreli çerçeve boyutu yaklaşık mesaj uzunluğunu açığa çıkarır.
- Bu çalışma ortamında Wireshark/tshark bulunmadığı için `.pcapng` kayıtları üretilemedi. Sunum öncesinde gerçek makinelerde güvensiz ve güvenli oturumların kayıtları `captures/` altına eklenmelidir.
