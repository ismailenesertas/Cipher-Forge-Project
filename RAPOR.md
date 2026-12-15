# Cipher Forge – Teknik Rapor

Karadeniz Teknik Üniversitesi, Yazılım Mühendisliği, Kriptoloji dersi dönem projesi.
Ekip: İsmail Enes Ertaş (proje lideri), Nehir Buket Polat, Reyyan Gezici.

## 1. Proje amacı

Cipher Forge, iki istemci arasındaki metin ve PDF aktarımını bir sunucu üzerinden gösteren eğitim amaçlı güvenli haberleşme uygulamasıdır. Güvensiz kipte çerçeveler açık taşınır. Güvenli kipte istemciler önce bir anahtar değişimi yapar; uygulama verisi AES-128-CBC ile şifrelenir ve HMAC-SHA-256 ile doğrulanır. Sunucu tasarım gereği mesajı açıp alıcı için yeniden şifreler.

AES anahtarının dağıtımı için dört yöntem desteklenir: RSA-2048 (OAEP), Diffie-Hellman-2048, ECDH P-256 ve **post-kuantum ML-KEM-768 (Kyber)**. Tüm kriptografik algoritmalar kütüphane kullanılmadan elle yazılmıştır. Hazır kütüphane yalnızca `Manual_AES/compare.py` karşılaştırma betiğinde kullanılır.

## 2. Mimari

- `common/protocol.py`: uzunluk önekli JSON başlık ve ikili yük çerçeveleri.
- `crypto/kex/`: RSA-OAEP, DH grup 14, ECDH P-256 ve ML-KEM-768 için ortak `KeyExchange` akışı (`server_start → client_respond → server_finish`).
- `common/secure_channel.py`: transcript tabanlı HKDF anahtar ayrımı, AES-CBC, Encrypt-then-MAC, yön baytı ve sıra numarası.
- `Server/server.py`, `Client/client_core.py`: istemci başına oturum, şifre çözme/yeniden şifreleme, metin ve dosya aktarımı. El sıkışma sürerken istemci yalnızca yer ayırır; el sıkışma 30 saniyede tamamlanmazsa bağlantı kapatılır.
- `Client/gui.py`: customtkinter masaüstü arayüzü; ağ döngüsü arayüz iş parçacığından ayrıdır. `Client/client.py`: komut satırı istemcisi.

Güvenli kipte el sıkışma: `HELLO(kex) → KEX_SERVER → KEX_CLIENT → SECURE{ACK}`. Ardından her çerçeve, iç başlık (mesaj tipi, dosya adı) dahil şifreli bir `SECURE` zarfı içinde gider. İki istemcinin aynı kipte olması zorunludur; farklı kipteki ikinci istemci reddedilir.

## 3. Post-kuantum kriptografi

Projede zorunlu tutulan post-kuantum yöntem **ML-KEM-768**'dir (NIST FIPS 203, Ağustos 2024; Kyber'in standartlaşmış hâli).

- **Neden gerekli:** RSA, Diffie-Hellman ve ECDH'nin güvenliği tamsayı çarpanlarına ayırma ve ayrık logaritma problemlerine dayanır. Yeterince büyük bir kuantum bilgisayarda Shor algoritması bu problemleri polinom zamanda çözer. Bugün kaydedilen trafik ileride çözülebilir ("şimdi kaydet, sonra çöz").
- **ML-KEM'in dayandığı problem:** Module-LWE. `Z_q[X]/(X^256 + 1)` halkasında (q = 3329) `t = A·s + e` verildiğinde küçük gizli vektör `s`'yi bulmak zordur; bilinen bir kuantum algoritması bu problemi verimli çözemez.
- **Parametreler:** k = 3, η1 = η2 = 2, du = 10, dv = 4. NIST güvenlik kategorisi 3. Kapsülleme anahtarı 1184 bayt, şifreli metin 1088 bayt, ortak sır 32 bayt.
- **Uygulama:** NTT, örnekleme (SHAKE128 ile reddetme örneklemesi, merkezi binom dağılımı), sıkıştırma, K-PKE, KeyGen/Encaps/Decaps ve bozuk şifreli metinde örtük ret elle yazılmıştır. Gerekli SHA3-256, SHA3-512, SHAKE128 ve SHAKE256 da (FIPS 202) projede elle yazılmıştır.
- **Doğrulama:** NIST ACVP-Server'dan alınan 80 ML-KEM-768 vektörünün tamamı geçer: 25 anahtar üretimi, 25 kapsülleme, 10 kapsül açma (5'i bozuk şifreli metinle örtük ret), 20 anahtar denetimi. Ayrıca NTT çarpımı doğrudan polinom çarpımıyla karşılaştırılır.
- **Kullanım:** Arayüzde ve komut satırı istemcisinde varsayılan yöntem KYBER'dir. AES anahtarı, ML-KEM'in ürettiği 32 baytlık ortak sırrın ilk 16 baytıdır. Bu sır zaten bir KDF çıktısıdır ve FIPS 203'e göre doğrudan simetrik anahtar olarak kullanılabilir. Ardından güvenli kanal bu anahtardan HKDF ile AES ve HMAC anahtarlarını türetir.
- **Kapsam sınırı:** Kuantum dayanıklılığı yalnızca KYBER ile yapılan anahtar dağıtımı için geçerlidir; RSA, DH ve ECDH karşılaştırma amacıyla vardır. Veri, ödev şartı gereği AES-128 ile şifrelenir. Grover algoritması AES-128'in kuantum güvenliğini yaklaşık 64 bite indirir; bu nedenle oturumun toplam kuantum güvenliği ML-KEM-768'in kategori 3 düzeyinin altındadır. Post-kuantum imza (ör. ML-DSA, FIPS 204) kapsam dışıdır.

## 4. Algoritma uygulamaları ve doğrulama

| Modül | Doğrulama |
| --- | --- |
| SHA-256 | FIPS 180-4 örnekleri ve blok sınırlarında `hashlib` karşılaştırması |
| SHA3 / SHAKE | FIPS 202 NIST örnek değerleri, blok sınırları, Keccak sabitleri |
| HMAC-SHA-256 | RFC 4231 test durumları 1–7 |
| HKDF-SHA-256 | RFC 5869 SHA-256 test durumları 1–3 |
| AES-128 | FIPS-197 blok vektörü, NIST SP 800-38A CBC vektörü, PKCS7 sınırları |
| Sayı teorisi | `mod_pow`/`mod_inverse` oracle karşılaştırması, Bézout eşitliği, bilinen asallar, Carmichael sayıları, Miller-Rabin tanık davranışı |
| RSA-OAEP | OAEP encode/decode, RSA-2048 gidiş-dönüşü, 37 Wycheproof SHA-256/MGF1-SHA-256 vektörü (18 geçerli, 19 geçersiz) ve veri kümesi bütünlük denetimi; hata durumlarında tek tip `ValueError` |
| DH | RFC 3526 grup 14 (2048-bit), güvenli asal kontrolü, ortak sır ve hatalı açık değerler |
| ECDH P-256 | SEC1 kodlama, bilinen eğri noktası, ortak sır eşleşmesi ve geçersiz nokta reddi |
| ML-KEM-768 | 80 NIST ACVP vektörü (bkz. §3) |
| Güvenli kanal | MAC-before-decrypt, tekrar/sıra atlama reddi, dört yöntemle metin ve çok parçalı PDF aktarımı |
| Sunucu ve istemci | Güvensiz kip uçtan uca, bağlantı kopması, dosya aktarım sınırları, el sıkışma sırasında mesaj yarışı ve zaman aşımı |

`python -m unittest discover -s tests` ile **147 testin tamamı başarılıdır** (Python 3.10.0, Windows 11).

Manuel AES sonucu PyCryptodome **3.24.1** ile karşılaştırıldı: şifreli metinler eşleşti ve çözme turu özgün metni verdi (`Manual_AES/compare.py`).

Arayüz, gerçek sunucuya karşı otomatik bir duman testiyle denendi: güvenli kipte (KYBER) ve güvensiz kipte bağlantı, mesaj gönderme ve alma, uygulama kapatılmadan kip değişimi ve beklenmedik bağlantı kopması.

## 5. Performans

### 5.1 Anahtar dağıtımı (benchmark)

Her yöntem için 10 ölçümün ortalaması (Python 3.10.0, Windows 11, AMD64 işlemci):

| Yöntem | Anahtar üretme (ms) | Anahtar değişimi (ms) | Sunucu + istemci mesajı (bayt) |
| --- | ---: | ---: | ---: |
| RSA-2048 | 1256.37 (std 486.22) | 29.64 | 260 + 256 = 516 |
| DH-2048 | 2.93 | 13.63 | 256 + 256 = 512 |
| ECDH P-256 | 14.01 | 45.70 | 65 + 65 = 130 |
| ML-KEM-768 | 29.28 | 68.39 | 1184 + 1088 = 2272 |

- Anahtar üretme = `server_start()`, anahtar değişimi = `client_respond()` + `server_finish()`.
- RSA'nın anahtar üretme süresi rastgele asal aramaya bağlı olduğu için en yüksek ve en değişken olandır (736–2489 ms).
- DH'de grup sabit olduğundan anahtar üretimi yalnızca bir üs almadır.
- ML-KEM, ileti boyutu en büyük olan yöntemdir, ama süre açısından RSA'dan çok daha hızlıdır.

Ham ölçümler `benchmark/runs.csv`, özet `benchmark/results.csv` dosyasındadır.

### 5.2 AES-128

AES-128 CBC yerel ölçümü (Python 3.13.7 / Windows 11, tek çalıştırma; ağ ve protokol süresi dahil değildir):

| Veri | Şifreleme | Çözme | Toplam |
| --- | ---: | ---: | ---: |
| 256 KiB | 0.542 sn | 0.582 sn | 1.124 sn |
| 1 MiB | 2.194 sn | 2.283 sn | 4.477 sn |

Anahtar programı her mesaj için bir kez üretilir; MixColumns çarpımları modül yüklenirken oluşturulan GF(2^8) tablolarından okunur. Ham ölçümler `benchmark/aes_results.csv` dosyasındadır.

### 5.3 Uçtan uca PDF aktarımı (güvenli kip)

Aynı bilgisayarda, KYBER ile güvenli kipte, gönderen → sunucu → alıcı (Python 3.10.0):

| PDF boyutu | Süre |
| --- | ---: |
| 256 KB | 10.1 sn |
| 1 MB | 38.8 sn |

Bir dosya, yolda dört kez AES ve HMAC-SHA-256 işleminden geçer: istemcide şifreleme, sunucuda çözme, sunucuda yeniden şifreleme ve alıcıda çözme. Tüm algoritmalar saf Python olduğu için büyük dosyalarda süre uzar. Canlı demoda birkaç yüz KB'ın altındaki PDF'ler kullanılmalıdır.

## 6. Wireshark analizi

**Yöntem:** Sunucu ve iki istemci aynı bilgisayarda (127.0.0.1:5000) çalıştırıldı. Trafik Npcap loopback adaptörü üzerinden tshark 4.6.4 ile, `tcp port 5000` filtresiyle kaydedildi. Her kayıtta aynı içerik gönderildi:
- metin: `Merhaba Cipher Forge - bu mesaj Wireshark testidir`
- küçük bir PDF: `cipherforge_demo.pdf`

TCP yükleri bu üç değer ile protokol işaretleri için tarandı.

| Kayıt | Paket | Metin açık | `%PDF` imzası açık | Dosya adı açık | `SECURE` zarfı | `KEX_SERVER` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `captures/insecure.pcapng` | 34 | 2 | 2 | 2 | 0 | 0 |
| `captures/secure_kyber.pcapng` | 42 | 0 | 0 | 0 | 8 | 2 |
| `captures/secure_rsa.pcapng` | 42 | 0 | 0 | 0 | 8 | 2 |
| `captures/secure_dh.pcapng` | 42 | 0 | 0 | 0 | 8 | 2 |
| `captures/secure_ecc.pcapng` | 42 | 0 | 0 | 0 | 8 | 2 |

**Güvensiz kip:**
- Metin, PDF imzası ve dosya adı ikişer pakette açıkça görünür: gönderenden sunucuya ve sunucudan alıcıya.
- Wireshark'ta "Follow → TCP Stream" ekranında mesaj doğrudan okunur.

**Güvenli kip:**
- Dört yöntemde de içerik, PDF ve dosya adı hiçbir pakette görünmez.
- El sıkışmada her istemci için bir `KEX_SERVER` mesajı görünür. Bunun yükü açık anahtar ya da kapsülleme anahtarıdır, yani gizli değildir.
- Sonrasında yalnızca `{"type":"SECURE"}` başlıklı, rastgele görünen zarflar vardır.

Kayıtlar Wireshark'ta `tcp.port == 5000` filtresiyle açılabilir.

## 7. Demo adımları

1. Sunucuyu `python Server/server.py --host 0.0.0.0 --port 5000` ile çalıştırın. Wireshark'ta `tcp.port == 5000` filtresiyle kayda başlayın.
2. İki istemciyi **güvensiz** kipte bağlayın (`python Client/gui.py` ya da `python Client/client.py --mode insecure`). Metin ve küçük bir PDF gönderin; Wireshark'ta içeriğin açık göründüğünü gösterin.
3. İstemcilerde **Ayrıl**'a basın; sunucu ve uygulama kapanmaz.
4. İki istemciyi **güvenli** kipte, önce **KYBER** ile bağlayın. Arayüzde el sıkışma süresi ve anahtar parmak izi görünür. Aynı içeriği gönderin; Wireshark'ta yalnızca `SECURE` zarflarının göründüğünü gösterin.
5. İstenirse 3–4. adımları RSA, DH ve ECC için tekrarlayın.

Arayüz için `pip install -r requirements.txt` gerekir. Sunucu bilgisayarında güvenlik duvarında 5000 portu açık olmalıdır.

## 8. Güvenlik sınırları

- **Kimlik doğrulama yok:** Anahtar değişimi tarafları doğrulamaz; aktif bir ağ saldırganı araya girebilir (MITM). Çözüm için sertifika ya da önceden paylaşılmış imza anahtarı gerekir; kapsam dışıdır.
- **Uçtan uca değil:** Sunucu mesajları bilerek açar ve alıcı için yeniden şifreler.
- **Yan kanal:** Saf Python uygulaması sabit zamanlı değildir ve yan kanal koruması sağlamaz.
- **Bellek:** AES anahtar programı hız için son 128 anahtar boyunca bellekte önbelleklenir (`functools.lru_cache`).
- **Boyut sızıntısı:** Şifreli çerçeve boyutu yaklaşık mesaj uzunluğunu açığa çıkarır.
- **Post-kuantum kapsamı:** bkz. §3. Kuantum dayanıklılığı yalnızca KYBER anahtar dağıtımı için geçerlidir; AES-128 Grover algoritmasına karşı yaklaşık 64 bit kuantum güvenliği sağlar.
- **Performans:** Büyük dosyaların güvenli kipte aktarımı yavaştır (bkz. §5.3).

## 9. Ekip katkıları

Depo commit geçmişine göre:

| Üye | Katkı |
| --- | --- |
| İsmail Enes Ertaş | Ağ protokolü, asyncio sunucu, istemci çekirdeği ve komut satırı istemcisi, SHA3/SHAKE (FIPS 202), anahtar yöntemi arayüzü ve yükleyici, ML-KEM-768 (FIPS 203) ve ACVP testleri, benchmark betiği, dosya aktarım sınırları, el sıkışma yarışı/zaman aşımı düzeltmesi, Wireshark kayıtları, geliştirme planı, README ve entegrasyon |
| Nehir Buket Polat | Sayı teorisi modülü (`mod_pow`, `mod_inverse`, genişletilmiş Öklid, Miller-Rabin, asal üretimi) ve testleri; RSA-2048 anahtar üretiminin ilk sürümü; RSA-OAEP ve DH girdi doğrulamasının sağlamlaştırılması ve Wycheproof veri kümesi denetimi dahil genişletilmiş RSA/DH testleri |
| Reyyan Gezici | SHA-256, HMAC, HKDF, ECDH P-256, AES-128 CBC + PKCS7 ve hızlandırılması, güvenli kanal ve sunucu/istemci güvenli kip entegrasyonu, RSA-OAEP ve DH uygulamaları, customtkinter arayüzü, Manual_AES karşılaştırması, rapor ve sunum taslağı |
