# Cipher Forge – Güvenli Haberleşme Projesi (RSA, DH, ECC, Kyber)

Karadeniz Teknik Üniversitesi, Yazılım Mühendisliği, Kriptoloji dersi dönem projesi. Sistem bir sunucu ve iki istemciden oluşur. İstemciler birbirine doğrudan bağlanmaz; metin ve PDF önce sunucuya gider, sunucu diğer istemciye iletir.

- **Güvensiz mod:** Veri şifresiz gider, Wireshark'ta okunur.
- **Güvenli mod:** Veri AES-128 ile şifrelenir. Sunucu çözer, ekrana yazar (dosyaysa kaydeder) ve diğer istemciye onun anahtarıyla yeniden şifreleyip iletir.
- **Anahtar dağıtımı:** RSA-2048, Diffie-Hellman-2048, ECDH (P-256) ve Kyber (ML-KEM-768) yalnızca AES anahtarını karşı tarafa güvenle ulaştırır; veriyi şifrelemez.
- **Post-kuantum kriptografi:** Kyber (ML-KEM-768, NIST FIPS 203) projenin post-kuantum anahtar dağıtım yöntemidir. RSA, DH ve ECC kuantum bilgisayarda Shor algoritmasıyla kırılabilir. ML-KEM ise Module-LWE problemine dayanır ve bu saldırıya karşı dayanıklıdır.

Kripto algoritmaları kütüphane kullanılmadan elle yazılır. Hazır kripto kütüphanesi yalnızca `Manual_AES` karşılaştırma betiğinde kullanılır. Ayrıntılı mimari, protokol ve takvim için: [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md).

## Durum

| Bileşen | Durum |
| --- | --- |
| Ağ protokolü, sunucu ve istemci (güvensiz/güvenli mod, metin + PDF) | Hazır, test edildi |
| SHA3-256/512, SHAKE128/256 (FIPS 202) | Hazır, NIST vektörleriyle test edildi |
| ML-KEM-768 / Kyber (FIPS 203), **post-kuantum** | Hazır, NIST ACVP vektörleriyle test edildi |
| Anahtar yöntemi arayüzü, benchmark betiği | Hazır, test edildi |
| AES-128 (CBC + PKCS7), SHA-256, HMAC, HKDF | Hazır, FIPS/RFC vektörleriyle test edildi |
| RSA-2048 (OAEP), DH-2048, ECDH P-256 | Hazır, anahtar değişim testleri geçiyor |
| Güvenli mod (Encrypt-then-MAC, sıra denetimi, gizli başlık) | Hazır, dört yöntemle uçtan uca test edildi |
| customtkinter arayüzü ve Manual AES karşılaştırması | Hazır; `pip install -r requirements.txt` gerekir |
| Wireshark kayıtları (`captures/`) | Güvensiz kip ve dört yöntemle güvenli kip kayıtları |
| Proje raporu | [PDF](rapor/Kriptoloji_Proje_Raporu_FINAL.pdf), [Markdown](rapor/Kriptoloji_Proje_Raporu.md) |
| Teknik notlar ve sunum taslağı | [RAPOR.md](RAPOR.md), [SUNUM_TASLAGI.md](SUNUM_TASLAGI.md) |

## Grup Üyeleri

| Üye | Sorumluluk |
| --- | --- |
| İsmail Enes Ertaş (proje lideri) | Ağ protokolü, sunucu, istemci çekirdeği ve komut satırı istemcisi, SHA-3, ML-KEM-768 (Kyber), ortak anahtar arayüzü, benchmark, Wireshark kayıtları, birleştirme |
| Nehir Buket Polat | Sayı teorisi (modüler üs, Miller-Rabin, asal üretimi), RSA anahtar üretiminin ilk sürümü, RSA ve DH düzeltmeleri ile testleri, masaüstü arayüzünün düzeni ve son hali |
| Reyyan Gezici | AES-128 (CBC, PKCS#7) ve hızlandırılması, SHA-256, HMAC, HKDF, ECDH P-256, güvenli kanal, RSA-OAEP ve DH'nin ilk sürümü, arayüzün ilk sürümü, AES karşılaştırma betiği |

## Teknolojiler

- **Dil:** Python 3.10+ (sunucu ve istemci)
- **Arayüz:** customtkinter
- **Ağ:** asyncio (standart kütüphane)
- **Ağ analizi:** Wireshark

## Kurulum ve Çalıştırma

### Gereksinimler

- Sistem en az 2 farklı bilgisayarda çalıştırılır (ör. A'da sunucu, B'de istemciler).
- Python 3.10 veya üzeri. Aynı Wi-Fi ağı kullanılmalı, sunucu bilgisayarda güvenlik duvarında **5000** portu açılmalıdır.
- Kripto ve ağ kodu dış paket gerektirmez. Arayüz için `pip install -r requirements.txt` gerekir.

```bash
git clone https://github.com/ismailenesertas/Cipher-Forge-Project.git
cd Cipher-Forge-Project
```

### 1. Sunucu (Bilgisayar A)

```bash
cd Server
python server.py --host 0.0.0.0 --port 5000
```

Sunucunun IP adresini not alın (`ipconfig` / `ip a`). Gelen dosyalar `received/` klasörüne kaydedilir.

### 2. İstemciler (Bilgisayar B ve C)

```bash
cd Client
python client.py --host <SUNUCU_IP> --name ali
```

İkinci istemci için `--name veli` ile ikinci bir terminal ya da bilgisayar kullanın. Yazdığınız satır metin olarak gider, `/file yol/dosya.pdf` ile PDF gönderilir (en fazla 50 MB), `/quit` ile çıkılır.

Komut satırı istemcisinde mod ve anahtar yöntemi seçilebilir. Her iki istemci aynı iletişim modunda olmalıdır:

```bash
# İki ayrı terminalde güvensiz mod:
python client.py --host <SUNUCU_IP> --name ali --mode insecure
# python client.py --host <SUNUCU_IP> --name veli --mode insecure

# İki ayrı terminalde güvenli mod (önce güvensiz istemcileri kapatın):
# python client.py --host <SUNUCU_IP> --name ali --mode secure --kex KYBER
# python client.py --host <SUNUCU_IP> --name veli --mode secure --kex KYBER
```

Güvenli kipte iki istemci için de `--mode secure` seçin. Anahtar yöntemi `RSA`, `DH`, `ECC` veya `KYBER` olabilir; varsayılan post-kuantum `KYBER`'dir. Güvenli kipte büyük dosyalar yavaş aktarılır (1 MB ≈ 39 sn), demoda küçük PDF kullanın. Masaüstü arayüzü için:

```bash
python Client/gui.py
```

Sunucu adresi, port, ad, mod ve yöntem pencereden girilir. İsterseniz komut satırından da verilebilir; pencere bu değerlerle dolu açılır, `--connect` ile kendiliğinden bağlanır:

```bash
python Client/gui.py --host <SUNUCU_IP> --port 5000 --name ali --mode secure --kex KYBER --connect
python Client/gui.py --host <SUNUCU_IP> --port 5000 --name veli --mode secure --kex KYBER --connect
```

### Testler

```bash
python -m unittest discover -s tests
```

179 test vardır. Windows'ta 178'i geçer; kalan test arayüzdeki klasör açma düğmesinin macOS yolunu denediği için Windows'ta başarısız olur. Her algoritma resmi test vektörleriyle doğrulanır (FIPS 202, FIPS 203 / NIST ACVP; diğerleri için FIPS-197, FIPS 180-4, RFC 4231, RFC 5869, RFC 8017 ve NIST CAVP). Vektörlerin kaynağı her test dosyasının başında yazılıdır.

### Benchmark

```bash
python benchmark/run_benchmark.py
```

Hazır olan her anahtar dağıtım yöntemi için 10 ölçüm yapar: anahtar üretme süresi, anahtar değişim süresi ve paket boyutu. Sonuçlar `benchmark/results.csv` (özet) ve `benchmark/runs.csv` (ham ölçümler) dosyalarına yazılır.

## Klasör Yapısı

```
Server/      Asyncio sunucu: mesajı yazar, dosyayı kaydeder, diğer istemciye iletir
Client/      İstemci çekirdeği (client_core.py), komut satırı istemcisi (client.py), customtkinter arayüzü (gui.py)
common/      Ortak ağ protokolü (protocol.py)
crypto/      Elle yazılmış AES, SHA-256, HMAC, HKDF, sayı teorisi ve SHA3 algoritmaları
             kex/ altında RSA-OAEP, DH, ECDH P-256 ve ML-KEM-768
benchmark/   Anahtar dağıtım yöntemleri ölçüm betiği
tests/       Birim ve uçtan uca testler; vectors/ altında resmi test vektörleri
Manual_AES/  Manuel AES'i PyCryptodome ile karşılaştıran betik
captures/    Wireshark .pcapng kayıtları: güvensiz kip ve dört yöntemle güvenli kip
             (olcum_guvensiz.pcapng 5001, diğerleri 5000 portunda)
rapor/       Proje raporu (PDF ve Markdown) ile görselleri
```

## Manuel AES Modülü

AES-128 kütüphanesiz kodlanır (S-box, SubBytes, ShiftRows, MixColumns, key expansion, CBC + PKCS7). Aynı girdi için kütüphaneli çıktıyla karşılaştırılır; farkların nedenleri (dolgu, çalışma modu, IV) raporda açıklanır. Betik: `python Manual_AES/compare.py` (PyCryptodome gerekir).

## Çalışma Kuralları

- Her üye kendi GitHub hesabıyla, küçük ve sık commit'ler atar; kendi dalında çalışır (`aes`, `rsa-dh`, `kyber`), testler geçince `main`'e birleştirilir.
- Commit biçimi: `feat(aes): ShiftRows ekle`, `test(rsa): Miller-Rabin testleri`, `fix(server): ...`, `docs: ...`
- Ortak yazılan işte commit sonuna `Co-authored-by: Ad Soyad <eposta>` eklenir.
- Test geçmeden birleştirme yok.
- Başkasının dosyasında ya da ortak dosyalarda (`common/`, `crypto/kex/base.py`, `README.md`) değişiklik için proje liderine danışılır.
