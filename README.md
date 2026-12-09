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
| Ağ protokolü, sunucu, komut satırı istemcisi (güvensiz mod, metin + PDF) | Hazır, test edildi |
| SHA3-256/512, SHAKE128/256 (FIPS 202) | Hazır, NIST vektörleriyle test edildi |
| ML-KEM-768 / Kyber (FIPS 203), **post-kuantum** | Hazır, NIST ACVP vektörleriyle test edildi |
| Anahtar yöntemi arayüzü, benchmark betiği | Hazır, test edildi |
| AES-128 (CBC + PKCS7), SHA-256, HMAC, HKDF, ECC P-256 | Geliştiriliyor |
| RSA-2048 (OAEP), DH-2048 | Geliştiriliyor |
| Güvenli mod (el sıkışma, şifreli kanal) | AES, HMAC ve HKDF tamamlanınca |
| customtkinter arayüzü | Geliştiriliyor |
| Wireshark kayıtları, teknik rapor | Planlandı |

## Grup Üyeleri

| Üye | Sorumluluk |
| --- | --- |
| İsmail Enes Ertaş (proje lideri) | Sunucu, istemci, protokol, entegrasyon, Keccak/SHA3, Kyber ML-KEM-768, benchmark, Wireshark |
| Nehir Buket Polat | Büyük sayı aritmetiği, Miller-Rabin, RSA-2048 (OAEP), DH-2048, customtkinter arayüz |
| Reyyan Gezici | Manuel AES-128 (CBC + PKCS7), SHA-256, HMAC, HKDF, ECC P-256, Manual_AES karşılaştırması |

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

Şu an istemci komut satırından ve yalnızca güvensiz modda çalışır. Arayüz hazır olduğunda sunucu IP ve portu girilecek, mod (güvensiz / güvenli) ve güvenli modda anahtar yöntemi (RSA, DH, ECC, Kyber) seçilerek bağlanılacaktır.

### Testler

```bash
python -m unittest discover -s tests
```

Her algoritma resmi test vektörleriyle doğrulanır (FIPS 202, FIPS 203 / NIST ACVP; diğerleri için FIPS-197, FIPS 180-4, RFC 4231, RFC 5869, RFC 8017 ve NIST CAVP). Vektörlerin kaynağı her test dosyasının başında yazılıdır.

### Benchmark

```bash
python benchmark/run_benchmark.py
```

Hazır olan her anahtar dağıtım yöntemi için 10 ölçüm yapar: anahtar üretme süresi, anahtar değişim süresi ve paket boyutu. Sonuçlar `benchmark/results.csv` (özet) ve `benchmark/runs.csv` (ham ölçümler) dosyalarına yazılır.

## Klasör Yapısı

```
Server/      Asyncio sunucu: mesajı yazar, dosyayı kaydeder, diğer istemciye iletir
Client/      İstemci çekirdeği (client_core.py), komut satırı istemcisi (client.py); arayüz (planlandı)
common/      Ortak ağ protokolü (protocol.py)
crypto/      Elle yazılmış algoritmalar: sha3.py; kex/ altında base.py (anahtar yöntemi arayüzü) ve kyber.py
benchmark/   Anahtar dağıtım yöntemleri ölçüm betiği
tests/       Birim ve uçtan uca testler; vectors/ altında resmi test vektörleri
Manual_AES/  Manuel AES ve kütüphaneli karşılaştırma betiği (planlandı)
captures/    Wireshark .pcapng kayıtları (planlandı)
```

## Manuel AES Modülü

AES-128 kütüphanesiz kodlanır (S-box, SubBytes, ShiftRows, MixColumns, key expansion, CBC + PKCS7). Aynı girdi için kütüphaneli çıktıyla karşılaştırılır; farkların nedenleri (dolgu, çalışma modu, IV) raporda açıklanır. Betik `Manual_AES` klasöründe yer alacaktır.

## Çalışma Kuralları

- Her üye kendi GitHub hesabıyla, küçük ve sık commit'ler atar; kendi dalında çalışır (`aes`, `rsa-dh`, `kyber`), testler geçince `main`'e birleştirilir.
- Commit biçimi: `feat(aes): ShiftRows ekle`, `test(rsa): Miller-Rabin testleri`, `fix(server): ...`, `docs: ...`
- Ortak yazılan işte commit sonuna `Co-authored-by: Ad Soyad <eposta>` eklenir.
- Test geçmeden birleştirme yok.
- Başkasının dosyasında ya da ortak dosyalarda (`common/`, `crypto/kex/base.py`, `README.md`) değişiklik için proje liderine danışılır.
