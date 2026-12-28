![KTÜ logosu](gorseller/ktu_logo.png)

KARADENİZ TEKNİK ÜNİVERSİTESİ

Yazılım Mühendisliği Bölümü

Kriptoloji Dersi Dönem Projesi

# Cipher Forge: Güvenli Haberleşme Uygulaması

Proje Raporu

**Grup Üyeleri**

İsmail Enes Ertaş (proje lideri)

Nehir Buket Polat

Reyyan Gezici

Dersin öğretim elemanı: Arş. Gör. Dr. HAKAN AYDIN

GitHub: https://github.com/ismailenesertas/Cipher-Forge-Project

Aralık 2026

<!-- sayfa -->

## 1. Giriş

Bu projede iki istemcinin bir sunucu üzerinden metin ve PDF gönderebildiği bir haberleşme uygulaması yaptık. Uygulamanın iki modu var. Güvensiz modda veri ağdan açık geçiyor. Güvenli modda ise önce anahtar değişimi yapılıyor, sonra bütün mesajlar AES-128 ile şifreleniyor. Aynı mesajı iki modda da gönderip aradaki farkı Wireshark ile inceledik.

AES anahtarını karşı tarafa ulaştırmak için dört yöntem yazdık: RSA-2048, Diffie-Hellman, ECDH (P-256) ve post-kuantum ML-KEM-768 (Kyber). Bu yöntemler veriyi şifrelemiyor, sadece AES anahtarının iki tarafta da oluşmasını sağlıyor.

Uygulamadaki kriptografik algoritmaları (AES, SHA-256, HMAC, HKDF, SHA-3, RSA-OAEP, DH, ECDH, ML-KEM) hazır kütüphane kullanmadan Python ile kendimiz kodladık. Hazır kütüphaneyi (PyCryptodome) yalnızca kendi AES çıktımızı kontrol eden karşılaştırma betiğinde kullandık. Rastgele sayılar için Python'un `secrets` modülünden yararlandık.

## 2. Sistem Mimarisi

Sistem bir sunucu ve en fazla iki istemciden oluşuyor. İstemciler birbirine doğrudan bağlanmıyor, her mesaj önce sunucuya gidiyor. Sunucu metni ekrana yazıyor, dosyayı klasöre kaydediyor ve içeriği diğer istemciye iletiyor.

```
İstemci 1  <--- TCP 5000 --->  Sunucu  <--- TCP 5000 --->  İstemci 2
 (anahtar 1)            anahtar 1 | anahtar 2             (anahtar 2)
```

**Tablo 1.** Projedeki ana bileşenler

| Bileşen | Dosya | Görevi |
| --- | --- | --- |
| Sunucu | `Server/server.py` | Bağlantı, el sıkışma, mesaj ve dosya iletimi |
| İstemci çekirdeği | `Client/client_core.py` | Bağlanma, gönderme, alma |
| Arayüzler | `Client/gui.py`, `Client/client.py` | Masaüstü arayüzü ve komut satırı istemcisi |
| Protokol | `common/protocol.py` | Çerçevelerin oluşturulması ve okunması |
| Güvenli kanal | `common/secure_channel.py` | Anahtar türetme, şifreleme, MAC, sıra numarası |
| Anahtar değişimi | `crypto/kex/` | RSA, DH, ECC ve Kyber sınıfları |
| Temel algoritmalar | `crypto/` | AES, SHA-256, HMAC, HKDF, SHA-3, sayı teorisi |

Ağ tarafında Python'un `asyncio` kütüphanesini kullandık. TCP bir bayt akışı olduğu için mesajın nerede bittiğini anlamak gerekiyor. Bunun için her mesajı şu biçimde bir çerçeveye koyduk:

```
toplam uzunluk (4 bayt) | başlık uzunluğu (2 bayt) | JSON başlık | veri
```

Mesajın türü başlıktaki `type` alanında yazıyor. Türler `HELLO`, `ACK`, `TEXT`, `FILE_CHUNK`, `ERROR`, `KEX_SERVER`, `KEX_CLIENT` ve `SECURE` şeklinde. Dosyalar 64 KB'lık parçalara bölünüyor ve en fazla 50 MB'lık dosya gönderilebiliyor.

Dört anahtar yöntemi de aynı arayüzü (`KeyExchange`) kullanıyor: `server_start`, `client_respond` ve `server_finish`. Bu sayede sunucu ve istemci kodunu her yöntem için ayrı ayrı yazmadık, yöntem adını değiştirmek yeterli oluyor.

## 3. Güvenli Mod Akışı

Kullanıcı arayüzde "Güvenli" modu ve anahtar yöntemini seçip bağlandığında şu adımlar gerçekleşiyor:

1. İstemci `HELLO` mesajı ile adını, modu ve seçtiği yöntemi gönderir.
2. Sunucu seçilen yöntem için `server_start` çağırır ve açık anahtar bilgisini `KEX_SERVER` ile yollar.
3. İstemci `client_respond` ile kendi cevabını ve 16 baytlık ortak anahtarı üretir. Cevabı `KEX_CLIENT` ile gönderir.
4. Sunucu `server_finish` ile aynı 16 baytlık anahtarı elde eder.
5. İki taraf bu anahtardan HKDF-SHA-256 ile iki ayrı anahtar türetir: şifreleme için 16 bayt, HMAC için 32 bayt. Türetmede yöntem adı ile iki anahtar değişim mesajının SHA-256 özeti tuz olarak kullanılır.
6. Sunucu ilk şifreli mesaj olarak `ACK` gönderir. İstemci bunu açabiliyorsa anahtarlar aynıdır ve bağlantı kurulmuş olur. Arayüzün iki moddaki hali Şekil 1'de görülüyor.

![Güvensiz modda arayüz](gorseller/arayuz_guvensiz.png) ![Şekil 1. Arayüz: solda güvensiz mod, sağda Kyber ile güvenli mod. Alt kısımda seçilen mod, güvenli modda ayrıca el sıkışma süresi ve anahtar parmak izi görülüyor.](gorseller/arayuz_guvenli.png)

Bundan sonra her mesaj `SECURE` çerçevesi içinde gidiyor. Gerçek başlık da (mesaj türü, dosya adı) şifrelenen kısmın içinde kalıyor. Çerçevenin veri bölümü şöyle:

```
sıra no (8 bayt) | IV (16 bayt) | AES-128-CBC şifreli metin | HMAC (32 bayt)
```

Gönderirken önce şifreleme yapılıyor, sonra HMAC hesaplanıyor (Encrypt-then-MAC). Her mesajda yeni bir rastgele IV üretiliyor. Alıcı önce HMAC'i, sonra sıra numarasını kontrol ediyor, ikisi de doğruysa şifreyi çözüyor. HMAC hesabına mesajın yönü de katılıyor. Böylece bozulmuş, tekrar gönderilmiş ya da ters yönde geri yollanmış bir mesaj reddediliyor.

Her istemcinin anahtarı ayrı. Sunucu gelen mesajı gönderenin anahtarıyla açıyor, alıcının anahtarıyla yeniden şifreliyor. Yani sistem uçtan uca şifreli değil, sunucu mesajın açık halini görüyor. İki istemcinin aynı modda olması da zorunlu, farklı modda bağlanmaya çalışan ikinci istemci reddediliyor.

## 4. Anahtar Dağıtım Yöntemleri

### 4.1 Projede kullanılan yöntemler

**ML-KEM-768 (Kyber).** Arayüzde ve komut satırı istemcisinde varsayılan yöntem budur. Sunucu bir kapsülleme anahtarı gönderiyor, istemci bununla 32 baytlık bir ortak sır üretip şifreli metin olarak geri yolluyor. Bu sırrın ilk 16 baytını anahtar olarak alıyoruz. Güvenliği Module-LWE problemine dayanıyor ve bu problemi verimli çözen bir kuantum algoritması bilinmiyor. Kodumuzu NIST'in 80 ACVP test vektörüyle denedik, hepsi geçti.

**RSA-2048.** Sunucu 1024 bitlik iki asal sayıdan anahtar çifti üretip açık anahtarı (n, e) yolluyor. İstemci rastgele 16 baytlık anahtarı c = m^e mod n işlemiyle şifreliyor, sunucu özel anahtar d ile m = c^d mod n hesaplayarak açıyor. Şifrelemeden önce OAEP dolgusu uyguluyoruz, çünkü dolgusuz RSA aynı girdiye hep aynı çıktıyı verir. Asalları Miller-Rabin testiyle buluyoruz.

**Diffie-Hellman.** RFC 3526'daki 2048 bitlik grup 14'ü kullanıyoruz (g = 2). İki taraf açık değerlerini değiştirip aynı ortak sırrı hesaplıyor, bu sır HKDF'ten geçirilip 16 bayta indiriliyor.

**ECDH P-256.** Mantığı DH ile aynı, ama işlemler eliptik eğri üzerinde yapılıyor. Karşıdan gelen noktanın gerçekten eğri üzerinde olup olmadığını kontrol ediyoruz.

**Tablo 2.** Yöntemlerin karşılaştırması (10 ölçümün ortalaması, Python 3.10, Windows 11)

| Yöntem | Anahtar üretme (ms) | Anahtar değişimi (ms) | Sunucu + istemci mesajı (bayt) | Kuantuma dayanıklı mı? |
| --- | --- | --- | --- | --- |
| RSA-2048 | 1256,37 | 29,64 | 260 + 256 = 516 | Hayır |
| DH-2048 | 2,93 | 13,63 | 256 + 256 = 512 | Hayır |
| ECDH P-256 | 14,01 | 45,70 | 65 + 65 = 130 | Hayır |
| ML-KEM-768 | 29,28 | 68,39 | 1184 + 1088 = 2272 | Evet |

En yavaş olan RSA anahtar üretimi, çünkü büyük asal sayı aranıyor. Süre şansa bağlı olduğu için ölçümler 737 ms ile 2489 ms arasında değişti. En az veriyi ECDH, en çok veriyi ML-KEM gönderiyor. RSA'da 16 baytlık anahtarın 256 bayta çıkmasının nedeni ise sonucun her zaman n sayısı kadar, yani 2048 bit yer kaplaması. RSA'yı bu yüzden veri için değil, sadece anahtar taşımak için kullandık.

RSA, DH ve ECDH'nin dayandığı problemler, yeterince büyük bir kuantum bilgisayarda Shor algoritmasıyla çözülebilir. Kyber'i bu nedenle varsayılan yaptık.

### 4.2 Alternatif yöntemler

**Tablo 3.** Uygulamadığımız alternatifler

| Yöntem | Nasıl çalışır? | Neden kullanmadık? |
| --- | --- | --- |
| Önceden paylaşılmış anahtar | Anahtar taraflara baştan elle verilir | Anahtar değişimini göstermek istedik. Anahtar sızarsa eski mesajlar da açılır |
| Anahtar dağıtım merkezi (ör. Kerberos) | Güvenilir bir merkez oturum anahtarı verir | Ek bir sunucu gerektirir, iki istemci için gereksiz |
| Sertifikalı anahtar değişimi (ör. TLS) | Açık anahtar imzalanır, taraf doğrulanır | Sertifika altyapısı proje kapsamı dışında kaldı |
| Hibrit değişim (ör. ECDH + ML-KEM) | İki yöntemin sırrı birleştirilir | Yöntemleri ayrı ayrı karşılaştırmak istedik |

Bizim anahtar değişimimizde kimlik doğrulama yok. Ağa aktif olarak giren biri sunucu gibi davranıp araya girebilir (MITM). Bunu önlemek için tablodaki sertifikalı yöntem gibi bir çözüm eklemek gerekir.

## 5. Manuel AES

AES-128'i `crypto/aes.py` dosyasında kütüphanesiz yazdık. Güvenli modda mesajları şifreleyen kod da budur, ayrı bir deneme kodu değildir. 16 baytlık blok üzerinde 10 tur çalışıyor:

- **Anahtar genişletme:** 16 baytlık anahtardan 11 tur anahtarı (176 bayt) üretilir.
- **SubBytes:** Her bayt S-box tablosundaki karşılığıyla değiştirilir.
- **ShiftRows:** Satırlar sırayla 0, 1, 2 ve 3 bayt sola kaydırılır.
- **MixColumns:** Sütunlar GF(2^8) üzerinde sabit bir matrisle çarpılır. Son turda bu adım yoktur.
- **AddRoundKey:** Durum, o turun anahtarıyla XOR'lanır.

FIPS 197 standardındaki örneği kendi kodumuzda çalıştırıp ilk turun ara değerlerini yazdırdık:

**Tablo 4.** İlk turun ara değerleri (kendi kodumuzun çıktısı)

| Adım | Değer (hex) |
| --- | --- |
| Anahtar | `000102030405060708090a0b0c0d0e0f` |
| Açık metin | `00112233445566778899aabbccddeeff` |
| Başlangıç AddRoundKey | `00102030405060708090a0b0c0d0e0f0` |
| SubBytes | `63cab7040953d051cd60e0e7ba70e18c` |
| ShiftRows | `6353e08c0960e104cd70b751bacad0e7` |
| MixColumns | `5f72641557f5bc92f7be3b291db9f91a` |
| 1. tur anahtarı | `d6aa74fdd2af72fadaa678f1d6ab76fe` |
| 1. tur sonu | `89d810e8855ace682d1843d8cb128fe4` |
| 10. tur sonu (şifreli metin) | `69c4e0d86a7b0430d8cdb78070b4c55a` |

Son değer standarttaki sonuçla aynı. MixColumns adımının kodu şu şekilde:

```
state[i]     = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
state[i + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
state[i + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
state[i + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
```

Bir bloktan uzun mesajlar için CBC modunu ve PKCS#7 dolgusunu da yazdık. `Manual_AES/compare.py` betiği aynı anahtar, IV ve metni hem bizim koda hem PyCryptodome'a veriyor. 35 baytlık "Cipher Forge manual AES comparison." metni 13 bayt dolguyla 48 bayta tamamlanıyor ve iki taraftan da aynı şifreli metin çıkıyor:

```
0be0fe30b93b196d5ed2a5ecb28a8b36237033170ee7ecc2
9df889556626bded2d8945a36acba89b3ed07f78fcceaf8e
```

**Tablo 5.** Manuel AES ile PyCryptodome arasındaki farklar

| Konu | Manuel AES | PyCryptodome 3.24.1 |
| --- | --- | --- |
| Şifreli metin | Aynı | Aynı |
| PKCS#7 dolgusu | `cbc_encrypt` kendisi ekliyor | Şifrelemeden önce ayrıca eklemek gerekiyor |
| 64 KB şifreleme süresi | yaklaşık 341 ms | yaklaşık 0,2 ms |
| Yan kanal koruması | Yok | Bu projede incelemedik |

Sonuçlar aynı, asıl fark hızda. Bizim kod her baytı Python'da tek tek işliyor, kütüphane ise derlenmiş kod kullanıyor. Çıktının aynı olması için anahtar, IV, mod ve dolgunun da aynı olması gerekiyor. Birini değiştirince (örneğin CBC yerine ECB) sonuç tamamen farklı çıktı.

## 6. Wireshark Analizi

Kayıtları 15 Aralık 2026'da, sunucu ve iki istemci aynı bilgisayardayken loopback (127.0.0.1) üzerinden aldık. Bu yüzden kaynak ve hedef adresleri aynı görünüyor. `captures/` klasöründe bir güvensiz, dört güvenli kayıt var. Hepsinde aynı metni ve aynı küçük PDF'yi gönderdik. Sonra bütün kayıtlarda metni, PDF imzasını ve dosya adını arattık:

**Tablo 6.** Aranan ifadenin geçtiği paket sayısı

| Kayıt | Toplam paket | Mesaj metni | `%PDF` | Dosya adı | `SECURE` |
| --- | --- | --- | --- | --- | --- |
| insecure | 34 | 2 | 2 | 2 | 0 |
| secure_kyber | 42 | 0 | 0 | 0 | 8 |
| secure_rsa | 42 | 0 | 0 | 0 | 8 |
| secure_dh | 42 | 0 | 0 | 0 | 8 |
| secure_ecc | 42 | 0 | 0 | 0 | 8 |

Güvensiz modda her ifadenin iki pakette geçmesi normal: biri istemciden sunucuya, diğeri sunucudan alıcıya giden paket.

![Şekil 2. Güvensiz mod, 15 numaralı paket. Sağ altta mesajın açık hali okunuyor.](gorseller/wireshark_guvensiz.png)

Şekil 2'deki güvensiz kayıtta mesaj türü, "Merhaba Cipher Forge - bu mesaj Wireshark testidir" metni doğrudan okunuyor. Dosyanın gönderildiği pakette de dosya adı ve PDF'nin içeriği açık. Ağı dinleyen biri dosyayı paketten çıkarıp kaydedebilir.

![Şekil 3. Güvenli mod (Kyber), 23 numaralı paket. Aynı mesajın şifreli hali.](gorseller/wireshark_guvenli_kyber.png)

Şekil 3'teki güvenli kayıtta sadece `{"type":"SECURE"}` yazısı okunuyor, ardından sıfır olan sıra numarası ve rastgele görünen baytlar geliyor. İki görüntüde de `tcp.port == 5000 && tcp.len > 0` filtresini kullandık.

**Tablo 7.** Kayıtlardaki TCP veri boyutları (bayt) ve ilk istemcinin el sıkışma süresi

| Kayıt | KEX_SERVER | KEX_CLIENT | Metin mesajı | PDF mesajı | El sıkışma (ms) |
| --- | --- | --- | --- | --- | --- |
| insecure | - | - | 111 | 343 | - |
| secure_kyber | 1211 | 1115 | 191 | 431 | 142,8 |
| secure_rsa | 287 | 283 | 191 | 431 | 1893,5 |
| secure_dh | 283 | 283 | 191 | 431 | 48,8 |
| secure_ecc | 92 | 92 | 191 | 431 | 101,4 |

Şifreli mesajın boyutu anahtar yöntemine göre değişmiyor, çünkü veriyi her durumda AES şifreliyor. Yöntem sadece el sıkışma paketlerini etkiliyor. Metin mesajının 111 bayttan 191 bayta çıkması da hesapla uyuşuyor: 1 bayt dolgu, 8 bayt sıra numarası, 16 bayt IV, 32 bayt HMAC ve 23 bayt dış başlık, toplam 80 bayt.

Şifreleme her şeyi gizlemiyor. IP adresleri, portlar, paket zamanları ve mesajın yaklaşık boyutu hâlâ görünüyor. `HELLO` mesajı da açık gittiği için kullanıcı adı ve seçilen yöntem okunabiliyor.

## 7. Karşılaşılan Sorunlar ve Çözümler

**Tablo 8.** Geliştirme sırasında karşılaştığımız başlıca sorunlar

| Sorun | Çözüm |
| --- | --- |
| Bir istemcinin el sıkışması sürerken diğeri mesaj atınca sunucu henüz hazır olmayan kanala yazmaya çalışıyor ve bağlantı kopuyordu | İstemci, el sıkışma bitene kadar mesaj iletilecekler listesine alınmıyor. Ayrıca 30 saniyelik zaman aşımı ekledik |
| RSA anahtarı üretilirken (yaklaşık 1 saniye) sunucu diğer işlemlere cevap veremiyordu | Anahtar üretimini ayrı bir iş parçacığına taşıdık |
| Sunucudan `ERROR` gelince istemcinin dinleme görevi hata verip kapanıyordu | Hata artık yakalanıyor, nedeni kullanıcıya gösteriliyor |
| Dosya aktarımında boyut ve parça kontrolü yoktu | 50 MB sınırı, 64 KB parça sınırı ve tekrarlanan parça kontrolü ekledik |
| AES çok yavaştı | Tur anahtarlarını mesaj başına bir kez üretip MixColumns çarpımlarını tablodan okuduk. 64 KB şifreleme yaklaşık 1189 ms'den 341 ms'ye indi |
| RSA ve DH nesneleri işlem bittikten sonra yeniden başlatılabiliyordu | Nesneleri tek kullanımlık yaptık ve bunun için test yazdık |
| Wireshark 5000 portunu başka bir protokol (GSM RSL) sanıp paketleri "Malformed" gösteriyordu | Paketler bozuk değildi. O protokol çözücüsünü kapatınca paketler düz TCP olarak göründü |

Çözemediğimiz konu, güvenli modda büyük dosyaların yavaş gitmesi. Dosya yolda iki kez şifrelenip iki kez çözülüyor ve her şey saf Python ile çalışıyor. Ölçümümüzde 256 KB'lık PDF 10,1 saniyede, 1 MB'lık PDF 38,8 saniyede ulaştı.

## 8. Sonuç

Projenin sonunda metin ve PDF gönderebilen, dört farklı anahtar yöntemiyle çalışan bir güvenli haberleşme uygulaması elde ettik. Wireshark kayıtlarında güvensiz moddaki verinin tamamen okunduğunu, güvenli modda ise içeriğin ve dosya adının görünmediğini gördük. Kendi yazdığımız AES, standarttaki örnekle ve PyCryptodome ile aynı sonucu verdi.

Rapor hazırlanırken projedeki 179 otomatik testi Windows'ta yeniden çalıştırdık, 178'i geçti. Kalan test arayüzdeki "Klasörde göster" düğmesinin macOS davranışını deniyor. Windows'ta dosya yolu ters eğik çizgiyle yazıldığı için beklenen yolla eşleşmiyor. Kriptografi ve ağ testlerinin hepsi başarılı.

Projenin eksikleri de var. Anahtar değişiminde kimlik doğrulama yok, sunucu mesajları görebiliyor ve kod yan kanal saldırılarına karşı korumalı değil. Kuantum dayanıklılığı da yalnızca Kyber seçildiğinde ve anahtar dağıtımı için geçerli. Proje devam ederse ilk olarak sunucunun kimliğini doğrulayan bir imza eklemek ve dosya aktarımını hızlandırmak istiyoruz. Elle yazdığımız kod öğrenmek için faydalı oldu, ama gerçek bir üründe denenmiş kütüphaneler kullanılmalı.

## 9. Görev Dağılımı

Aşağıdaki tabloyu README dosyasından ve GitHub commit geçmişinden çıkardık.

**Tablo 9.** Görev dağılımı

| Üye | Yaptığı işler |
| --- | --- |
| İsmail Enes Ertaş | Ağ protokolü, sunucu, istemci çekirdeği ve komut satırı istemcisi, SHA-3, ML-KEM-768 (Kyber), ortak anahtar arayüzü, benchmark, Wireshark kayıtları, birleştirme |
| Nehir Buket Polat | Sayı teorisi (modüler üs, Miller-Rabin, asal üretimi), RSA anahtar üretiminin ilk sürümü, RSA ve DH düzeltmeleri ile testleri, masaüstü arayüzünün düzeni ve son hali |
| Reyyan Gezici | AES-128 (CBC, PKCS#7) ve hızlandırılması, SHA-256, HMAC, HKDF, ECDH P-256, güvenli kanal, RSA-OAEP ve DH'nin ilk sürümü, arayüzün ilk sürümü, AES karşılaştırma betiği |

## 10. Ekler

**Ek A. Çalıştırma komutları**

```
pip install -r requirements.txt
python Server/server.py --host 0.0.0.0 --port 5000
python Client/gui.py --host <SUNUCU_IP> --name ali  --mode secure --kex KYBER
python Client/gui.py --host <SUNUCU_IP> --name veli --mode secure --kex KYBER
python -m unittest discover -s tests
python Manual_AES/compare.py
```

**Ek B. Görüntüler ve ölçümler hakkında not**

Şekil 1-3 bu rapor hazırlanırken alındı. Wireshark görüntüleri `captures/` klasöründeki 15 Aralık kayıtlarının açılmış halidir. Tablo 2 `benchmark/results.csv` dosyasından, 256 KB ve 1 MB aktarım süreleri projedeki `RAPOR.md` dosyasından alındı. 64 KB AES süreleri rapor sırasında aynı bilgisayarda ölçülen 5 denemenin ortancasıdır.

**Ek C. Kaynaklar**

- NIST FIPS 197, Advanced Encryption Standard (AES)
- NIST SP 800-38A, Recommendation for Block Cipher Modes of Operation
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard
- NIST FIPS 180-4, Secure Hash Standard ve FIPS 202, SHA-3 Standard
- RFC 8017, PKCS #1: RSA Cryptography Specifications Version 2.2
- RFC 3526, More Modular Exponential (MODP) Diffie-Hellman Groups for IKE
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication
