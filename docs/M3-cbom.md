# M3 — CBOM çıktısı (CycloneDX 1.6)

M3, tarayıcıya bir **envanter geçişi** ekler: kodda geçen tüm kriptografik
varlıklar — güvenli olanlar da dahil — toplanır ve CycloneDX 1.6 CBOM belgesi
olarak yazılır. Beş kuralın davranışı değişmedi (bkz. [Gerileme kontrolü](#gerileme-kontrolü)).

```
cryptoscan cbom <klasör> --out cbom.json
```

## 1. Envanter geçişi

Envanter, kurallardan **ayrı** bir geçiştir. Aynı Roslyn derlemesi ve aynı
semantic model'ler üzerinde, kurallar bittikten sonra çalışır; bulguları
yalnızca varlıklarla eşleştirmek için okur. Varsayılan olarak kapalıdır
(`ScanRequest.CollectInventory`), `cryptoscan scan` ve `tools/Evaluate` onu
çalıştırmaz.

Geçiş iki aşamalıdır:

1. **Tanıtım** — algoritmanın koda *girdiği* yerler: nesne oluşturma
   (`new HMACSHA256(key)`), fabrika ve tek seferlik statik çağrılar
   (`Aes.Create()`, `SHA256.HashData(..)`), çerçeveden algoritma döndüren üyeler
   (`cert.GetRSAPrivateKey()`, `Random.Shared`), adıyla seçim
   (`CryptoConfig.CreateFromName("3DES")`), temsilci olarak geçen fabrikalar
   (`["legacy"] = SHA1.Create`) ve tip argümanları (`Sign<HMACSHA256>(..)`).
2. **Yapılandırma ve kullanım** — birinci aşamada bir değişkene/alana bağlanmış
   örnekler üzerindeki `Mode`/`Padding`/`KeySize` atamaları ve
   `ComputeHash`/`CreateEncryptor`/`SignData` gibi çağrılar. Parametreler
   buradan okunur, konumlar da varlığın kanıtına eklenir.

İkinci aşama birinciden sonra ve **tüm dosyalar için** çalışır: bir alan bir
dosyada oluşturulup başka bir dosyada yapılandırılabilir. Nesne bu derlemede
hiç oluşturulmuyorsa (metot parametresi olarak geliyorsa) ve üzerinde gerçek
bir parametre ataması varsa, varlık alıcının **tipinden** açılır — böylece
`void Configure(Aes aes) => aes.Mode = CipherMode.ECB;` de envantere girer.

Tespit tamamen sembol çözümlemesine dayanır; kaynak metninde algoritma adı
aranmaz. Tip tablosu taban zinciri yukarı yürünerek eşleşir, yani
`AesManaged → Aes`, `SHA1Managed → SHA1` ve hedef kodun kendi türettiği
sınıflar da çözümlenir. Bunun bir kontrolü: `cryptoscan cbom src` — tarayıcının
kendi kaynağı, içinde düzinelerce algoritma adı metni geçmesine rağmen
**0 varlık** verir.

### Parametrelerin geriye izlenmesi

Mod, dolgu ve anahtar boyu sabit değerden okunur; değerin tipi gerçekten
`CipherMode`/`PaddingMode` olmalı ve enum üyesinin adı sembolden gelmelidir.
Değer başka bir yerde yazılmışsa oraya kadar izlenir:

```csharp
private const CipherMode Legacy = CipherMode.ECB;   // ← mod burada yazılıyor
...
aes.Mode = Legacy;                                  // ← burada veriliyor
```

İzlenen yollar: bildirim başlatıcısı, bildiren tip içindeki atamalar ve kaynak
koddaki metot/özellik dönüşleri (derinlik 4). Bu, yalnızca envanterin
doğruluğunu değil **bulgu bağlantısını** da düzeltir: CRY002 ECB'yi `Legacy`
bildiriminin satırında bildirir, o satır da varlığın kanıtına girdiği için
bulgu AES varlığına bağlanır.

### Varlık kimliği ve birleştirme

Kimlik = aile + ilkel + mod + dolgu + anahtar boyu + eğri + yineleme sayısı.

- Aynı yapılandırmanın on yerde kullanılması **tek varlıktır** (on konum).
- `AES-256-CBC` ile `AES-ECB` **ayrı varlıklardır**.

Her konum `evidence.occurrences` altında dosya, satır, karakter konumu,
çevreleyen üye adı ve ilişkisiyle (`algoritma burada seçiliyor` /
`parametre burada veriliyor` / `algoritma burada kullanılıyor`) verilir.

## 2. Kuantum durumu

Her varlık bir kuantum durumu taşır:

| Durum | Anlamı | Örnek |
|---|---|---|
| `quantum-resistant` (kuantuma dayanıklı) | Bilinen kuantum saldırısı pratik bir kırılma vermiyor | AES, SHA-256+, HMAC-SHA256+, PBKDF2, HKDF, CSPRNG, ML-KEM/ML-DSA |
| `quantum-vulnerable` (kuantuma dayanıksız) | Shor algoritmasıyla kırılır | RSA, DSA, ECDSA, ECDH |
| `classically-weak` (klasik olarak zayıf) | Kuantumu beklemeden, bugün zayıf | MD5, SHA-1, DES, TripleDES, RC2, PBKDF1, **ECB modu**, `System.Random`, koda gömülü anahtar malzemesi |
| `unknown` (belirlenemedi) | Algoritma koddan belirlenemiyor | `HashAlgorithm.Create(adDegiskeni)`, `SymmetricAlgorithm` tipli parametre |

Dördüncü değer bilinçli: algoritmanın çalışma anında seçildiği yerleri sessizce
atmak, denetim yapan kişiden bilgi saklamak olurdu. CycloneDX de
`primitive: unknown` değerini bunun için tanımlar.

İki not:

- **ECB, algoritmayı değil yapılandırmayı zayıflatır.** `AES-ECB` bu yüzden
  `classically-weak`'tir, ama `classicalSecurityLevel`/`nistQuantumSecurityLevel`
  alanları anahtar arama gücünü (128/1) anlatmaya devam eder: bu sayılar ilkeli
  tarif eder, ECB'nin yapısal kusurunu değil. Kusuru taşıyan yer
  `cryptoscan:quantumStatus` ve `cryptoscan:finding=CRY002`.
- **RSA-1024 `quantum-vulnerable` kalır**, `classically-weak` olmaz: geçiş
  kararı için belirleyici olan aile, zayıflığın derecesi ise
  `classicalSecurityLevel` (1024 bit → 80) ile verilir.

**Riskli varlık** = bir kural bulgusu üretmiş **ya da** zayıf/dayanıksız
sınıflandırılmış varlık. Kuantuma dayanıksız varlıklar bu kümenin alt kümesidir.

## 3. CycloneDX 1.6 eşlemesi

| Model | CycloneDX 1.6 |
|---|---|
| Varlık | `components[]` içinde `type: "cryptographic-asset"` |
| `Name` / `BomRef` | `name` / `bom-ref` |
| `AssetType` | `cryptoProperties.assetType` (`algorithm`, `related-crypto-material`) |
| `Primitive` | `algorithmProperties.primitive` |
| `Mode` / `Padding` | `algorithmProperties.mode` / `.padding` |
| `KeySizeBits` ya da `Curve` | `algorithmProperties.parameterSetIdentifier`, eğri ayrıca `.curve` |
| `Functions` | `algorithmProperties.cryptoFunctions` |
| `ClassicalSecurityLevel` | `algorithmProperties.classicalSecurityLevel` |
| `NistQuantumSecurityLevel` | `algorithmProperties.nistQuantumSecurityLevel` |
| `Oid` | `cryptoProperties.oid` |
| `MaterialType` | `cryptoProperties.relatedCryptoMaterialProperties.type` |
| `Occurrences` | `evidence.occurrences[]` (`location`, `line`, `offset`, `symbol`, `additionalContext`) |
| Uygulama → varlık | `dependencies[]` grafiği |

Şemada karşılığı olmayan iki bilgi `cryptoscan:` önekli `properties`
çiftleriyle taşınır (CycloneDX özellikleri yinelenen ada izin verir):

| Özellik | Değer |
|---|---|
| `cryptoscan:quantumStatus` | `quantum-resistant` / `quantum-vulnerable` / `classically-weak` / `unknown` |
| `cryptoscan:quantumStatusLabel` | Türkçe karşılığı |
| `cryptoscan:atRisk` | `true` / `false` |
| `cryptoscan:family` | Parametresiz aile adı (`AES`, `RSA`) |
| `cryptoscan:modeName` / `:paddingName` | Kodda yazılan hâli (`ECB`, `PKCS1-v1.5`, `PSS`, `CTS`) |
| `cryptoscan:iterations` | PBKDF2 yineleme sayısı |
| `cryptoscan:finding` | İlişkili kural kimliği — her kural için bir çift |
| `cryptoscan:findingSeverity` | En yüksek önem derecesi |

Kuantum durumu ayrıca bileşen `tags` dizisine de yazılır (`quantum-vulnerable`,
`at-risk`), böylece başka araçlarda süzülebilir.

Belge düzeyinde: `metadata.lifecycles = [pre-build]` (çıktı kaynak koddan
üretiliyor), `metadata.tools.components` içinde aracın kendisi,
`metadata.component` taranan uygulama, `metadata.properties` içinde özet
sayılar. Seri numarası her çalıştırmada yeni bir UUID'dir; `--serial` ile
sabitlenirse çıktı yinelenebilir olur (`bom-ref`'ler ve sıralama zaten kararlı).

### Anahtar malzemesi

Koda gömülü anahtarlar bir algoritma satırında değil, değerin yazıldığı satırda
durur. Bu yüzden CRY003 bulguları ayrıca `related-crypto-material` varlıklarına
dönüştürülür; malzemenin türü (anahtar, gizli anahtar, IV, nonce, salt, tohum,
parola, token, kimlik bilgisi) bulgunun durduğu yerdeki bildirim/atama adından
sınıflandırılır. Aynı anahtar hem kendi varlığı olarak hem de kullanıldığı
algoritmanın bulgusu olarak görünür — ikisi de doğrudur.

## 4. Şema doğrulaması

`CbomSchemaTests`, çıktıyı **resmî** CycloneDX 1.6 JSON şemasıyla doğrular.
Şema dosyaları depoda değiştirilmemiş kopya olarak tutulur
(`tests/CryptoScan.Tests/Schemas/`, kaynak ve SHA-256 özetleri için
`Schemas/KAYNAK.md`), bu yüzden test ağ erişimi gerektirmez ve "bizim
yorumumuza uyuyor mu" değil "spesifikasyona uyuyor mu" sorusunu yanıtlar.
Doğrulayıcı: `JsonSchema.Net` (MIT), draft-07.

Testler yalnızca geçerli belgeleri değil, doğrulayıcının **gerçekten
doğruladığını** da sınar: şema dışı bir `primitive` değeri ve zorunlu `name`
alanı eksik bir bileşen reddedilmelidir. Bu olmadan "geçerli" sonucu bir şey
söylemez.

## 5. Demo

```
dotnet run --project src/CryptoScan.Cli -- cbom tests/CorpusV2/Realistic
```

```
AES-ECB                              block-cipher           klasik olarak zayıf    9 konum  CRY002
DES                                  block-cipher 56 bit    klasik olarak zayıf    1 konum  CRY001
HMAC-MD5                             mac                    klasik olarak zayıf    2 konum  CRY001
HMAC-SHA1                            mac                    klasik olarak zayıf    3 konum  CRY001,CRY003
Koda gömülü IV                       initialization-vector  klasik olarak zayıf    1 konum  CRY003
Koda gömülü anahtar                  key                    klasik olarak zayıf    1 konum  CRY003
Koda gömülü gizli anahtar            secret-key             klasik olarak zayıf    1 konum  CRY003
RC2                                  block-cipher           klasik olarak zayıf    1 konum  CRY001
SHA-1                                hash                   klasik olarak zayıf    1 konum  CRY001
System.Random                        drbg                   klasik olarak zayıf    8 konum  -
ECDSA-nistP256                       signature              kuantuma dayanıksız    2 konum  CRY005
RSA                                  pke                    kuantuma dayanıksız    1 konum  CRY005
RSA                                  pke PSS                kuantuma dayanıksız    2 konum  CRY005
Belirlenemeyen simetrik şifreleyici  block-cipher           belirlenemedi          3 konum  CRY003
AES                                  block-cipher           kuantuma dayanıklı     9 konum  -
AES-CBC                              block-cipher           kuantuma dayanıklı     7 konum  -
CSPRNG                               drbg                   kuantuma dayanıklı     3 konum  -
HMAC-SHA256                          mac                    kuantuma dayanıklı     7 konum  CRY003
PBKDF2                               kdf                    kuantuma dayanıklı     1 konum  -
SHA-256                              hash                   kuantuma dayanıklı     8 konum  -

10 dosya tarandi, 15 bulgu (3055 ms)
Toplam varlik: 20   Riskli: 15   Kuantuma dayaniksiz: 3
  (klasik olarak zayif: 10, kuantuma dayanikli: 6, toplam konum: 71)
```

Okunması gereken iki satır:

- **`System.Random`, 8 konum, bulgu yok.** CRY004 yalnızca değer anahtar
  malzemesine aktığında bulgu üretir. Envanter ise kriptografik olmayan
  üretecin kodda nerede geçtiğini bulgu olmadan da gösterir — envanterin
  kural motorunun üstüne kattığı değer tam olarak budur.
- **`HMAC-SHA256`, bulgu CRY003.** Algoritma sağlam, anahtarı koda gömülü.
  Varlık ve sorun ayrı ayrı görünür.

Tüm `tests/CorpusV2` (60 dosya): 39 varlık, 28 riskli, 8 kuantuma dayanıksız,
244 konum.

## 6. Gerileme kontrolü

Beş kuralın davranışı değişmedi; `ScanRequest.CollectInventory` kapalıyken
envanter geçişi hiç çalışmaz ve açıkken de bulguları değiştirmez (bunun ayrı
bir birim testi var).

| Ölçüm | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|
| v1 (`tests/Corpus`, 44 etiket) | 1.000 | 1.000 | **1.000** |
| v2 (`tests/CorpusV2`, 53 etiket) | 1.000 | 0.774 | **0.872** |

İkisi de M3 öncesiyle birebir aynı (v2 için TP 41 / FP 0 / FN 12). Birim test
sayısı 145 → 211.

> Hatırlatma: her iki corpus da artık geliştirme kümesidir. Yeni bir kör ölçüm
> için ayrı bir oturumda üretilmiş üçüncü bir küme (v3) gerekir.

## 7. Kapsam dışı

- **Sertifika ve protokol varlıkları.** CycloneDX `certificate` ve `protocol`
  varlık türlerini de tanımlar; bu sürüm yalnızca `algorithm` ve
  `related-crypto-material` üretir. `X509Certificate2` kullanımında
  sertifikanın kendisi değil, ondan alınan anahtar (`cert.GetRSAPrivateKey()`
  → RSA) envantere girer.
- **Kütüphane bağımlılıkları.** Envanter taranan kaynak koddan çıkar; NuGet
  paketlerinin içindeki kripto kullanımı görülmez.
- **RSA ilkeli her zaman `pke`.** RSA hem şifreleme hem imza için kullanılır;
  hangi işlem için kullanıldığı `cryptoFunctions` (`sign`, `verify`, `encrypt`)
  ve dolgu (`oaep`, `pkcs1v15`, `PSS`) alanlarından okunur.
- **Anahtar boyu yalnızca kodda yazıyorsa** raporlanır. `Aes.Create()` çağrısı
  .NET'te 256 bit anahtar üretir ama bu varsayılan çıkarım yapılmaz: envanter
  kodda olmayan bir şeyi söylemez.
