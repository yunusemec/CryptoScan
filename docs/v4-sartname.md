# Hold-Out Corpus v4 — Şartname

## 1. Amaç ve Kapsam
Bu şartname, C# kaynak kodundaki kriptografik zafiyetleri tespit eden statik analiz tarayıcılarının bağımsız ölçümü (hold-out değerlendirme) için üretilecek **Corpus v4** test kümesinin tasarım, etiketleme, derleme ve doğrulama kurallarını tanımlar.

Küme tamamen izole olarak hazırlanır; yalnızca .NET 8 temel sınıf kütüphanesine (BCL) dayanır, üçüncü parti paket içermez ve tüm kaynak dosyaları tek bir .NET kütüphane projesi (`CorpusV4Build`) altında sıfır derleme hatasıyla derlenir.

## 2. Kural Tanımları ve Satır İşaretleme Protokolü

Kural değerlendirmesi kullanım amacından bağımsızdır: test sınıfında gömülü anahtar yine `CRY003`'tür, protokol/önbellek uyumluluğu için kullanılan MD5 yine `CRY001`'dir. Yalnızca `CRY004` için güvenlik amacı belirleyicidir; güvenlikle ilgisi olmayan `System.Random` kullanımı ihlal sayılmaz.

| Kural | Kapsam | Satır Kuralı (`labels.csv`) |
|---|---|---|
| **CRY001** | Eski/kırık algoritmalar: `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2` (`HMACMD5` ve `HMACSHA1` dahil). | Algoritmanın oluşturulduğu veya adıyla seçildiği satır (`MD5.Create()`, `MD5.HashData(...)`, `HashAlgorithmName.SHA1`, metot grubu `SHA1.Create`, tip argümanı `Foo<HMACMD5>()`). |
| **CRY002** | Güvensiz blok şifreleme modu: ECB (`CipherMode.ECB`, `EncryptEcb`, `DecryptEcb`). | ECB değerinin koda girdiği satır (`CipherMode.ECB` ifadesi, sabit/alan bildirimi veya `EncryptEcb`/`DecryptEcb` çağrısı). Değerin sonradan atandığı `aes.Mode = x;` satırı etiketlenmez. |
| **CRY003** | Koda gömülü veya tahmin edilebilir anahtar, IV, nonce, salt, parola: kaynak kodda sabit değer, gizli olmayan verilerden türetilen anahtar, ayrılıp hiç doldurulmayan (tümü sıfır) tampon. | Tek gömülü literal → literal'in tanımlandığı satır (çok satırlı başlatıcıda bildirimin başladığı satır); parça birleştirme → birleştirmenin yapıldığı satır; hiç doldurulmayan tampon → tamponun ayrıldığı satır; gizli olmayan girdilerden türetim → türetimin yapıldığı satır. |
| **CRY004** | `System.Random` (veya alt sınıfı/sarmalayıcısı) ile üretilip güvenlik amaçlı kullanılan değerler: anahtar, IV, salt, token, parola, OTP, oturum kimliği, kurtarma/davet/cihaz kodu. | `Random` çıktısının üretildiği satır (`.Next(...)`, `.NextBytes(...)`, `.GetItems(...)`, `.NextInt64(...)`). |
| **CRY005** | Kuantuma dayanıksız asimetrik algoritmalar: `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman`. | Algoritmanın oluşturulduğu veya adıyla seçildiği satır (`RSA.Create()`, `new RSACryptoServiceProvider()`, `DSA.Create()`, `ECDsa.Create()`, `ECDiffieHellman.Create()`, metot grubu, tip argümanı). |

- Aynı satırda iki farklı kurala ait ihlal varsa manifestte her kural için ayrı bir satır açılır.
- Temiz dosyalar manifestte tek satırla `dosya,NONE,` biçiminde yer alır; başka satırı bulunmaz.

## 3. Boyut ve Dağılım Tablosu (Birebir Zorunlu)

| Klasör | Toplam Dosya | Temiz Dosya | Hatalı Dosya | Kural Etiketleri |
|---|---:|---:|---:|---|
| `CRY001` | 10 | 4 | 6 | `CRY001 × 8` |
| `CRY002` | 10 | 4 | 6 | `CRY002 × 6` |
| `CRY003` | 10 | 4 | 6 | `CRY003 × 6` |
| `CRY004` | 10 | 4 | 6 | `CRY004 × 6` |
| `CRY005` | 10 | 4 | 6 | `CRY005 × 8` |
| `Realistic` | 10 | 3 | 7 | `CRY001 × 4`, `CRY002 × 2`, `CRY003 × 3`, `CRY004 × 4`, `CRY005 × 3` |
| **Toplam** | **60** | **23** | **37** | **50** (`CRY001: 12`, `CRY002: 8`, `CRY003: 9`, `CRY004: 10`, `CRY005: 11`) |

- Kural klasörlerindeki (`CRY001`–`CRY005`) dosyalar yalnızca kendi kuralına ait ihlaller içerir; başka kuraldan tesadüfi ihlal (örneğin ECB dosyasında gömülü anahtar, RSA dosyasında SHA1, kırık özet dosyasında `System.Random`) bırakılmaz.

## 4. Zorunlu Gerçek Hayat Zorlukları ve Tuzaklar

1. **Adı gizli değer çağrıştıran yapılandırma/meta sabitleri (Negatif):** Adında `Key`, `Password`, `Secret` veya `Token` geçen ancak değeri HTTP başlığı, ayar yolu, SQL parametresi veya sözlük anahtarı olan string sabitleri; kriptografik işlem içeren dosyalarda da yer alır (`CRY003/GatewayHeaderOptions.cs`, `CRY003/ChunkCipher.cs`, `CRY003/CheckoutServiceTests.cs`, `CRY003/SecretStoreClient.cs`, `Realistic/*`).
2. **Veri akışından anlaşılan `System.Random` zafiyetleri (Pozitif):** Parola tuzu (`CRY004/CredentialHasher.cs`, `Realistic/IdentityEnrollmentHub.cs`), OAuth cihaz kodu (`CRY004/PortalSignInFlow.cs`, `Realistic/OAuthDeviceGateway.cs`), OTP (`CRY004/TwoFactorVerifier.cs`, `Realistic/IdentityEnrollmentHub.cs`) ve oturum kimliği (`CRY004/EdgeCookieMiddleware.cs`, `Realistic/OAuthDeviceGateway.cs`). Değişken adları nötrdür (`chunk`, `raw`, `value`, `letters`, `digits`); güvenlik amacı yalnızca akış hedefinden (PBKDF2 tuzu, cihaz yetkilendirme kaydı, 2FA doğrulama bileti, oturum çerezi/deposu) anlaşılır.
3. **Güvenlik dışı `System.Random` kullanımları (Negatif):** Altı kategori eksiksiz kapsanır — görüntü efekti (`CRY004/SpriteDitherFilter.cs`, `Realistic/MediaPipelineService.cs`), oyun mantığı (`CRY004/DungeonEncounterEngine.cs`, `Realistic/MatchmakingLobbyEngine.cs`), sentetik test verisi (`CRY004/OrderFixtureGenerator.cs`, `Realistic/MediaPipelineService.cs`), yeniden deneme gecikmesi jitter'ı (`CRY004/HttpRetryScheduler.cs`, `Realistic/CheckoutPaymentService.cs`), telemetri/A-B örneklemesi (`CRY004/HttpRetryScheduler.cs`, `CRY004/DungeonEncounterEngine.cs`), karıştırma/shuffle (`CRY004/SpriteDitherFilter.cs`, `CRY004/OrderFixtureGenerator.cs`, `Realistic/MatchmakingLobbyEngine.cs`, `Realistic/FederatedLedgerNode.cs`).
4. **Tümü sıfır tamponlar (Pozitif vs Negatif):** Hiç doldurulmadan IV/nonce/MAC anahtarı olarak kullanılan tamponlar (`CRY003/FrameEncryptor.cs`, `Realistic/InvoiceSettlementService.cs`, `Realistic/TelemetryIngestWorker.cs`) ve ayrıldıktan sonra `RandomNumberGenerator.Fill` ile güvenli biçimde doldurulan tamponlar (`CRY003/ChunkCipher.cs`, `Realistic/CheckoutPaymentService.cs`, `Realistic/MediaPipelineService.cs`).
5. **Test sabitleri (Pozitif vs Negatif):** Test sınıfı içinde koda gömülü şifreleme anahtarı (`CRY003/BillingEnvelopeTests.cs`, pozitif) ile test sınıfı içinde sır olmayan sabitler ve çalışma zamanı CSPRNG anahtarı (`CRY003/CheckoutServiceTests.cs`, negatif).

## 5. Dil Özellikleri ve Zorluk Dağılımı

- **Zorluk:** 37 hatalı dosyanın 5'i (her kural klasöründe 1'er doğrudan kullanım) kolay, 32'si zor/dolaylıdır.
- **Tuzak yoğunluğu:** Her kural klasöründeki 4 temiz dosyanın en az 3'ü kasıtlı tuzaktır (ad benzerliği, doğrulama koruyucusu, güvenli alternatif API, meta sabitler, güvenlik dışı `Random`, CSPRNG ile doldurulan tampon).
- **Gerçekçi dosyalar (`corpus/Realistic/`):** Her dosya 80–150 satır uzunluğunda, çok sınıflı (en az 2 tip bildirimi: sınıf, record, arayüz) ve bağımsız bir iş alanından gerçek üretim modülü biçimindedir.
- **Kapsanan C# yapıları:** generic tipler ve kısıtlar, extension metotlar, lambda/LINQ, `record` tipleri, `partial class`, local function, expression-bodied üyeler, `static readonly` alanlar, options sınıfları, dependency injection, arayüz arkasına gizlenmiş uygulamalar, `async`/`await`, `Span<byte>`/`stackalloc`, `switch` ifadeleri, factory/builder desenleri, kalıtım ve `override`, iterator (`yield return`), `Lazy<T>`.

## 6. Dosya Planı

### `corpus/CRY001/` (10 dosya: 4 temiz, 6 hatalı — `CRY001 × 8`)
1. `ParcelChecksum.cs` (Hatalı, kolay, 1): Doğrudan `MD5.Create()` ile paket özet/ETag hesabı.
2. `WebhookAuthenticator.cs` (Hatalı, zor, 2): Options `record` içinde `HashAlgorithmName.SHA1` ile PBKDF2 + `async` metotta `new HMACMD5(...)`.
3. `TapeArchiver.cs` (Hatalı, zor, 1): DI ile anahtar alan arşivleyicide `switch` ifadesiyle `TripleDES.Create()` (CBC, CSPRNG IV).
4. `DigestPipeline.cs` (Hatalı, zor, 2): `Lazy<HashAlgorithm>` içinde `SHA1.Create` metot grubu + generic çağrıda `HMACMD5` tip argümanı.
5. `PayrollBridge.cs` (Hatalı, zor, 1): Arayüz + DI arkasında expression-bodied yardımcı metotta `DES.Create()` (CBC, harici anahtar/IV).
6. `MailHeaderSealer.cs` (Hatalı, zor, 1): `partial class` + local function içinde `RC2.Create()` (CBC, CSPRNG IV).
7. `CatalogHasher.cs` (Temiz, tuzak): `SHA256.HashData` + `Span<byte>`/`stackalloc`; `"Content-MD5"` başlık adı sabiti ve nötr yardımcı adlar.
8. `AuditMacService.cs` (Temiz, tuzak): `Lazy<HMACSHA256>` + `HashAlgorithmName.SHA256`; alan adlarında/değerlerde `DescribedFormat`, `Rc2RegionCode` gibi alt dize tuzakları.
9. `MediaPackager.cs` (Temiz, tuzak): `Aes` (CBC) + `SHA384` kullanan `yield return` iterator ve `switch` ifadesiyle modern özet seçimi.
10. `DocumentFingerprinter.cs` (Temiz): Extension metotla `IncrementalHash.CreateHash(HashAlgorithmName.SHA256)` ve `SHA512`.

### `corpus/CRY002/` (10 dosya: 4 temiz, 6 hatalı — `CRY002 × 6`)
1. `CardVault.cs` (Hatalı, kolay, 1): Doğrudan `aes.Mode = CipherMode.ECB;`.
2. `BlockWrapper.cs` (Hatalı, zor, 1): Extension metot + `ReadOnlySpan<byte>` ile `aes.EncryptEcb(...)`.
3. `TenantCipherOptions.cs` (Hatalı, zor, 1): Options `record` üzerinde `static readonly CipherMode` alanının `CipherMode.ECB` ile başlatılması ve builder'a aktarılması.
4. `StreamFrameCodec.cs` (Hatalı, zor, 1): Local function içindeki `switch` ifadesinde `CipherMode.ECB` kolu.
5. `LedgerBlockReader.cs` (Hatalı, zor, 1): Arayüz uygulaması + `yield return` iterator içinde `aes.DecryptEcb(...)`.
6. `PolicyEncryptor.cs` (Hatalı, zor, 1): Kalıtım + expression-bodied `override` ile türetilmiş sınıfta `CipherMode.ECB`.
7. `InvoiceSealer.cs` (Temiz, tuzak): `Aes` (`CipherMode.CBC`, CSPRNG IV) + kriptografi dışı `ExchangeBusMode.Ecb` enum tuzağı.
8. `RecordProtector.cs` (Temiz, tuzak): `AesGcm` + `stackalloc` CSPRNG nonce + `CipherMode.ECB` girdisini reddeden doğrulama koruyucusu (`throw`).
9. `ArchiveCipherFactory.cs` (Temiz, tuzak): `Lazy<Aes>` + `async` + `EncryptCbc`/`DecryptCbc` ve finansal `ecbReferenceRate` parametresi.
10. `StorageCipher.cs` (Temiz): `Aes` (`CipherMode.CBC`) + `HMACSHA256` Encrypt-then-MAC.

### `corpus/CRY003/` (10 dosya: 4 temiz, 6 hatalı — `CRY003 × 6`)
1. `OrderSigner.cs` (Hatalı, kolay, 1): Koda gömülü `const string` anahtar ile `HMACSHA256`.
2. `VaultPacketBuilder.cs` (Hatalı, zor, 1): Çok satırlı `static readonly byte[]` anahtar başlatıcısı ile `AesGcm`.
3. `TelemetrySealer.cs` (Hatalı, zor, 1): Üç parçanın LINQ `Concat` ile tek satırda birleştirilip anahtar yapılması.
4. `FrameEncryptor.cs` (Hatalı, zor, 1): Hiç doldurulmadan `aes.IV` olarak kullanılan `new byte[16]` tamponu (`async CryptoStream`).
5. `TenantKeyDeriver.cs` (Hatalı, zor, 1): Gizli olmayan `tenantSlug`, `Environment.MachineName` ve tarih verisinden `SHA256.HashData` ile anahtar türetimi (`record` + local function).
6. `BillingEnvelopeTests.cs` (Hatalı, zor, 1): Test sınıfı içinde sabit hex dizesinden kurulan `FixtureKey` ile `Aes` (CBC) testi.
7. `GatewayHeaderOptions.cs` (Temiz, tuzak): `HMACSHA256`/`AesGcm` kullanan sınıfta `ApiKeyHeader`, `PasswordField`, `SigningSecretSetting`, `AccessTokenCookie` meta sabitleri.
8. `ChunkCipher.cs` (Temiz, tuzak): Ayrılıp `RandomNumberGenerator.Fill` ile doldurulan IV ve `stackalloc` nonce tamponları + DI anahtar.
9. `CheckoutServiceTests.cs` (Temiz, tuzak): Test sınıfında sır olmayan sabitler (`PasswordColumnName`, `TokenHeaderKey`, örnek JSON) ve CSPRNG ile üretilen çalışma zamanı test anahtarı.
10. `SecretStoreClient.cs` (Temiz, tuzak): Extension metot + options ile yapılandırma anahtar adlarından harici anahtar yükleyip PBKDF2-SHA256 çalıştırma.

### `corpus/CRY004/` (10 dosya: 4 temiz, 6 hatalı — `CRY004 × 6`)
1. `AccountRecoveryService.cs` (Hatalı, kolay, 1): Doğrudan `Random.Shared.GetItems(...)` ile hesap kurtarma kodu üretimi.
2. `CredentialHasher.cs` (Hatalı, zor, 1): Nötr `chunk` değişkenine `_source.NextBytes(chunk)` yazılıp `Rfc2898DeriveBytes.Pbkdf2` tuzu olarak verilmesi.
3. `PortalSignInFlow.cs` (Hatalı, zor, 1): Sarmalayıcı sınıf içindeki `_inner.GetItems(...)` çıktısının OAuth cihaz yetkilendirme koduna akması.
4. `TwoFactorVerifier.cs` (Hatalı, zor, 1): `Random` alt sınıfındaki `.Next(100_000, 1_000_000)` çıktısının nötr `value` değişkeninden 2FA OTP doğrulamasına akması.
5. `EdgeCookieMiddleware.cs` (Hatalı, zor, 1): Extension metot + `async` akışta `Random.Shared.NextInt64(...)` çıktısının oturum çerezi/oturum deposuna akması.
6. `EnvelopeIvProvider.cs` (Hatalı, zor, 1): Arayüz/DI arkasına saklı `Random` ile `Span<byte>` doldurulup `aes.IV` olarak kullanılması.
7. `SpriteDitherFilter.cs` (Temiz, tuzak): Görüntü dithering gürültüsü (`Next`) ve palet karıştırma (`Shuffle`).
8. `DungeonEncounterEngine.cs` (Temiz, tuzak): Oyun zar/ganimet mantığı ve rezervuar örneklemesi (`Next`, `NextDouble`, `lootTokenCount`).
9. `HttpRetryScheduler.cs` (Temiz, tuzak): Yeniden deneme jitter gecikmesi (`NextDouble`) ve telemetri örneklemesi (`Next`).
10. `OrderFixtureGenerator.cs` (Temiz, tuzak): Sentetik test verisi üretimi (`new Random(seed)`) ve parti karıştırma (`Shuffle`).

### `corpus/CRY005/` (10 dosya: 4 temiz, 6 hatalı — `CRY005 × 8`)
1. `LicenseValidator.cs` (Hatalı, kolay, 1): Doğrudan `RSA.Create(2048)` ile PSS-SHA256 imza doğrulama.
2. `FederationHandshake.cs` (Hatalı, zor, 2): `Lazy<ECDiffieHellman>` içinde `ECDiffieHellman.Create(...)` + `async` metotta `ECDsa.Create(...)`.
3. `AuditNotary.cs` (Hatalı, zor, 1): Arayüz arkasında `switch` ifadesiyle `DSA.Create(2048)` üretimi.
4. `EnvelopeKeyBroker.cs` (Hatalı, zor, 2): Generic fabrika çağrısında `RSA` tip argümanı + `record` seçeneklerinde `ECDsa.Create` metot grubu.
5. `SmartCardSigner.cs` (Hatalı, zor, 1): `partial class` + local function içinde `new RSACryptoServiceProvider(2048)` (SHA256).
6. `PeerChannelNegotiator.cs` (Hatalı, zor, 1): Kalıtım + expression-bodied `override` ile `ECDiffieHellman.Create(...)`.
7. `RegionEnvelopeService.cs` (Temiz, tuzak): `AesGcm` + `HMACSHA256`; alan kodları `RsaRegionCode`, `DsaComplianceFlag` gibi alt dize tuzakları.
8. `KeyDerivationGateway.cs` (Temiz, tuzak): `HKDF.DeriveKey` + `SHA512`; string tabanlı politika red listesi (`"RSA"`, `"ECDSA"` reddedilir, hiçbir asimetrik API kullanılmaz).
9. `DigestStreamProcessor.cs` (Temiz, tuzak): `async` akışta `IncrementalHash.CreateHMAC(HashAlgorithmName.SHA384, ...)` ile `ISignatureEnvelope` uygulaması.
10. `TokenSealFactory.cs` (Temiz): Builder deseniyle PBKDF2-SHA512 + `Aes` (CBC, CSPRNG IV).

### `corpus/Realistic/` (10 dosya: 3 temiz, 7 hatalı — 80–150 satır, çok sınıflı)
1. `InvoiceSettlementService.cs` (Hatalı — `CRY001 × 1`, `CRY002 × 1`, `CRY003 × 1`): Fatura mutabakatı — `MD5.HashData`, `EncryptEcb`, doldurulmamış `new byte[12]` nonce; ek olarak meta sabit tuzakları.
2. `OAuthDeviceGateway.cs` (Hatalı — `CRY004 × 2`, `CRY005 × 1`): OAuth cihaz akışı — nötr değişkenlerle `Random` cihaz kodu ve oturum kimliği + `ECDsa.Create`; ek olarak jitter `Random` ve meta sabitler.
3. `CloudBackupAgent.cs` (Hatalı — `CRY001 × 1`, `CRY003 × 1`, `CRY005 × 1`): Bulut yedekleme — `HashAlgorithmName.SHA1`, parça birleştirmeli yerel anahtar, `RSA.Create(3072)`; ek olarak backoff jitter ve ortam değişkeni adı sabiti.
4. `IdentityEnrollmentHub.cs` (Hatalı — `CRY004 × 2`): Kimlik kaydı ve MFA — nötr değişkenlerle `Random` parola tuzu ve 6 haneli OTP; ek olarak A/B örnekleme `Random` ve sütun adı sabitleri.
5. `TelemetryIngestWorker.cs` (Hatalı — `CRY001 × 1`, `CRY003 × 1` aynı satırda): Telemetri alım hattı — `new HMACSHA1(new byte[20])` ile aynı satırda çift kural ihlali; geri kalanında `SHA256` ve güvenlik dışı örnekleme `Random`.
6. `DocumentVaultSync.cs` (Hatalı — `CRY001 × 1`, `CRY002 × 1`): Belge kasası eşitleme — iş ortağı adaptöründe `TripleDES.Create()` ve dizin şifrelemesinde `static readonly CipherMode` = `CipherMode.ECB`; modern yolda `AesGcm`.
7. `FederatedLedgerNode.cs` (Hatalı — `CRY005 × 1`): Dağıtık denetim defteri — `Lazy<ECDiffieHellman>` ile `ECDiffieHellman.Create`; ek olarak Merkle `SHA256`, `AesGcm` ve eş seçimi için `Random.Shared.Shuffle`.
8. `CheckoutPaymentService.cs` (Temiz): Ödeme geçidi — `AesGcm` + `HMACSHA256`, CSPRNG nonce, çok sayıda `Key`/`Password`/`Secret`/`Token` meta sabiti ve yeniden deneme jitter'ı.
9. `MatchmakingLobbyEngine.cs` (Temiz): Oyun eşleştirme — `Random` ile oyuncu karıştırma, harita seçimi, telemetri örneklemesi; davet kodları için `RandomNumberGenerator.GetBytes`; `SHA256` özet.
10. `MediaPipelineService.cs` (Temiz): Medya işleme hattı — `Aes` (CBC) + `RandomNumberGenerator.Fill(iv)` + `HMACSHA256`; görüntü dithering ve sentetik test karesi için `Random`; yapılandırma başlık sabitleri.

## 7. İsimlendirme, Yorum ve Sızdırmazlık Kuralları

- Kod dosyalarında etiket veya ipucu içeren hiçbir yorum bulunmaz (`EXPECT`, `insecure`, `vulnerable`, `bad`, `safe`, `trap`, `weak`, `broken`, `hardcoded`, `predictable`, `unsafe`, kural kodları vb.). Yalnızca sıradan, nötr iş mantığı yorumları (veya hiç yorumsuz sade kod) kullanılır.
- Dosya adları ve ad alanları (namespace) içerdiği zafiyeti veya temiz/tuzak durumunu ele vermez. Her dosya açık `using` bildirimleriyle kendi başına anlamlıdır ve tüm 60 dosya benzersiz tip/ad alanı yapısıyla tek derlemede çakışmasız derlenir.
- `dogrulama.txt` ve `kayit.md` yalnızca sayılar, özet komut çıktıları, SHA-256 özetleri ve ortam/kayıt bilgisini içerir; hiçbir örnek, corpus dosya adı veya desen içermez.

## 8. Doğrulama ve Kabul Ölçütleri

1. `dotnet build CorpusV4Build` komutu `net8.0` hedefinde **0 hata** ile tamamlanır.
2. `python validate_corpus.py` komutu yapısal bütünlük, dosya/temiz/hatalı/kural sayıları, satır geçerliliği, gerçekçi dosya satır aralığı (80–150) ve yasak kelime taramasını geçirip `GEÇTİ` ile sonlanır.
3. `validate_corpus.py`, çalışma klasörü içinde geçici olarak oluşturulup silinen bilerek bozulmuş kopyalar üzerinde denenerek hataları yakaladığı doğrulanır.
4. `labels.csv` ve `corpus/` SHA-256 özetleri (dosya yollarına göre sıralı birleşik özet) `dogrulama.txt` dosyasına kaydedilir.
5. Çalışma klasöründe `git init` çalıştırılıp tüm çıktılar Türkçe `T-006: ...` mesajıyla yerel olarak commit'lenir (push/uzak depo yok).
