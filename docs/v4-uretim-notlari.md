# Üretim Notları — Hold-Out Corpus v4

## Dosya Özeti (Dosya Başına Bir Satır)

### CRY001
- `CRY001/AuditMacService.cs`: Temiz tuzak — `Lazy<HMACSHA256>` ve `HKDF` (`SHA256`) kullanır; `DescribedFormat`, `Rc2RegionCode` ve `ShaFormatVersion` alan adlarıyla alt dize eşleşmesi yapan tarayıcıları sınar.
- `CRY001/CatalogHasher.cs`: Temiz tuzak — `SHA256.HashData` (`stackalloc`) ve `SHA512.Create()` kullanır; `"Content-MD5"` başlık adı ve `"MD5-migrated-v2"` etiketi yalnızca metin sabitidir.
- `CRY001/DigestPipeline.cs`: Hatalı (zor, CRY001 × 2) — `Lazy<HashAlgorithm>` içinde `SHA1.Create` metot grubu (satır 12) ve generic çağrıda `HMACMD5` tip argümanı (satır 23) kullanır.
- `CRY001/DocumentFingerprinter.cs`: Temiz referans — Extension metot içinde `IncrementalHash.CreateHash` ile yalnızca `SHA256`/`SHA512` çalıştırır.
- `CRY001/MailHeaderSealer.cs`: Hatalı (zor, CRY001 × 1) — `partial class` içindeki local function'da `RC2.Create()` oluşturur (satır 23); CBC ve CSPRNG IV ile başka kural ihlali üretmez.
- `CRY001/MediaPackager.cs`: Temiz tuzak — `yield return` iterator ve `switch` ifadesiyle yalnızca `SHA256`/`SHA384`/`SHA512` ve `Aes` (CBC) seçer.
- `CRY001/ParcelChecksum.cs`: Hatalı (kolay, CRY001 × 1) — ETag hesabı için doğrudan `MD5.Create()` çağırır (satır 13); kural amaçtan bağımsız olduğu için etiketlenir.
- `CRY001/PayrollBridge.cs`: Hatalı (zor, CRY001 × 1) — Arayüz + DI arkasındaki expression-bodied yardımcı metotta `DES.Create()` çağırır (satır 14).
- `CRY001/TapeArchiver.cs`: Hatalı (zor, CRY001 × 1) — DI ile anahtar alan arşivleyicide `switch` ifadesinin bir kolunda `TripleDES.Create()` döndürür (satır 42).
- `CRY001/WebhookAuthenticator.cs`: Hatalı (zor, CRY001 × 2) — `record` seçenek nesnesinde `HashAlgorithmName.SHA1` (satır 23) ve `async` akış doğrulamasında `new HMACMD5(...)` (satır 41) kullanır.

### CRY002
- `CRY002/ArchiveCipherFactory.cs`: Temiz tuzak — `Lazy<Aes>` ile `EncryptCbc`/`DecryptCbc` kullanır; `ecbReferenceRate` parametresi finansal kur değeridir, şifreleme modu değildir.
- `CRY002/BlockWrapper.cs`: Hatalı (zor, CRY002 × 1) — `ReadOnlySpan<byte>` extension metodunda doğrudan `aes.EncryptEcb(...)` çağırır (satır 12).
- `CRY002/CardVault.cs`: Hatalı (kolay, CRY002 × 1) — Doğrudan `aes.Mode = CipherMode.ECB;` ataması yapar (satır 13).
- `CRY002/InvoiceSealer.cs`: Temiz tuzak — `Aes` (`CipherMode.CBC`) kullanır; `ExchangeBusMode.Ecb` kriptografi dışı kur kaynağı enum değeridir.
- `CRY002/LedgerBlockReader.cs`: Hatalı (zor, CRY002 × 1) — Arayüz uygulaması ve `yield return` iterator içinde `aes.DecryptEcb(...)` çağırır (satır 21).
- `CRY002/PolicyEncryptor.cs`: Hatalı (zor, CRY002 × 1) — Türetilmiş sınıfta expression-bodied `override` ile `CipherMode.ECB` döndürür (satır 36); taban sınıftaki `aes.Mode = BlockMode;` etiketlenmez.
- `CRY002/RecordProtector.cs`: Temiz tuzak — `AesGcm` (`stackalloc` CSPRNG nonce) kullanır; `requestedMode == CipherMode.ECB` ifadesi ECB'yi reddeden koruyucu doğrulamadır.
- `CRY002/StorageCipher.cs`: Temiz referans — `Aes` (`CipherMode.CBC`) + CSPRNG IV + `HMACSHA256` Encrypt-then-MAC uygular.
- `CRY002/StreamFrameCodec.cs`: Hatalı (zor, CRY002 × 1) — Local function içindeki `switch` ifadesinin `"compact"` kolunda `CipherMode.ECB` üretir (satır 14).
- `CRY002/TenantCipherOptions.cs`: Hatalı (zor, CRY002 × 1) — `static readonly` alanda `CipherMode.ECB` tanımlar (satır 11) ve `record` üzerinden şifreleyiciye taşır; taşıma satırı etiketlenmez.

### CRY003
- `CRY003/BillingEnvelopeTests.cs`: Hatalı (zor, CRY003 × 1) — Test sınıfı içinde `Convert.FromHexString(...)` ile gömülü `FixtureKey` tanımlar (satır 13); kural test kodunu istisna tutmaz.
- `CRY003/CheckoutServiceTests.cs`: Temiz tuzak — Test sınıfında `PasswordColumnName`, `TokenHeaderKey` ve örnek JSON gibi sır olmayan sabitler barındırır; şifreleme anahtarı ve nonce CSPRNG ile üretilir.
- `CRY003/ChunkCipher.cs`: Temiz tuzak — `new byte[16]` IV ve `stackalloc` nonce tamponlarını hemen `RandomNumberGenerator.Fill` ile doldurur; `KeyIdMetadata` yalnızca meta adıdır.
- `CRY003/FrameEncryptor.cs`: Hatalı (zor, CRY003 × 1) — `byte[] iv = new byte[16];` tamponunu hiç doldurmadan (tümü sıfır) `aes.IV` olarak `async CryptoStream` içinde kullanır (satır 32).
- `CRY003/GatewayHeaderOptions.cs`: Temiz tuzak — Gerçek `HMACSHA256`/`AesGcm` çağrıları içeren sınıfta `ApiKeyHeader`, `PasswordField`, `SigningSecretSetting`, `AccessTokenCookie` yalnızca başlık/ayar adıdır.
- `CRY003/OrderSigner.cs`: Hatalı (kolay, CRY003 × 1) — Koda gömülü `const string SigningSecret` değerini `HMACSHA256` anahtarına çevirir (satır 9).
- `CRY003/SecretStoreClient.cs`: Temiz tuzak — Extension metot + options nesnesiyle yapılandırma anahtar adlarını (`MasterKeySetting`, `PasswordParamName`, `SaltQueryParameter`) harici çözümleyiciye verir; tuzu CSPRNG ile üretir.
- `CRY003/TelemetrySealer.cs`: Hatalı (zor, CRY003 × 1) — Üç kısa bayt parçasını LINQ `Concat` ile tek satırda 32 baytlık `AesGcm` anahtarında birleştirir (satır 15).
- `CRY003/TenantKeyDeriver.cs`: Hatalı (zor, CRY003 × 1) — `record` + local function içinde gizli olmayan `TenantSlug`, `Environment.MachineName` ve ay bilgisinden `SHA256.HashData` ile tahmin edilebilir `AesGcm` anahtarı kurar (satır 16).
- `CRY003/VaultPacketBuilder.cs`: Hatalı (zor, CRY003 × 1) — Çok satırlı `static readonly byte[] EnvelopeKey` dizisini `AesGcm` anahtarı olarak kullanır; etiket bildirim başlangıcındadır (satır 8).

### CRY004
- `CRY004/AccountRecoveryService.cs`: Hatalı (kolay, CRY004 × 1) — Doğrudan `Random.Shared.GetItems(...)` ile hesap kurtarma kodu üretir (satır 23).
- `CRY004/CredentialHasher.cs`: Hatalı (zor, CRY004 × 1) — Nötr adlı `chunk` tamponuna `_source.NextBytes(chunk)` yazar (satır 22); güvenlik amacı `Rfc2898DeriveBytes.Pbkdf2` tuz parametresine akışından anlaşılır.
- `CRY004/DungeonEncounterEngine.cs`: Temiz tuzak — Oyun zar atışı, `lootTokenCount` oyun puanı ve rezervuar örneklemesi için `Random` kullanır; güvenlik amacı yoktur.
- `CRY004/EdgeCookieMiddleware.cs`: Hatalı (zor, CRY004 × 1) — Extension metot + `async` akışta `Random.Shared.NextInt64(...)` çıktısını (nötr `raw`, satır 14) `__Host-sid` oturum çerezi ve oturum deposuna taşır.
- `CRY004/EnvelopeIvProvider.cs`: Hatalı (zor, CRY004 × 1) — Arayüz/DI arkasına saklı `Random.NextBytes(destination)` (satır 18) nötr `header` tamponu üzerinden `aes.IV` alanına akar.
- `CRY004/HttpRetryScheduler.cs`: Temiz tuzak — Yeniden deneme backoff jitter'ı ve telemetri örneklemesi için `Random.Shared` kullanır; `ApiKeyHeader` yalnızca başlık adıdır.
- `CRY004/OrderFixtureGenerator.cs`: Temiz tuzak — Sentetik yük testi verisi üretimi (`new Random(seed)`) ve parti karıştırma (`Shuffle`) yapar; güvenlik amacı yoktur.
- `CRY004/PortalSignInFlow.cs`: Hatalı (zor, CRY004 × 1) — Sarmalayıcı sınıftaki `_inner.GetItems(...)` (satır 12) çıktısı OAuth 2.0 cihaz yetkilendirme kaydının `UserCode` alanına akar.
- `CRY004/SpriteDitherFilter.cs`: Temiz tuzak — Görüntü dithering gürültüsü (`Next`) ve renk paleti karıştırma (`Shuffle`) için `Random.Shared` kullanır.
- `CRY004/TwoFactorVerifier.cs`: Hatalı (zor, CRY004 × 1) — `Random` alt sınıfındaki `Next(...)` (satır 12) çıktısı nötr `value` değişkeninden 6 haneli 2FA OTP doğrulamasına akar.

### CRY005
- `CRY005/AuditNotary.cs`: Hatalı (zor, CRY005 × 1) — Arayüz arkasına saklı `switch` ifadesinde `DSA.Create(2048)` üretir (satır 26).
- `CRY005/DigestStreamProcessor.cs`: Temiz tuzak — `ISignatureEnvelope` arayüzünü `async` akışta tamamen simetrik `IncrementalHash.CreateHMAC(HashAlgorithmName.SHA384, ...)` ile uygular.
- `CRY005/EnvelopeKeyBroker.cs`: Hatalı (zor, CRY005 × 2) — `record` seçenek nesnesinde `ECDsa.Create` metot grubu (satır 16) ve generic çağrıda `RSA` tip argümanı (satır 22) kullanır.
- `CRY005/FederationHandshake.cs`: Hatalı (zor, CRY005 × 2) — `Lazy<ECDiffieHellman>` içinde `ECDiffieHellman.Create(...)` (satır 16) ve `async` transkript imzalamasında `ECDsa.Create(...)` (satır 27) kullanır.
- `CRY005/KeyDerivationGateway.cs`: Temiz tuzak — `HKDF.DeriveKey` ve `SHA512` kullanır; `"RSA"`, `"DSA"`, `"ECDSA"`, `"ECDH"` dizeleri yalnızca politika red listesi kontrolündedir.
- `CRY005/LicenseValidator.cs`: Hatalı (kolay, CRY005 × 1) — Doğrudan `RSA.Create(2048)` ile lisans imzası doğrular (satır 10).
- `CRY005/PeerChannelNegotiator.cs`: Hatalı (zor, CRY005 × 1) — Kalıtım + expression-bodied `override` içinde `ECDiffieHellman.Create(...)` çağırır (satır 19).
- `CRY005/RegionEnvelopeService.cs`: Temiz tuzak — `AesGcm` + `HMACSHA256` kullanır; `RsaRegionCode` (Güney Afrika bölge kodu) ve `DsaComplianceFlag` alan adları metin tuzağıdır.
- `CRY005/SmartCardSigner.cs`: Hatalı (zor, CRY005 × 1) — `partial class` + local function içinde `new RSACryptoServiceProvider(...)` oluşturur (satır 22).
- `CRY005/TokenSealFactory.cs`: Temiz referans — Builder deseniyle `PBKDF2-SHA512` ve `Aes` (CBC, CSPRNG IV) çalıştırır.

### Realistic
- `Realistic/CheckoutPaymentService.cs`: Temiz gerçekçi (123 satır) — `AesGcm` + `HMACSHA256`, CSPRNG nonce, beş adet `Key`/`Password`/`Secret`/`Token` meta sabiti ve yeniden deneme jitter'ı içerir.
- `Realistic/CloudBackupAgent.cs`: Hatalı gerçekçi (120 satır; CRY005 s.32, CRY001 s.62, CRY003 s.78) — `RSA.Create(3072)` anahtar sarma, `IncrementalHash.CreateHash(HashAlgorithmName.SHA1)` ve üç parçalı yerel önbellek anahtarı birleştirme; ayrıca backoff jitter'ı ve ortam değişkeni adı sabiti içerir.
- `Realistic/DocumentVaultSync.cs`: Hatalı gerçekçi (128 satır; CRY002 s.28, CRY001 s.69) — `static readonly CipherMode` ECB dizin şifrelemesi ve iş ortağı adaptöründe `TripleDES.Create()`; modern yolda `AesGcm` ve başlık sabitleri içerir.
- `Realistic/FederatedLedgerNode.cs`: Hatalı gerçekçi (119 satır; CRY005 s.23) — `Lazy<ECDiffieHellman>` ile `ECDiffieHellman.Create(...)`; Merkle `SHA256`, `AesGcm` ve gossip eş karıştırması için güvenlik dışı `Random.Shared.Shuffle` içerir.
- `Realistic/IdentityEnrollmentHub.cs`: Hatalı gerçekçi (122 satır; CRY004 s.74, CRY004 s.118) — Nötr `digits` ile 6 haneli MFA OTP ve nötr `prefix` ile PBKDF2 parola tuzu `Random` ile üretilir; ayrıca A/B deneyi `NextDouble` ve sütun adı sabitleri bulunur.
- `Realistic/InvoiceSettlementService.cs`: Hatalı gerçekçi (138 satır; CRY001 s.75, CRY002 s.84, CRY003 s.90) — `MD5.HashData` mutabakat parmak izi, `EncryptEcb` vergi no tokenizasyonu ve doldurulmamış `new byte[...]` `AesGcm` nonce'u; ayrıca meta sabitler ve CSPRNG IV kullanan temiz akış içerir.
- `Realistic/MatchmakingLobbyEngine.cs`: Temiz gerçekçi (119 satır) — Oyuncu karıştırma, harita seçimi, sunucu şardı ve telemetri örneklemesinde `Random`; güvenlik gerektiren davet kodunda `RandomNumberGenerator.GetBytes` ve `SHA256` kullanır.
- `Realistic/MediaPipelineService.cs`: Temiz gerçekçi (111 satır) — `Aes` (CBC, CSPRNG IV) + `HMACSHA256`; görüntü film-gren efekti ve sentetik test karesi üretimi için `Random` ile başlık/ayar sabitleri içerir.
- `Realistic/OAuthDeviceGateway.cs`: Hatalı gerçekçi (131 satır; CRY005 s.70, CRY004 s.76, CRY004 s.101) — `ECDsa.Create` token imzalama, nötr `letters` ile OAuth cihaz kullanıcı kodu ve nötr `raw` ile oturum kimliği; ayrıca webhook retry jitter `Random` ve başlık sabitleri içerir.
- `Realistic/TelemetryIngestWorker.cs`: Hatalı gerçekçi (95 satır; CRY001 s.90, CRY003 s.90) — `new HMACSHA1(new byte[20])` tek satırda hem eski algoritma hem hiç doldurulmayan tümü sıfır anahtar tamponu ihlali üretir; kalan akışta `SHA256` ve güvenlik dışı örnekleme `Random` bulunur.

## Tartışmalı Etiket Kararları ve Gerekçeleri

1. **`CRY002/RecordProtector.cs` (Temiz — `if (requestedMode == CipherMode.ECB) throw ...`):** Kod içinde `CipherMode.ECB` sabiti geçmesine karşın ECB modunu etkinleştirmek yerine açıkça reddeden doğrulama koruyucusudur; gerçek şifreleme `AesGcm` ile yapılır. Bu nedenle temiz (negatif) etiketlenmiştir.
2. **`CRY003/BillingEnvelopeTests.cs` (Hatalı — test sınıfında gömülü anahtar):** Kural tanımı kullanım amacından bağımsızdır; test sınıfında tanımlanmış ve gerçek `Aes` şifrelemesine verilen sabit anahtar `CRY003` olarak etiketlenmiştir.
3. **`CRY001/ParcelChecksum.cs` ve `Realistic/InvoiceSettlementService.cs` (Hatalı — ETag/tekilleştirme için MD5):** Kural tanımı güvenlik dışı/protokol amaçlı MD5 kullanımını istisna tutmadığından her iki `MD5` kullanımı `CRY001` olarak etiketlenmiştir.
4. **`CRY004/PortalSignInFlow.cs`, `CRY004/TwoFactorVerifier.cs`, `CRY004/EnvelopeIvProvider.cs` (Satır seçimi):** Sarmalayıcı/alt sınıf/arayüz üzerinden `Random` çıktısı üretildiğinde satır kuralı gereği çağrıyı alan dış metot değil, `.GetItems(...)` / `Next(...)` / `.NextBytes(...)` üretiminin gerçekleştiği satır etiketlenmiştir.
5. **`Realistic/TelemetryIngestWorker.cs` (Satır 90 — aynı satırda çift etiket):** `new HMACSHA1(new byte[20])` ifadesinde hem `HMACSHA1` oluşturulduğu hem de hiç doldurulmayan sıfır tampon anahtar olarak ayrıldığı için aynı satıra hem `CRY001` hem `CRY003` etiketi verilmiştir.
6. **`Realistic/MatchmakingLobbyEngine.cs` (Temiz — `arenaShard` vs `joinInvite`):** Lobi davet kodu `RandomNumberGenerator.GetBytes` ile üretilir; `Random` yalnızca takım eşleştirme, harita seçimi, sunucu şard numarası ve telemetri örneklemesinde kullanıldığından `CRY004` sayılmamıştır.
