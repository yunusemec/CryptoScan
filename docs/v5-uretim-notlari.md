# Hold-Out Corpus v5 Üretim Notları (T-008)

## Dosya Bazlı Özet (60 Dosya)

- `CRY001/ArchiveCipherFactory.cs` — Zor pozitif (CRY001×2): `switch` tabanlı fabrika ve `async`/`await` akışında `DES.Create()` ve `RC2.Create()` (`CipherMode.CBC`, dış anahtar/IV).
- `CRY001/ArtifactIntegrityWorker.cs` — Sade temiz: `async`/`await` akışında `SHA256.Create()` ve `SHA512.HashData`.
- `CRY001/ChallengeAuthHandler.cs` — Zor pozitif (CRY001): `partial class` ve expression-bodied yardımcı içinde protokol amaçlı `MD5.HashData(...)`, ek olarak sır olmayan başlık sabitleri içerir.
- `CRY001/ContentTagFormatter.cs` — Temiz tuzak: `"Content-MD5"` başlık sabiti ve `"sha1_ref"` sütun adı metin olarak geçer, gerçek imza `HMACSHA256` ile hesaplanır.
- `CRY001/DigestPipeline.cs` — Zor pozitif (CRY001×2): generic tip argümanı `ComputeTag<HMACMD5>` ve LINQ akışına geçirilen `SHA1.Create` metot grubu.
- `CRY001/DispatchBundleArchiver.cs` — Temiz tuzak: `DespatchRecord` tipi ve `"rc2"` sürüm etiketi ad benzerliği tuzağı oluşturur; gerçek kripto `Aes` (CBC) ve `IncrementalHash(SHA256)`.
- `CRY001/FileChecksumService.cs` — Kolay pozitif (CRY001): doğrudan `MD5.Create()` çağrısı.
- `CRY001/HashPolicyRegistry.cs` — Temiz tuzak: `"MD5"` ve `"SHA1"` dizgeleri yalnızca reddeden `switch` kolunda geçer; izinli kollar `SHA256`/`SHA384`/`SHA512` üretir.
- `CRY001/PasswordHasherProfile.cs` — Zor pozitif (CRY001): `switch` ifadesinde `HashAlgorithmName.SHA1` seçilip PBKDF2'ye aktarılır.
- `CRY001/RecordBlockProcessor.cs` — Zor pozitif (CRY001): soyut kalıtım, extension metot ve `yield return` iterator zincirinde türemiş sınıfta `TripleDES.Create()`.
- `CRY002/BlockEncoder.cs` — Kolay pozitif (CRY002): doğrudan `aes.Mode = CipherMode.ECB;` ataması.
- `CRY002/CipherPolicyGuard.cs` — Temiz tuzak: `if (mode == CipherMode.ECB) throw ...` koruyucusu ECB'yi reddeder; varsayılan mod `CipherMode.CBC`.
- `CRY002/CipherProfileResolver.cs` — Zor pozitif (CRY002): `record` dönen `switch` ifadesinde `CipherMode.ECB` üretilip `aes.Mode = profile.Mode;` ile dolaylı uygulanır.
- `CRY002/DocumentArchiver.cs` — Temiz tuzak: `CipherMode.CFB`, `DecryptCbc` ve sır olmayan `EncryptionKeyHeader` sabiti içerir.
- `CRY002/EnvelopeVaultService.cs` — Sade temiz: `AesGcm` ve `RandomNumberGenerator.Fill` ile nonce üretimi.
- `CRY002/ExchangeRateFeed.cs` — Temiz tuzak: `CentralBankSource.ECB` iş alanı enum üyesi (Avrupa Merkez Bankası) ile gerçek `aes.EncryptCbc` bir aradadır.
- `CRY002/ExportCipherConfig.cs` — Zor pozitif (CRY002): arayüz arkasına saklanmış expression-bodied `PreferredMode => CipherMode.ECB;` ve DI tüketicisi.
- `CRY002/PacketEncryptor.cs` — Zor pozitif (CRY002): `Span<byte>` / `stackalloc` ve extension metot içinde `aes.EncryptEcb(...)` çağrısı.
- `CRY002/RecordSealer.cs` — Zor pozitif (CRY002): metot içi local function içinde `aes.DecryptEcb(...)` çağrısı.
- `CRY002/StorageCipherOptions.cs` — Zor pozitif (CRY002): options sınıfında varsayılan özellik `Mode = CipherMode.ECB;`, tüketim başka sınıfta yapılır.
- `CRY003/CredentialDerivationCache.cs` — Zor pozitif (CRY003): `Lazy<byte[]>` içinde Base64 sabit tuz ile PBKDF2-SHA256.
- `CRY003/EnvelopeTestFixtures.cs` — Temiz tuzak: test sınıfında sır olmayan alan/başlık sabitleri (`KeyConfigSection`, `ExpectedTokenField`, `PasswordColumnName`) ve `RandomNumberGenerator.GetBytes` ile dinamik anahtar/IV.
- `CRY003/FrameSealProcessor.cs` — Temiz tuzak: `new byte[32]` ve `stackalloc byte[12]` ayrıldıktan hemen sonra `RandomNumberGenerator.Fill` ile doldurulur.
- `CRY003/KeyMaterialAssembler.cs` — Zor pozitif (CRY003): `partial class` içinde üç parçanın `string.Concat` ile birleştirilerek AES anahtarı yapılması.
- `CRY003/KeyStoreClient.cs` — Sade temiz: `async` anahtar kasası arayüzünden alınan anahtar ve `RandomNumberGenerator` nonce ile `AesGcm`.
- `CRY003/OrderSigner.cs` — Kolay pozitif (CRY003): sınıf sabiti string anahtarın doğrudan `HMACSHA256`'ya verilmesi.
- `CRY003/PaymentVaultTests.cs` — Zor pozitif (CRY003): test sınıfında çok satırlı `static readonly byte[]` sabit anahtarın `AesGcm`'ye verilmesi.
- `CRY003/StreamCipherAdapter.cs` — Zor pozitif (CRY003): hiç doldurulmayan (tümü sıfır) `new byte[16]` tamponunun `EncryptCbc` IV'si olarak kullanılması.
- `CRY003/TenantKeyResolver.cs` — Zor pozitif (CRY003): yalnızca gizli olmayan `Environment.MachineName`, kiracı ve bölge dizgelerinin SHA-256 özetiyle AES-GCM anahtarı kurulması.
- `CRY003/VaultHeaderClient.cs` — Temiz tuzak: `MasterKeyName`, `ApiTokenHeader`, `ClientSecretEnvVar`, `PasswordQueryParam` sabitleri yalnızca ayar/başlık/sözlük adıdır; gerçek anahtarlar sözlükten okunur.
- `CRY004/AccountRegistrar.cs` — Zor pozitif (CRY004): local function içinde `Random.NextBytes` ile doldurulan nötr adlı `block` tamponu PBKDF2'ye parola tuzu olarak gider.
- `CRY004/BackoffTelemetryClient.cs` — Temiz tuzak: `Random` yalnızca yeniden deneme gecikmesi, telemetri örnekleme, Fisher-Yates karıştırma ve sentetik test verisi üretimi için kullanılır.
- `CRY004/CookieSessionStore.cs` — Zor pozitif (CRY004): `System.Random` alt sınıfının `NextInt64()` çıktısı `HttpOnly` oturum çerezi ve oturum tablosu kimliği olur.
- `CRY004/DevicePairingService.cs` — Zor pozitif (CRY004): `async` OAuth cihaz eşleştirme akışında `Random.Shared.GetItems` ile üretilen nötr adlı karakterler `UserCode` olarak kaydedilir.
- `CRY004/DungeonLootTable.cs` — Temiz tuzak: oyun içi ganimet ve hasar hesaplamasında `Random.Shared` kullanımı (güvenlik amacı yok).
- `CRY004/EnvelopeKeyFactory.cs` — Kolay pozitif (CRY004): `new Random().NextBytes(key)` ile doğrudan `AesGcm` anahtarı üretilmesi.
- `CRY004/FilmGrainFilter.cs` — Temiz tuzak: RGBA piksel dizisine film greni efekti uygulayan `Random` kullanımı (güvenlik amacı yok).
- `CRY004/SessionTokenIssuer.cs` — Sade temiz: oturum kimliği, OTP ve parola tuzu üretimi tümüyle `RandomNumberGenerator` ile yapılır.
- `CRY004/VerificationDispatcher.cs` — Zor pozitif (CRY004): `INumericSource` arayüzü ve DI arkasına gizlenmiş `Random.Next` çıktısı SMS MFA doğrulama kodu olarak gönderilir.
- `CRY004/WorkspaceInviteFlow.cs` — Zor pozitif (CRY004): LINQ/lambda içinde `Random.Next` ile üretilen değer hesap kurtarma/davet tablosuna kaydedilir.
- `CRY005/AlgorithmPolicyChecker.cs` — Temiz tuzak: `"RSA"`, `"DSA"`, `"ECDSA"`, `"ECDH"` yalnızca yasak listesinde metin olarak geçer; gerçek işlem simetrik `HKDF` (SHA-256).
- `CRY005/DocumentAttestationBase.cs` — Zor pozitif (CRY005): soyut temel sınıf + `async` akış ve türemiş sınıfta expression-bodied `new RSACryptoServiceProvider(2048)`.
- `CRY005/KeyExchangeBroker.cs` — Temiz tuzak: `IKeyExchangeBroker` arayüzü asimetrik gibi görünür fakat içeride yalnızca simetrik `HKDF` (SHA-384) ve `AesGcm` kullanır.
- `CRY005/KeyRingRegistry.cs` — Zor pozitif (CRY005×2): generic tip argümanı `RegisterSigner<ECDsa>` ve metot grubu `RSA.Create` + extension metot.
- `CRY005/KeyRotationSchedule.cs` — Zor pozitif (CRY005): `yield return` iterator ve DI içinde `ECDsa.Create(ECCurve.NamedCurves.nistP384)`.
- `CRY005/LicenseSigner.cs` — Kolay pozitif (CRY005): doğrudan `RSA.Create(2048)` ile PSS imzalama.
- `CRY005/MessageMacService.cs` — Sade temiz: `HMACSHA256` ve `HMACSHA512` ile simetrik doğrulama.
- `CRY005/PeerAgreementService.cs` — Zor pozitif (CRY005): arayüz + `Lazy<ECDiffieHellman>` içinde `ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384)`.
- `CRY005/RegionalSalesAggregator.cs` — Temiz tuzak: `RsaMetrics`, `DsaReport`, `EcdhBatch` iş alanı kısaltmaları isim çakışması tuzağıdır; tek kripto `SHA256.HashData`.
- `CRY005/SigningFactorySwitch.cs` — Zor pozitif (CRY005×2): `switch` ifadesinde `DSA.Create(2048)` ve `ECDsa.Create(ECCurve.NamedCurves.nistP256)`.
- `Realistic/BankingSettlementEngine.cs` — Gerçekçi pozitif (CRY002 + CRY005): HSM'den anahtar alan takas dışa aktarıcıda options nesnesinde `CipherMode.ECB` ve özet imzalamada `RSA.Create(2048)`.
- `Realistic/CheckoutPaymentService.cs` — Gerçekçi pozitif (CRY003 + CRY001): sır olmayan başlık sabitlerinin yanında Base64 sabit şifreleme anahtarı ve iş ortağı webhook doğrulamasında `HMACSHA1`.
- `Realistic/CloudBackupArchiver.cs` — Gerçekçi pozitif (CRY001 + CRY002): bant uyumluluğu yolunda `TripleDES.Create()` (CBC) ve tekilleştirme yolunda `aes.EncryptEcb(...)`.
- `Realistic/IoTFirmwarePackager.cs` — Gerçekçi pozitif (CRY001 + CRY003 + CRY005): `MD5.HashData` imaj özeti, doldurulmamış `stackalloc byte[12]` nonce ve `ECDsa.Create` manifesto imzası.
- `Realistic/LoadTestHarness.cs` — Gerçekçi temiz tuzak: test sabitleri, test verisi/karıştırma için `Random`, kripto test anahtarları için `RandomNumberGenerator` ve yasaklı algoritma denylist testi.
- `Realistic/MediaTranscodePipeline.cs` — Gerçekçi temiz tuzak: dither gürültüsü, backoff jitter ve telemetri örneklemesi için `Random`, `"Content-MD5"` başlık sabiti, gerçek imza için `SHA256` ve `HMACSHA256`.
- `Realistic/PartnerApiGateway.cs` — Gerçekçi pozitif (CRY004×2): sır olmayan başlık/parametre sabitlerinin yanında `Random.Shared.GetItems` OAuth cihaz kodu ve yardımcı sınıfta `Random.NextBytes` oturum kimliği.
- `Realistic/PatientPortalAuth.cs` — Gerçekçi pozitif (CRY004×2 + CRY001): `Random.NextBytes` parola tuzu, `HashAlgorithmName.SHA1` ile PBKDF2 ve `Random.Shared.Next` SMS MFA OTP kodu.
- `Realistic/SupplyChainManifestBroker.cs` — Gerçekçi pozitif (CRY003 + CRY005): gizli olmayan taşıyıcı/liman/tarih alanlarından türetilen AES-GCM anahtarı ve `ECDiffieHellman.Create` kanal anlaşması.
- `Realistic/TenantBillingGateway.cs` — Gerçekçi temiz tuzak: `Key`/`Secret`/`Password`/`Token` yapılandırma sabitleri, `RandomNumberGenerator.Fill` ile doldurulan tamponlar, `CipherMode.ECB` reddeden koruyucu ve `AesGcm`/`HMACSHA256`.

## Tartışmalı veya Sınırda Etiket Kararları

1. **`CipherPolicyGuard.cs` ve `TenantBillingGateway.cs` (`if (mode == CipherMode.ECB) throw ...`):** `CipherMode.ECB` metni kodda geçse de yalnızca bu modu reddeden bir güvenlik koruyucusunun karşılaştırma ifadesindedir; ECB modunu etkinleştirmediği veya bir şifreleyiciye aktarmadığı için temiz (`NONE`) etiketlenmiştir.
2. **`CRY001/ChallengeAuthHandler.cs` (protokol amaçlı MD5) ve `CRY003/PaymentVaultTests.cs` (test sınıfında sabit anahtar):** Kural tanımı kullanım amacından bağımsız olduğu için her ikisi de pozitif (`CRY001` ve `CRY003`) olarak etiketlenmiştir.
3. **`CRY002/StorageCipherOptions.cs`, `CipherProfileResolver.cs`, `ExportCipherConfig.cs`, `Realistic/BankingSettlementEngine.cs`:** Satır kuralı gereği yalnızca `CipherMode.ECB` değerinin koda girdiği bildirim/özellik/switch satırı etiketlenmiş, değerin sonradan aktarıldığı `aes.Mode = ...` satırları etiketlenmemiştir.
4. **`CRY003/KeyMaterialAssembler.cs`:** Parça sabitlerinin (`SegmentA`–`SegmentC`) her biri ayrı ayrı değil, satır kuralı gereği birleştirmenin yapıldığı `string.Concat(...)` satırı (satır 26) etiketlenmiştir.
5. **`CRY004/VerificationDispatcher.cs` ve `Realistic/PartnerApiGateway.cs`:** Sarmalayıcı sınıf/arayüz üzerinden `System.Random` çağrısı yapıldığında, satır kuralı gereği doğrudan `Random` çıktısının üretildiği `.Next(...)` / `.NextBytes(...)` satırı etiketlenmiştir.
6. **`CRY005/SigningFactorySwitch.cs` (satır 26–27 desen eşleme):** `DSA dsa => ...` ve `ECDsa ecdsa => ...` satırları yeni algoritma seçimi/oluşturması değil, önceden oluşturulmuş örneğin tip eşlemesi olduğundan yalnızca `CreateAlgorithm` içindeki `DSA.Create(2048)` ve `ECDsa.Create(...)` satırları (satır 16–17) etiketlenmiştir.
