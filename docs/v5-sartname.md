# Hold-Out Corpus v5 Teknik Şartnamesi (T-008)

## 1. Amaç ve İzolasyon İlkeleri

Bu şartname, bir C# kriptografik hata tarayıcısını bağımsız ve önyargısız biçimde değerlendirmek üzere üretilecek **hold-out test kümesi v5** için tasarım, etiketleme, derleme ve doğrulama kurallarını tanımlar.

- Üretim tümüyle izole çalışma klasörü içinde yapılır; dış kaynaklara, tarayıcı koduna veya önceki kümelere başvurulmaz.
- Değerlendirme öncesinde veri sızıntısını önlemek için `dogrulama.txt` ve `kayit.md` yalnızca özet sayıları, doğrulama/derleme sonuç özetlerini, özet değerlerini (SHA-256) ve oturum kayıt bilgisini içerir; örnek kod, dosya adı veya desen içermez.
- Kod dosyalarında etiket ya da ipucu veren yorum, tanımlayıcı veya dosya adı kullanılmaz.

---

## 2. Kural Tanımları ve Satır Etiketleme Sözleşmesi

Kural tanımları kullanım amacından bağımsızdır: test kodundaki sabit anahtar da CRY003'tür, protokol gereği kullanılan MD5 de CRY001'dir. Güvenlikle ilgisi olmayan `System.Random` kullanımı CRY004 değildir.

| Kural | Kapsam | Satır Etiketleme Kuralı |
|---|---|---|
| **CRY001** | Eski veya kırık simetrik/özet algoritmaları: `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2`, `HMACMD5`, `HMACSHA1`. | Algoritmanın oluşturulduğu veya adıyla seçildiği satır (`MD5.Create()`, `MD5.HashData(...)`, `HashAlgorithmName.SHA1`, metot grubu `SHA1.Create`, tip argümanı `Compute<HMACMD5>()`, `DES.Create()`, `RC2.Create()`, `TripleDES.Create()`, `new HMACSHA1(...)`). |
| **CRY002** | Güvensiz blok şifreleme modu: ECB (`CipherMode.ECB`, `EncryptEcb`, `DecryptEcb`). | ECB değerinin koda girdiği satır (`CipherMode.ECB` sabit/özellik/switch satırı veya `EncryptEcb`/`DecryptEcb` çağrısı). Değerin sonradan aktarıldığı `aes.Mode = x;` satırı etiketlenmez. |
| **CRY003** | Koda gömülü veya tahmin edilebilir anahtar, IV, nonce, salt ya da parola: kaynak kodda yazılı sabit değer, gizli olmayan değerlerden kurulmuş anahtar veya hiç doldurulmadan kullanılan (tümü sıfır) tampon. | Tek literal için literal'in tanımlandığı satır (çok satırlı başlatıcıda bildirimin başladığı satır); parçalardan birleştirme için birleştirmenin yapıldığı satır; hiç doldurulmayan tampon için tamponun ayrıldığı (`new byte[...]`, `stackalloc byte[...]`) satır; gizli olmayan girdilerden anahtar kurulumu için anahtarın türetildiği/kurulduğu satır. |
| **CRY004** | `System.Random` (veya türevi/sarmalayıcısı) ile üretilip güvenlik amaçlı kullanılan değer: anahtar, IV, salt, token, parola, OTP, oturum kimliği, kurtarma/davet/cihaz kodu. | `Random` çıktısının üretildiği satır (`.Next(...)`, `.NextBytes(...)`, `.GetItems(...)`, `.NextInt64()` vb.). |
| **CRY005** | Kuantuma dayanıksız asimetrik algoritmalar: `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman` (türevleri dahil). | Algoritmanın oluşturulduğu veya adıyla seçildiği satır (`RSA.Create(...)`, `new RSACryptoServiceProvider(...)`, `DSA.Create(...)`, `ECDsa.Create(...)`, `ECDiffieHellman.Create(...)`, metot grubu `RSA.Create`, tip argümanı `Register<ECDsa>()`). |

Aynı satırda birden fazla kural ihlali varsa manifestte aynı satır için her kural ayrı satır olarak yazılır.

---

## 3. Boyut, Klasör Dağılımı ve Zorluk Matrisi

Küme birebir **60 `.cs` dosyası** (23 temiz, 37 hatalı) ve **50 ihlal etiketi** içerir:

| Klasör | Toplam Dosya | Temiz Dosya | Hatalı Dosya | Etiket Dağılımı |
|---|---:|---:|---:|---|
| `CRY001` | 10 | 4 | 6 | `CRY001 × 8` |
| `CRY002` | 10 | 4 | 6 | `CRY002 × 6` |
| `CRY003` | 10 | 4 | 6 | `CRY003 × 6` |
| `CRY004` | 10 | 4 | 6 | `CRY004 × 6` |
| `CRY005` | 10 | 4 | 6 | `CRY005 × 8` |
| `Realistic` | 10 | 3 | 7 | `CRY001 × 4`, `CRY002 × 2`, `CRY003 × 3`, `CRY004 × 4`, `CRY005 × 3` |
| **Toplam** | **60** | **23** | **37** | **50 etiket** |

### Zorluk ve Tuzak Dağılımı

- **Kural klasörleri (`CRY001`–`CRY005`):**
  - Her kural klasöründe yalnızca ilgili kurala ait ihlaller bulunur; başka kural ihlali kazara eklenmez (örneğin `CRY002` dosyalarında anahtarlar dışarıdan alınır veya `RandomNumberGenerator` ile üretilir; `CRY001` dosyalarında simetrik şifreler `CipherMode.CBC` kullanır).
  - Her kural klasöründe **1 temel (kolay)** hatalı dosya (toplam **5 kolay** hatalı dosya, brifteki "en az 4 kolay" ölçütünü sağlar) ve **5 zor** hatalı dosya bulunur.
  - Her kural klasöründe **4 temiz** dosyanın **3'ü tuzak** (yanlış pozitif üretmeye yatkın gerçekçi desenler), **1'i sade temiz** modern kriptografi uygulamasıdır.
- **Gerçekçi klasör (`Realistic`):**
  - Tüm dosyalar **80–150 satır** uzunluğundadır ve birden fazla tip (`class`, `record`, `interface`, `struct`) barındırır.
  - 7 hatalı dosyanın tamamı zor düzeyde olup birden fazla kuralı gerçekçi iş akışlarında birleştirir.
  - 3 temiz dosyanın tamamı çok katmanlı tuzaklar içerir.

---

## 4. Zorunlu Gerçek Dünya Zorlukları ve Dil Çeşitliliği

### 4.1. Zorunlu Senaryo Kategorileri

1. **Adında `Key`/`Password`/`Secret`/`Token` geçen sır olmayan string sabitleri (negatif):**
   - Ayar anahtarı, HTTP başlık adı, sorgu parametresi, ortam değişkeni veya sözlük anahtarı olarak kullanılan sabitler.
   - Hem temiz kriptografi dosyalarında (`CRY003`, `Realistic`) hem de gerçekçi servislerde yer alır.
2. **Adından değil akışından anlaşılan güvenlik amaçlı `System.Random` kullanımları (pozitif):**
   - Parola tuzu (PBKDF2'ye giden nötr adlı tampon),
   - OAuth 2.0 cihaz yetkilendirme kodu (`user_code` / cihaz akışı kaydına giden karakter dizisi),
   - MFA / SMS tek kullanımlık doğrulama kodu (OTP),
   - Oturum kimliği (`Set-Cookie` ve oturum tablosuna giden değer),
   - Kurtarma / davet kodu ve şifreleme anahtarı.
3. **Güvenlikle ilgisi olmayan `System.Random` kullanımları (negatif):**
   - Görüntü efekti (film greni / gürültü / dither),
   - Oyun mantığı (ganimet tablosu / hasar zarları),
   - Test verisi üretimi (sentetik sipariş ve kıyaslama verisi),
   - Yeniden deneme gecikmesi (exponential backoff jitter),
   - Telemetri örnekleme,
   - Dizi/liste karıştırma (Fisher-Yates).
4. **Tümü sıfır tamponlar:**
   - Pozitif: `new byte[16]` (IV) ve `stackalloc byte[12]` (nonce) hiç doldurulmadan doğrudan şifreleyiciye verilir.
   - Negatif: Aynı şekilde ayrılıp kullanılmadan önce `RandomNumberGenerator.Fill` ile doldurulur.
5. **Test sabitleri:**
   - Pozitif: Test sınıfında çok satırlı byte dizisi olarak tanımlı sabit şifreleme anahtarı (`CRY003`).
   - Negatif: Test sınıfında alan/başlık/örnek girdi adları için sır olmayan sabitler ve `RandomNumberGenerator` ile dinamik anahtar üretimi.

### 4.2. C# Dil ve Mimari Çeşitliliği

Her dosya farklı bir teknik ya da yapısal hile dener. Küme genelinde şu yapıların tamamı kullanılır:

- Generic metotlar ve tip kısıtları (`<T> where T : ...`)
- Extension metotlar (`this ...`)
- Lambda ifadeleri ve LINQ (`.Select(...)`, `Func<...>`)
- `record` türleri
- `partial class` (aynı dosya içinde parçalı bildirim)
- Local function (metot içi yardımcı işlev)
- Expression-bodied üyeler (`=>`)
- `static readonly` alanlar
- Options / Settings nesneleri
- Dependency Injection (arayüz kurucu enjeksiyonu)
- Arayüz arkasına saklanmış somut uygulamalar
- `async`/`await` ve `Task<T>`
- `Span<byte>` ve `stackalloc`
- `switch` ifadeleri
- Factory / Builder desenleri
- Kalıtım (`abstract class` ve `override`, `System.Random` türevi)
- Iterator (`yield return` / `IEnumerable<T>`)
- `Lazy<T>`

---

## 5. Dosya Planı Özeti

### 5.1. `CRY001/` (6 hatalı, 4 temiz — CRY001 × 8)
- **Hatalı (8 etiket):**
  1. `FileChecksumService.cs` — Kolay: `MD5.Create()` (1 etiket).
  2. `DigestPipeline.cs` — Zor: generic `ComputeTag<HMACMD5>()` + metot grubu `SHA1.Create` (2 etiket).
  3. `ChallengeAuthHandler.cs` — Zor: `partial class` + expression-bodied `MD5.HashData(...)`, protokol gereği digest kimlik doğrulama (1 etiket).
  4. `PasswordHasherProfile.cs` — Zor: `switch` ifadesiyle `HashAlgorithmName.SHA1` seçimi (1 etiket).
  5. `ArchiveCipherFactory.cs` — Zor: factory + `async`/`await` içinde `DES.Create()` ve `RC2.Create()` (`CipherMode.CBC`, dış anahtar/IV) (2 etiket).
  6. `RecordBlockProcessor.cs` — Zor: kalıtım + extension metot + iterator (`yield return`), türemiş sınıfta `TripleDES.Create()` (`CipherMode.CBC`) (1 etiket).
- **Temiz (4 dosya):**
  7. `ArtifactIntegrityWorker.cs` — Sade temiz: `SHA256.Create()` ve `SHA512.HashData`.
  8. `HashPolicyRegistry.cs` — Tuzak: `"MD5"` ve `"SHA1"` adlarını reddeden politika, `SHA256`/`SHA384` oluşturur.
  9. `ContentTagFormatter.cs` — Tuzak: `"Content-MD5"` başlık sabiti ve `"sha1_ref"` sütun adı, gerçek doğrulama `HMACSHA256`.
  10. `DispatchBundleArchiver.cs` — Tuzak: `Aes` (CBC) + `IncrementalHash(SHA256)` + `DespatchRecord` / `"rc2"` sürüm etiketi.

### 5.2. `CRY002/` (6 hatalı, 4 temiz — CRY002 × 6)
- **Hatalı (6 etiket):**
  1. `BlockEncoder.cs` — Kolay: `aes.Mode = CipherMode.ECB;` (1 etiket).
  2. `StorageCipherOptions.cs` — Zor: options sınıfında `CipherMode.ECB` varsayılan özellik (1 etiket).
  3. `PacketEncryptor.cs` — Zor: `Span<byte>` + extension metot içinde `aes.EncryptEcb(...)` (1 etiket).
  4. `CipherProfileResolver.cs` — Zor: `record` + `switch` ifadesinde `CipherMode.ECB` dönüşü (1 etiket).
  5. `RecordSealer.cs` — Zor: local function + `aes.DecryptEcb(...)` çağrısı (1 etiket).
  6. `ExportCipherConfig.cs` — Zor: arayüz + DI + expression-bodied `=> CipherMode.ECB` (1 etiket).
- **Temiz (4 dosya):**
  7. `EnvelopeVaultService.cs` — Sade temiz: `AesGcm` + `RandomNumberGenerator.Fill`.
  8. `CipherPolicyGuard.cs` — Tuzak: `if (mode == CipherMode.ECB) throw ...` doğrulama koruyucusu + `CipherMode.CBC`.
  9. `ExchangeRateFeed.cs` — Tuzak: `CentralBankSource.ECB` iş alanı enum'u + `aes.EncryptCbc`.
  10. `DocumentArchiver.cs` — Tuzak: `CipherMode.CBC`/`CipherMode.CFB`, `DecryptCbc` ve `EncryptionKeyHeader` sabiti.

### 5.3. `CRY003/` (6 hatalı, 4 temiz — CRY003 × 6)
- **Hatalı (6 etiket):**
  1. `OrderSigner.cs` — Kolay: sabit string anahtar ile `HMACSHA256` (1 etiket).
  2. `StreamCipherAdapter.cs` — Zor: hiç doldurulmayan `new byte[16]` tamponunun `EncryptCbc` IV'si olarak kullanılması (1 etiket).
  3. `KeyMaterialAssembler.cs` — Zor: `partial class` içinde parçaların birleştirilmesiyle oluşturulan anahtar (1 etiket).
  4. `TenantKeyResolver.cs` — Zor: `Environment.MachineName` ve kiracı kimliğinden (gizli olmayan girdiler) kurulan AES anahtarı (1 etiket).
  5. `PaymentVaultTests.cs` — Zor: test sınıfında çok satırlı `static readonly byte[]` anahtar sabiti (1 etiket).
  6. `CredentialDerivationCache.cs` — Zor: `Lazy<byte[]>` içinde koda gömülü salt sabiti ile PBKDF2-SHA256 (1 etiket).
- **Temiz (4 dosya):**
  7. `KeyStoreClient.cs` — Sade temiz: `async` anahtar kasası arayüzü + `AesGcm` + `RandomNumberGenerator`.
  8. `VaultHeaderClient.cs` — Tuzak: `MasterKeyName`, `ApiTokenHeader`, `ClientSecretEnvVar`, `PasswordQueryParam` sabitleri + `AesGcm` ve `HMACSHA256`.
  9. `FrameSealProcessor.cs` — Tuzak: ayrıldıktan sonra `RandomNumberGenerator.Fill` ile doldurulan anahtar ve `stackalloc` nonce.
  10. `EnvelopeTestFixtures.cs` — Tuzak: test sınıfında sır olmayan alan/başlık/örnek sabitleri + `RandomNumberGenerator.GetBytes`.

### 5.4. `CRY004/` (6 hatalı, 4 temiz — CRY004 × 6)
- **Hatalı (6 etiket):**
  1. `EnvelopeKeyFactory.cs` — Kolay: `new Random().NextBytes(...)` ile `AesGcm` anahtarı (1 etiket).
  2. `AccountRegistrar.cs` — Zor: local function içinde `Random.NextBytes` ile üretilip PBKDF2'ye tuz olarak verilen nötr adlı tampon (1 etiket).
  3. `DevicePairingService.cs` — Zor: `async` OAuth cihaz yetkilendirme akışında `Random.Shared.GetItems(...)` ile üretilen cihaz/kullanıcı kodu (1 etiket).
  4. `VerificationDispatcher.cs` — Zor: arayüz arkasına gizlenmiş `Random.Next(...)` + DI ile üretilen SMS/MFA OTP kodu (1 etiket).
  5. `CookieSessionStore.cs` — Zor: `System.Random` türevi sınıftan `NextInt64()` ile üretilen `HttpOnly` oturum kimliği (1 etiket).
  6. `WorkspaceInviteFlow.cs` — Zor: LINQ/lambda içinde `Random.Next(...)` ile üretilen hesap kurtarma/davet kodu (1 etiket).
- **Temiz (4 dosya):**
  7. `SessionTokenIssuer.cs` — Sade temiz: `RandomNumberGenerator` ile oturum token'ı, OTP ve tuz üretimi.
  8. `FilmGrainFilter.cs` — Tuzak: görüntü efekti (film greni gürültüsü) için `Random`.
  9. `DungeonLootTable.cs` — Tuzak: oyun mantığı (ganimet ve hasar hesaplaması) için `Random.Shared`.
  10. `BackoffTelemetryClient.cs` — Tuzak: yeniden deneme gecikmesi, telemetri örneklemesi, Fisher-Yates karıştırma ve sentetik test verisi için `Random`.

### 5.5. `CRY005/` (6 hatalı, 4 temiz — CRY005 × 8)
- **Hatalı (8 etiket):**
  1. `LicenseSigner.cs` — Kolay: `RSA.Create(2048)` ile SHA-256/PSS imzalama (1 etiket).
  2. `SigningFactorySwitch.cs` — Zor: `switch` ifadesinde `DSA.Create(2048)` ve `ECDsa.Create(...)` (2 etiket).
  3. `PeerAgreementService.cs` — Zor: arayüz + `Lazy<ECDiffieHellman>` içinde `ECDiffieHellman.Create(...)` (1 etiket).
  4. `KeyRingRegistry.cs` — Zor: generic `RegisterSigner<ECDsa>()` + metot grubu `RSA.Create` + extension metot (2 etiket).
  5. `DocumentAttestationBase.cs` — Zor: kalıtım + expression-bodied `new RSACryptoServiceProvider(2048)` (1 etiket).
  6. `KeyRotationSchedule.cs` — Zor: iterator (`yield return`) + `record` içinde `ECDsa.Create(...)` (1 etiket).
- **Temiz (4 dosya):**
  7. `MessageMacService.cs` — Sade temiz: `HMACSHA256` / `HMACSHA512` ve sabit zamanlı karşılaştırma.
  8. `RegionalSalesAggregator.cs` — Tuzak: `RsaMetrics`, `DsaReport`, `EcdhBatch` iş alanı kısaltmaları + `SHA256`.
  9. `AlgorithmPolicyChecker.cs` — Tuzak: `"RSA"`, `"DSA"`, `"ECDSA"`, `"ECDH"` adlarını reddeden politika + `HKDF` (SHA-256).
  10. `KeyExchangeBroker.cs` — Tuzak: `IKeyExchangeBroker` arayüzü arkasında saf simetrik `HKDF` + `AesGcm`.

### 5.6. `Realistic/` (7 hatalı, 3 temiz — 80–150 satır, çoklu sınıf, 16 etiket)
- **Hatalı (7 dosya; `CRY001 × 4`, `CRY002 × 2`, `CRY003 × 3`, `CRY004 × 4`, `CRY005 × 3`):**
  1. `CheckoutPaymentService.cs` — Ödeme/webhook servisi: `HMACSHA1` (`CRY001`) + koda gömülü anahtar (`CRY003`) + sır olmayan başlık sabitleri.
  2. `PatientPortalAuth.cs` — Sağlık portalı kimlik doğrulama: `HashAlgorithmName.SHA1` (`CRY001`) + `Random` parola tuzu (`CRY004`) + `Random` MFA OTP (`CRY004`).
  3. `IoTFirmwarePackager.cs` — IoT yazılım paketleyici: `MD5.HashData` (`CRY001`) + doldurulmamış `stackalloc byte[12]` nonce (`CRY003`) + `ECDsa.Create` (`CRY005`).
  4. `BankingSettlementEngine.cs` — Bankacılık takas motoru: options içinde `CipherMode.ECB` (`CRY002`) + `RSA.Create` (`CRY005`).
  5. `CloudBackupArchiver.cs` — Yedekleme arşivleyici: `TripleDES.Create` (`CRY001`) + `EncryptEcb` (`CRY002`).
  6. `PartnerApiGateway.cs` — Çok kiracılı OAuth cihaz akışı ve oturum geçidi: `Random.Shared.GetItems` cihaz kodu (`CRY004`) + `Random.NextBytes` oturum token'ı (`CRY004`) + sır olmayan başlık sabitleri.
  7. `SupplyChainManifestBroker.cs` — Lojistik manifesto aracısı: gizli olmayan alanlardan kurulan anahtar (`CRY003`) + `ECDiffieHellman.Create` (`CRY005`).
- **Temiz (3 dosya, tümü tuzak):**
  8. `TenantBillingGateway.cs` — Faturalama geçidi: `Key`/`Secret`/`Password`/`Token` adında yapılandırma sabitleri, `RandomNumberGenerator.Fill` ile doldurulan tamponlar, `CipherMode.ECB` reddeden koruyucu, `AesGcm` + `HMACSHA256`.
  9. `MediaTranscodePipeline.cs` — Medya işleme hattı: dither/gren, backoff jitter ve örnekleme için `Random`, `"Content-MD5"` başlık sabiti, gerçek doğrulama için `SHA256` ve `HMACSHA256`.
  10. `LoadTestHarness.cs` — Yük ve entegrasyon test koşucusu: test sınıfında sır olmayan sabitler, test verisi ve karıştırma için `Random`, kripto test anahtarları için `RandomNumberGenerator`, kırık algoritma reddetme testi.

---

## 6. Kodlama, Derleme ve Doğrulama Standartları

- **Derleme:** `CorpusV5Build/CorpusV5Build.csproj` projesi `net8.0` hedefler, yalnızca BCL kullanır (dış NuGet paketi yoktur) ve `../corpus/**/*.cs` dosyalarının tamamını tek kütüphane olarak **0 hata** ile derler. Çakışmaları önlemek için her dosya kendine özgü nötr bir ad alanı (`namespace`) kullanır.
- **Yorum ve Adlandırma Yasağı:** Hiçbir `.cs` dosyasında (dosya adı, yorum veya ipucu metninde) `EXPECT`, `insecure`, `vulnerable`, `unsafe`, `trap`, `bad`, `safe`, `weak`, `hardcoded`, `CRY001`–`CRY005` gibi ipucu verici sözcükler bulunmaz.
- **Manifest (`labels.csv`):** İlk satır `file,rule,line`. İhlal satırı `Klasor/Dosya.cs,CRY00X,<satir>`, temiz dosya satırı `Klasor/Dosya.cs,NONE,`. Yollar `corpus/` köküne göre ve `/` ayırıcılıdır.
- **Yapısal Denetim (`validate_corpus.py`):** Python 3 standart kütüphanesiyle yazılır; dosya-manifest birebir eşleşmesini, `NONE` tekilliğini, satır numarası ve boş/yorum satırı kontrolünü, klasör/kural sayılarını, `Realistic/` satır aralığını (80–150) ve yasak kelime taramasını doğrular; bilerek bozulmuş geçici kopya üzerinde hataları yakaladığı sınanır.
- **Çıktılar ve Sürüm Kontrolü:** `uretim_notlari.md`, `dogrulama.txt` ve `kayit.md` üretilir; klasör `git init` ile yerel depoya dönüştürülür ve tüm dosyalar `T-008: ...` biçiminde Türkçe mesajla commit'lenir (uzak depo veya push yoktur).
