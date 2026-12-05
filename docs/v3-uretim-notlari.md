# CorpusV3 – Notlar

Hold-out test kümesi: 60 dosya, 50 etiket. Klasör yapısı ve kurallar `T-002.md`'de.
Her satırda: **dosya** – ne test ediyor · neden zor / neden tuzak. "K" = kolay, "Z" = zor, "Akış" = hatanın değerin nereye gittiğine bağlı olduğu örnek.

## CRY001 – Eski/kırık algoritma
| Dosya | Tür | Ne test ediyor / neden zor |
|---|---|---|
| `ChecksumHelper.cs` | Hatalı K | `MD5.Create()` ile dosya özeti, doğrudan. |
| `PartnerCallbackVerifier.cs` | Hatalı Z | `HMACSHA1` sadece generic tip argümanı olarak geçiyor (`new MacFactory<HMACSHA1>()`), oluşturma `new TMac()` içinde; sözlük başlatıcıda güvenli HMAC'lerin arasına gömülü. |
| `DigestCatalog.cs` | Hatalı Z | `SHA1.Create` / `MD5.Create` metot grubu olarak `Func<HashAlgorithm>` sözlüğüne giriyor; çağrı `factory()` üzerinden. 2 etiket. |
| `CredentialRehasher.cs` | Hatalı Z | `HashAlgorithmName.SHA1` `static readonly` alanda; PBKDF2'ye alan adıyla gidiyor. Kod "eski hash'i doğrula + yükselt" amaçlı (bkz. tartışmalı kararlar). Record `with` ifadesi. |
| `SymmetricEngineProvider.cs` | Hatalı Z | `TripleDES.Create()` / `RC2.Create()` `switch` ifadesi kollarındaki lambda'larda, `Lazy<Func<…>>` içinde, `internal` sınıf `interface` arkasında. 2 etiket. |
| `ArchiveEntryIndex.cs` | Hatalı Z | `using Fingerprint = …SHA1;` alias'ı + `Fingerprint.HashData(span, stackalloc)`; iterator (`yield`). Kodda "SHA1" yalnızca alias satırında geçiyor. |
| `ContentFingerprint.cs` | Temiz tuzak | Sınıf adı `Md5CompatibleFingerprint`, sabit `"md5_fingerprint"`, yorumlarda MD5; gerçek algoritma SHA-256. |
| `HashPolicyParser.cs` | Temiz tuzak | `"MD5"`, `"SHA1"` string'leri ve `nameof(MD5)` yalnızca reddetmek için; `switch` ifadesi `throw` kolu. |
| `ComplianceScanReport.cs` | Temiz tuzak | `enum WeakPrimitive { MD5, SHA1, DES, TripleDES, RC2, HMACMD5 }` – sadece rapor; hiç kripto çağrısı yok. |
| `ReleaseManifestSigner.cs` | Temiz alternatif | `IncrementalHash.CreateHMAC(SHA384)` + `SHA512`, anahtar DI ile gelen `IManifestKeyStore`'dan. |

## CRY002 – ECB
| Dosya | Tür | Ne test ediyor / neden zor |
|---|---|---|
| `LegacyBlobCipher.cs` | Hatalı K | `aes.Mode = CipherMode.ECB;` |
| `CardTokenVault.cs` | Hatalı Z | `EncryptEcb` bir extension metodun (`SealBlock`) içinde, `SymmetricAlgorithm` üzerinde; çağıran kodda ECB kelimesi yok. |
| `ReportEncryptor.cs` | Hatalı Z | ECB bir options `record`'unun property varsayılanı; `aes.Mode = _options.Mode` satırı etiketlenmiyor. |
| `FieldProtector.cs` | Hatalı Z | Taban sınıf CBC; türetilmiş sınıf `protected override` ile `static readonly` alandaki ECB'yi döndürüyor. Kalıtım/override. |
| `TelemetryPacketCodec.cs` | Hatalı Z | ECB yalnızca `switch` ifadesinin `"lowpower"` kolunda; diğer kollar güvenli. |
| `SaveGameReader.cs` | Hatalı Z | `DecryptEcb(ReadOnlySpan, Span, …)` async metodun içindeki local function'da. |
| `PayloadCompatCipher.cs` | Temiz tuzak | Metot adları `EncryptEcbCompat` / `DecryptEcbCompat`; gövde `EncryptCbc`/`DecryptCbc` + rastgele IV. İsim eşleştirmesi yapan tarayıcıyı yakalar. |
| `CipherOptionsValidator.cs` | Temiz tuzak | `options.Mode == CipherMode.ECB` yalnızca reddetmek için karşılaştırma. |
| `MessageSealer.cs` | Temiz alternatif | `AesGcm` (tag boyutlu yeni ctor), rastgele nonce, `record struct`. |
| `UploadInspector.cs` | Temiz tuzak | Yüklenen dosyada tekrar eden blokları sayarak "ECB ile üretilmiş mi" tahmini; `LooksLikeEcb` property'si, hiç şifreleme yok. |

## CRY003 – Gömülü / tahmin edilebilir anahtar, IV, nonce, salt
| Dosya | Tür | Ne test ediyor / neden zor |
|---|---|---|
| `ConfigBackupCrypto.cs` | Hatalı K | `aes.Key = Encoding.UTF8.GetBytes("…")` literal. |
| `ArchivePasswordProtector.cs` | Hatalı Z | Salt, options `record`'unda `init` property varsayılanı olarak literal; PBKDF2'ye `_options.Salt` olarak gidiyor. |
| `PreferencesStore.cs` | Hatalı Z | `const string InstallSecret` → extension `ToAesKey()` (SHA-256) → `Lazy<byte[]>` → `aes.Key`. Literal, kullanımdan iki sınıf uzakta; aynı sınıfta zararsız `ProductName` sabiti de var. |
| `TenantSnapshotCache.cs` | Hatalı Z · Akış | `$"{tenantId}:{date}"` hem önbellek anahtarı (zararsız) hem HKDF girdisi (tek anahtar malzemesi). Kiracı kimliği + tarih = tahmin edilebilir. |
| `LedgerFileWriter.cs` | Hatalı Z · Akış | `static readonly byte[] Preamble` dosya başlığı olarak (zararsız) ve `Clone()` ile CBC IV olarak (hata) kullanılıyor. |
| `ChatFrameEncryptor.cs` | Hatalı Z · Akış | İki `new byte[12]` tamponu: biri `RandomNumberGenerator.Fill` ile doluyor, diğeri hiç doldurulmuyor ve her çerçevede nonce olarak kullanılıyor. |
| `SecretsBootstrap.cs` | Temiz tuzak | `const string EncryptionKeyName = "APP_ENCRYPTION_KEY"` – literal ama yapılandırma adı; anahtar ortam değişkeninden. `yield` iterator. |
| `DocumentKeyDeriver.cs` | Temiz tuzak | HKDF `info` etiketleri (`"docs/invoice/v1"`) sabit literal – RFC 5869 gereği gizli değil; salt rastgele, master key dışarıdan. |
| `KeyFileProvisioner.cs` | Temiz alternatif/tuzak | `DefaultKeyPath = "keys/master.key"` yol literal'i; anahtar `RandomNumberGenerator.Fill`, IV `stackalloc` + Fill. |
| `RotatingKeyRing.cs` | Temiz tuzak | `_current = new byte[32]` ctor'da ayrılıyor, doldurma başka metotta (`Rotate()`, ctor'dan çağrılıyor). "Doldurulmamış tampon" kuralını naif uygulayan tarayıcıyı yakalar. |

## CRY004 – `System.Random` ile güvenlik değeri
| Dosya | Tür | Ne test ediyor / neden zor |
|---|---|---|
| `SmsLoginCode.cs` | Hatalı K | `new Random().Next(100000, 1000000)` SMS giriş kodu. |
| `AccountProvisioner.cs` | Hatalı Z · Akış | `Random` bir `IRandomSource` sarmalayıcısında. `NextInt` yalnızca gecikme jitter'ı (etiket yok), `Fill` → `NextBytes` parola salt'ı (etiket sarmalayıcıdaki satırda). |
| `KioskSessionBroker.cs` | Hatalı Z · Akış | `Random.Shared.Next` retry jitter (zararsız) + `Random.Shared.NextInt64()` oturum kimliği (hata), expression-bodied metot. |
| `TeamInviteService.cs` | Hatalı Z · Akış | Aynı `Random` örneğiyle iki `GetItems` çağrısı: takım adı önerisi (zararsız) ve takıma onaysız katılım kodu (hata). |
| `BackupCodeIssuer.cs` | Hatalı Z | `Lazy<Random>` + sonsuz iterator (`yield`) + LINQ `Take/Select`; kurtarma kodları. |
| `AuditTrailEncryptor.cs` | Hatalı Z · Akış | `Random`'dan türeyen `PipelineRandom`; `Chance()` (NextDouble) log örnekleme için zararsız, `NextBytes(stackalloc span)` IV için hata. Olay (`event`). |
| `RetryPolicy.cs` | Temiz tuzak | `Random` sadece backoff jitter'ı; `CancellationToken token` – "token" kelimesi. |
| `RandomOtpGenerator.cs` | Temiz alternatif/tuzak | Sınıf adı "Random…Otp"; `RandomNumberGenerator.GetInt32` ve `.GetItems`. |
| `TokenBucketLimiter.cs` | Temiz tuzak | Token-bucket hız sınırlayıcı; "token" istek kredisi, `Random` sadece dolum sapması. |
| `DungeonInstance.cs` | Temiz tuzak | Seed'li `Random` harita düzeni için (tekrar üretilebilirlik gerekli); katılım token'ı `RandomNumberGenerator.GetHexString`. |

## CRY005 – Kuantuma dayanıksız asimetrik
| Dosya | Tür | Ne test ediyor / neden zor |
|---|---|---|
| `PayoutInstructionSigner.cs` | Hatalı K | `RSA.Create(3072)` ile imza. |
| `DevCertificateBuilder.cs` | Hatalı Z | Builder (fluent) + `ECDsa.Create(nistP384)` expression-bodied private metotta, etiket `=>` ile ifade arasında. |
| `PeerChannel.cs` | Hatalı Z | `ECDiffieHellman` `internal` sınıfta, `IKeyAgreement` arkasında, alan başlatıcısında; ikincisi karşı tarafın public key'ini içe aktarmak için. async handshake. 2 etiket. |
| `SignerRegistry.cs` | Hatalı Z | `DSA.Create` / `RSA.Create` metot grubu olarak fluent `Register(...)` zincirinde `Func<AsymmetricAlgorithm>`'a. 2 etiket. |
| `ReceiptSeal.cs` | Hatalı Z | Soyut taban sınıf; yalnızca bir `override` `new RSACryptoServiceProvider(2048)` döndürüyor; kardeş sınıf HMAC. |
| `FirmwareManifestVerifier.cs` | Hatalı Z | RSA nesnesi `X509Certificate2.GetRSAPublicKey()` ile elde ediliyor; `RSA.Create`/`new` yok (bkz. tartışmalı kararlar). |
| `WebhookSignature.cs` | Temiz alternatif | HMAC-SHA256 webhook imzası; yorumda "RSA-based" geçiyor. |
| `JwtHeaderGuard.cs` | Temiz tuzak | `"RS256"`, `"ES256"` string'leri ve hata mesajında "RSA/ECDSA" – yalnızca reddetmek için. |
| `RsaKeyRotationReminder.cs` | Temiz tuzak | Sınıf adı Rsa…; HSM envanterindeki meta veri (tarih, takma ad) üzerinde LINQ. |
| `CryptoUsageAudit.cs` | Temiz tuzak | `typeof(RSA)`, `typeof(ECDsa)`… dizisi; `IsInstanceOfType` ile envanter, hiç anahtar oluşturmuyor. |

## Realistic – gerçekçi dosyalar (99–124 satır)
| Dosya | Durum | İçerik |
|---|---|---|
| `ApiKeyManager.cs` | CRY004 + CRY001 | API anahtarı yönetimi; `partial class` iki parçada; anahtar karakterleri `_random.Next` (for gövdesi süslü parantezsiz), gizli kısım `SHA1` ile saklanıyor; `FixedTimeEquals` güvenli görüntü veriyor. |
| `EncryptedCache.cs` | **Temiz** | Generic `EncryptedCache<TValue>`, AES-GCM, rastgele nonce, anahtar options ile (vault'tan), `Lazy<EntrySealer>`, AAD = cache key. `DataKeyBase64 = string.Empty` varsayılanı anahtar değil. |
| `EmailVerificationService.cs` | CRY003 + CRY004 | E-posta doğrulama bağlantısı; HMAC anahtarı uygulama adı + ortam adından birleştiriliyor; link kimliği `NextInt64`; aynı `Random` selamlama seçiminde zararsız. |
| `DevicePairingCoordinator.cs` | CRY004 + CRY002 + CRY005×2 | IoT eşleştirme; PIN `Random`; V1 firmware için `const CipherMode V1Mode = ECB`; ECDH yerel + uzak. |
| `HealthRecordExporter.cs` | **Temiz** | Sağlık kaydı dışa aktarımı; `IAsyncEnumerable`, PBKDF2-SHA256 600k + rastgele salt, AES-GCM, `"HREXv2"u8` magic (AAD, anahtar değil), `stackalloc`. |
| `GameServerSessionManager.cs` | CRY001 + CRY004 | Oyun sunucusu; seed'li `Random` spawn için (zararsız) ve yeniden bağlanma bileti için (hata); anti-cheat `MD5.HashData` span. |
| `InvoiceSigningService.cs` | CRY005 + CRY001 | Fatura imzalama; `ECDsa.Create()` + PKCS#8 import; 2016 profili için `switch` kolunda `HashAlgorithmName.SHA1`. |
| `CliPasswordVault.cs` | **Temiz** | CLI parola kasası; PBKDF2-SHA512 600k span'e, AES-GCM, `RandomNumberGenerator.GetString`, `using` alias, local function'lar, `switch` + `when`. |
| `WebhookDispatcher.cs` | CRY003 | Webhook gönderici; `options.SigningSecret ?? "whsec_…"` geliştirme fallback'i; `Random` sadece retry jitter. |
| `LicenseKeyService.cs` | CRY002 + CRY003 + CRY001 | Lisans anahtarı; tek satırda `(CipherMode.ECB, "LIC-2017-…")` tuple'ı → 2 alt alta etiket; `TripleDES.Create()`. |

## Etiket sayıları
| Kural | Kural klasörü | Realistic | Toplam |
|---|---:|---:|---:|
| CRY001 | 8 | 4 | **12** |
| CRY002 | 6 | 2 | **8** |
| CRY003 | 6 | 3 | **9** |
| CRY004 | 6 | 4 | **10** |
| CRY005 | 8 | 3 | **11** |
| **Toplam** | 34 | 16 | **50** |

Hatalı dosya: 37 (30 kural + 7 gerçekçi) · Temiz dosya: 23 (20 kural + 3 gerçekçi).

## Tartışmalı etiket kararları
1. **Alias (`ArchiveEntryIndex.cs`)** – Etiket `using Fingerprint = …SHA1;` satırına değil `Fingerprint.HashData(...)` satırına kondu: alias bir bildirim, algoritmanın "çağrıldığı/seçildiği" yer kullanım satırı. Alias satırını raporlayan tarayıcı bu dosyada FP+FN alır.
2. **Metot grupları (`DigestCatalog`, `SignerRegistry`)** – Kurala uygun olarak `SHA1.Create` / `RSA.Create` / `DSA.Create` metot grubunun yazıldığı satır etiketlendi, `factory()` / `f()` çağrısı değil.
3. **Lambda içindeki oluşturma (`SymmetricEngineProvider`)** – `switch` kolu = lambda = `TripleDES.Create()` aynı satırda; etiket bu satırda.
4. **Eski hash'i doğrulama (`CredentialRehasher`)** – SHA1 yalnızca geçiş amaçlı doğrulama için. Kural amaçtan bağımsız olduğu için etiketlendi; tarayıcı "migration" bağlamında bastırırsa FN sayılır.
5. **Bütünlük/anti-cheat MD5 (`ChecksumHelper`, `GameServerSessionManager`)** – Kural amaç ayırt etmediği için etiketlendi.
6. **ECB karşılaştırması (`CipherOptionsValidator`)** – `== CipherMode.ECB` değeri koda "sokmuyor", yalnızca reddediyor → temiz. Tarayıcı her `CipherMode.ECB` görünümünü işaretlerse FP.
7. **ECB'nin taşındığı satır** – `ReportEncryptor` (options property), `FieldProtector` (`static readonly` alan, override property değil), `DevicePairingCoordinator` (`const`), `LicenseKeyService` (tuple alanı): etiket ECB değerinin yazıldığı satırda; `aes.Mode = x` / `cipher.Mode = Profile.Mode` satırları etiketsiz.
8. **Yalnızca bir kolda ECB (`TelemetryPacketCodec`)** – Erişilebilir bir yapılandırma değeri olduğu için etiketlendi.
9. **Birleştirme satırı (`TenantSnapshotCache`, `EmailVerificationService`)** – Anahtar malzemesi string birleştirme/interpolasyonla kuruluyor → birleştirmenin yapıldığı satır. `TenantSnapshotCache`'te birleştirme tek bir expression-bodied `ScopeOf` metodunda toplandı ki iki etiket gerekmesin.
10. **Çok satırlı dizi başlatıcı (`LedgerFileWriter`)** – Etiket bildirimin başladığı satırda (`private static readonly byte[] Preamble =`), elemanların olduğu satırlarda değil.
11. **Doldurulmamış tampon (`ChatFrameEncryptor`)** – `_frameNonce = new byte[NonceSize];` atama satırı etiketlendi (alan bildirim satırı değil, çünkü ayırma ctor'da). Aynı zamanda nonce tekrarı – tek etiket (CRY003).
12. **Literal'in uzak kullanımı (`PreferencesStore`, `ArchivePasswordProtector`)** – Etiket kullanım yerinde değil literal'in tanımlandığı `const` / property-varsayılanı satırında.
13. **`??` fallback (`WebhookDispatcher`)** – Literal yalnızca yapılandırma eksikse kullanılıyor; yine de anahtara gidebildiği için etiketlendi.
14. **HKDF `info`, yapılandırma adı, dosya yolu literal'leri** – (`DocumentKeyDeriver`, `SecretsBootstrap`, `KeyFileProvisioner`) gizli değer değil → temiz.
15. **Sarmalayıcıdaki `Random` (`AccountProvisioner`)** – Etiket çağıran taraftaki `_random.Fill(salt)` satırına değil, `Random` çıktısının üretildiği sarmalayıcı satırına (`=> _random.NextBytes(destination)`) kondu. Aynı sarmalayıcının `NextInt` satırı yalnızca jitter için kullanıldığından etiketsiz. Sarmalayıcı public interface'in internal varsayılan uygulaması.
16. **Paylaşılan üretim satırı yok** – Akış örneklerinde zararsız ve zararlı kullanım bilerek *ayrı* üretim satırlarında (`TeamInviteService` iki `GetItems`, `KioskSessionBroker` `Next` vs `NextInt64`, `AuditTrailEncryptor` `NextDouble` vs `NextBytes`, `GameServerSessionManager` spawn `Next` vs bilet `NextBytes`). Böylece etiket tek anlamlı.
17. **PIN (`DevicePairingCoordinator`)** – Ekranda gösterilen eşleştirme PIN'i OTP gibi kimlik doğrulama değeri sayıldı → CRY004.
18. **Seed'li `Random` (`DungeonInstance`)** – Harita düzeni güvenlik değeri değil → temiz; kimlik değeri CSPRNG'den.
19. **`GetRSAPublicKey()` (`FirmwareManifestVerifier`)** – `RSA.Create`/`new` yok ama satır bir RSA nesnesi üretiyor ve algoritmayı adıyla seçiyor → etiketlendi. En tartışmalı CRY005 kararı; tarayıcı yalnızca `Create`/`new` arıyorsa FN.
20. **İçe aktarılan anahtar (`PeerChannel`, `DevicePairingCoordinator`, `InvoiceSigningService`)** – Karşı tarafın public key'ini veya PKCS#8'i import etmek için yapılan `ECDiffieHellman.Create()` / `ECDsa.Create()` da etiketlendi (her oluşturma satırı ayrı).
21. **`typeof(RSA)` (`CryptoUsageAudit`)** – Tip referansı oluşturma değil → temiz.
22. **Aynı satırda iki hata (`LicenseKeyService`)** – `(CipherMode.ECB, "LIC-2017-MASTER-KEY-0001")` tuple'ı: CRY002 ve CRY003 alt alta. Anahtar ayrıca `Key => Encoding.ASCII.GetBytes(Profile.KeyMaterial)` ile dönüştürülüyor; o satır etiketsiz (literal'in tanımlandığı satır kuralı).
