# C# Kriptografi Tarayıcısı — Etiketli Test Corpus'u

45 dosya, 5 kural × (6 hatalı + 3 temiz). Örnekler tarayıcının kodu görülmeden, onu zorlamak için yazıldı.

## Etiket sözleşmesi

- `// EXPECT: CRY00X` → **hemen altındaki satır** o kuralı ihlal ediyor. Aynı satırda iki ihlal varsa etiketler alt alta durur.
- `// EXPECT: NONE` → dosyanın ilk satırı; dosyada hiç ihlal yok.
- Başka bir kurala ait ihlal dosyaya girdiyse o da etiketli (ör. CRY001 klasöründe bir `CRY003` etiketi).
- **Türetilmiş değerler için konum kuralı:** etiket, sorunun *kaynağı* olan satırda durur — gömülü literal'in tanımlandığı satır (CRY003), `Random` çıktısının üretildiği satır (CRY004), `CipherMode.ECB` değerinin yazıldığı satır (CRY002). Değerin sonradan atandığı satır (`aes.Key = ...`) etiketlenmez. Satır toleranslı karşılaştırma yapan bir değerlendirici, bunu README'deki "neden zor" notlarıyla birlikte okumalı.

Etiket toplamları: CRY001 = 12, CRY002 = 8, CRY003 = 10, CRY004 = 6, CRY005 = 8, NONE = 15.

## Derleme

Her dosya kendi namespace'inde; dosyalar hem birlikte hem tek başlarına derlenir (.NET 8, sadece BCL).

```powershell
dotnet build tests/CorpusBuild
```

```powershell
dotnet build tests/CorpusBuild -p:CorpusFile=../Corpus/CRY003/KeyProviderBase64.cs
```

## Dosyalar

Z = zor, K = kolay, T = temiz.

### CRY001 — Eski/kırık algoritma

| Dosya | Tür | Ne test ediyor / neden zor-tuzak |
|---|---|---|
| `Md5PasswordHash.cs` | K | `MD5.HashData` ile tek satırda statik one-shot çağrı. |
| `Sha1FileChecksum.cs` | K | `SHA1.Create()` + `ComputeHash`, using declaration. |
| `HashAlgorithmFactory.cs` | Z | Factory `switch`'i içinde `MD5.Create()` ve `SHA1.Create()` dönüyor; çağıran taraf yalnızca `HashAlgorithm` ve masum bir profil adı ("fast", "compat") görüyor. |
| `AliasedTripleDes.cs` | Z | `using Cipher = ...TripleDES;` alias'ı → `Cipher.Create()`; kodda "TripleDES" kelimesi yalnızca using satırında geçiyor. |
| `DesViaBaseTypedField.cs` | Z | `DES.Create()` alan başlatıcısında, `SymmetricAlgorithm` tipinde bir alana atanıyor; metotlar yalnızca soyut taban tipi kullanıyor. |
| `MultiLegacyMixed.cs` | Z | Tek dosyada RC2 + SHA1 + MD5 (MD5 expression-bodied üye içinde, iç içe çağrı) ve ayrıca gömülü RC2 anahtarı (`CRY003`). |
| `Sha256WithLegacyNames.cs` | T | Tuzak: `md5Hash`, `sha1Style`, `ComputeMd5Compatible`, `"X-Content-MD5"`, yorumda `MD5.Create()` — gerçek özet SHA-256. |
| `AlgorithmBlocklist.cs` | T | Tuzak: "MD5", "SHA1", "DES", "TripleDES", "RC2" bir yasak listesinde string olarak; hata mesajında `MD5.Create` metni var. Hiç kripto çağrısı yok. |
| `AesGcmInsteadOfTripleDes.cs` | T | Güvenli alternatif: AES-GCM, anahtar dışarıdan, nonce CSPRNG'den; TripleDES yalnızca doc-comment'te. |

### CRY002 — Güvensiz mod (ECB)

| Dosya | Tür | Ne test ediyor / neden zor-tuzak |
|---|---|---|
| `AesModeEcbDirect.cs` | K | `aes.Mode = CipherMode.ECB;` doğrudan atama. |
| `AesEncryptEcbOneShot.cs` | K | .NET 6+ one-shot `aes.EncryptEcb(...)`. |
| `ModeFromHelperMethod.cs` | Z | Mod `ResolveMode()` yardımcı metodundan geliyor ve ECB yalnızca bir koşul dalında dönüyor; atama satırında ECB görünmüyor. Etiket `return CipherMode.ECB;` satırında. |
| `EcbViaConstField.cs` | Z | `const CipherMode DefaultMode = CipherMode.ECB` → constructor'ın varsayılan parametresi → alan → `aes.Mode = _mode`. Etiket const satırında. |
| `AliasedModeAndOneShotDecrypt.cs` | Z | `using Mode = ...CipherMode;` ile `Mode.ECB` (metinde "CipherMode.ECB" yok) + span tabanlı `DecryptEcb(ReadOnlySpan, Span, Pad.PKCS7)` aşırı yüklemesi, alias'lı `PaddingMode`. |
| `TripleDesEcbCombo.cs` | Z | `TripleDES.DecryptEcb` — aynı dosyada `CRY001` + `CRY002`; ECB bir AES nesnesinde değil. |
| `AesCbcWithEcbMentions.cs` | T | Tuzak: yorumda `EncryptEcb(...)` ve `CipherMode.ECB`, değişken adı `ecbFreeCipherText`, string'de "not ECB"; gerçek mod CBC + rastgele IV. |
| `EcbRejectingGuard.cs` | T | En zor tuzak: `CipherMode.ECB` gerçek kodda geçiyor ama yalnızca `==` karşılaştırmasında, ECB'yi **reddetmek** için; switch'te "ECB" string'i exception atıyor. |
| `AesGcmAuthenticated.cs` | T | Güvenli alternatif: AES-GCM + AAD. |

### CRY003 — Koda gömülü anahtar/IV

| Dosya | Tür | Ne test ediyor / neden zor-tuzak |
|---|---|---|
| `HardcodedKeyByteArray.cs` | K | `aes.Key = new byte[] { ... }` satır içi literal. |
| `HardcodedIvFromString.cs` | K | `aes.IV = Encoding.UTF8.GetBytes("1234567890abcdef")`. |
| `KeyDerivedFromConstField.cs` | Z | `const string` sır, `SHA256.HashData` ile "aklanıp" ayrı bir metottan anahtar olarak dönüyor; atama satırı türetilmiş anahtar gibi görünüyor. Etiket const satırında. |
| `KeyProviderBase64.cs` | Z | Arayüz arkasında provider: `Convert.FromBase64String("...")` anahtar ve `Convert.FromHexString("...")` IV; kullanım başka sınıfta, arayüz üzerinden. |
| `Pbkdf2HardcodedPasswordAndSalt.cs` | Z | PBKDF2 "doğru" görünüyor ama parola literal, salt `static readonly` ASCII literal; ikisi ayrı etiket. |
| `KeyConcatAndZeroIv.cs` | Z | Anahtar const parçaların birleşiminden (+ tahmin edilebilir `tenant.Length`), `Encoding` alias'lı (`Enc`); ayrıca sıfırlarla dolu `new byte[16]` IV — literal değeri olmayan gömülü IV. |
| `KeyFromEnvironment.cs` | T | Tuzak: `const string KeyEnvVarName` bir ortam değişkeni *adı*; yorumda örnek base64 anahtar. Anahtar ortamdan okunuyor, IV CSPRNG. |
| `GeneratedKeyWithHexAlphabet.cs` | T | Tuzak: 16 karakterlik `const string "0123456789abcdef"` anahtara benziyor ama hex alfabesi; anahtar `RandomNumberGenerator.GetBytes(32)`. |
| `CallerKeyWithMagicHeader.cs` | T | Tuzak: `static readonly byte[]` literal var ama dosya formatı magic header'ı; anahtar constructor'dan, IV CSPRNG'den. |

### CRY004 — System.Random ile anahtar/IV/salt/token

| Dosya | Tür | Ne test ediyor / neden zor-tuzak |
|---|---|---|
| `RandomNextBytesAesKey.cs` | K | `new Random().NextBytes(key)` → `aes.Key`. |
| `RandomSharedResetToken.cs` | K | `Random.Shared.Next(0, 10)` ile 6 haneli parola sıfırlama kodu. |
| `RandomFieldSalt.cs` | Z | `Random` `static readonly` alanda, salt yardımcı metotta üretiliyor ve iki çağrı sonra PBKDF2'ye gidiyor. |
| `InjectedRandomApiToken.cs` | Z | `Random` DI ile constructor'dan geliyor (`new Random()` yok); alfabeden karakter seçerek API anahtarı üretiliyor. |
| `SeededRandomLinqIv.cs` | Z | `new Random(Environment.TickCount)` + LINQ lambda içinde `rnd.Next(256)` ile IV. |
| `AliasedRandomKeyWithEcb.cs` | Z | `using Rng = System.Random;` alias'ı, `Random` parametre olarak yardımcı metoda geçiyor; aynı dosyada `EncryptEcb` (`CRY002`). |
| `CsprngTokenWithRandomBackoff.cs` | T | Tuzak: aynı dosyada hem token hem `Random.Shared.Next` var, ama `Random` yalnızca retry jitter için; token CSPRNG. |
| `RandomShuffleQuiz.cs` | T | Tuzak: `Random`, `seed`, `GenerateRandomOrder`, `PickTokenColour` ("token" kelimesi) — kripto yok, UI karıştırma. |
| `SecureSaltAndIv.cs` | T | Güvenli alternatif: `randomSalt`, `randomIv`, `randomKey`, `RandomPin` adları; hepsi `RandomNumberGenerator`. |

### CRY005 — Kuantuma dayanıksız asimetrik

| Dosya | Tür | Ne test ediyor / neden zor-tuzak |
|---|---|---|
| `RsaCreateEncrypt.cs` | K | `RSA.Create(3072)` + OAEP şifreleme. |
| `EcdsaSignData.cs` | K | `ECDsa.Create(nistP384)` + `SignData`. |
| `AsymmetricSignerFactory.cs` | Z | Switch expression factory `AsymmetricAlgorithm` döndürüyor: `DSA.Create` ve `RSA.Create` ayrı kollarda; tüketici pattern matching kullanıyor. |
| `AliasedRsaProvider.cs` | Z | `using KeyPair = ...RSACryptoServiceProvider;` → `new KeyPair()`; `.Create()` factory yok, eski CSP sınıfı. |
| `EcdhKeyAgreementHelper.cs` | Z | `ECDiffieHellman` alan başlatıcısında, sarmalayıcı `Party` sınıfı içinde; dışarıdan yalnızca `Party` görünüyor. |
| `CertificateRsaSha1Formatter.cs` | Z | RSA anahtarı sertifikadan (`GetRSAPrivateKey()`) geliyor, `AsymmetricAlgorithm` tipinde; `RSAPKCS1SignatureFormatter` (`CRY005`); SHA1 hem `HashData` ile hem `"SHA1"` string parametresiyle (`CRY001` × 2). |
| `SymmetricTransportRsaMentions.cs` | T | Tuzak: `RsaLegacyHeader = "...RSA-OAEP"`, `IsLegacyRsaClient`, doc'ta ECDiffieHellman; gerçek kripto AES-GCM. |
| `PqcMigrationInventory.cs` | T | Tuzak: "RSA", "DSA", "ECDsa", "ECDiffieHellman" sözlük anahtarları ve `RSA_Status` üye adı; hiç örnekleme yok. |
| `HmacInsteadOfEcdsa.cs` | T | Güvenli alternatif: HMAC-SHA256; `ecdsaCompatMode`, `PadToEcdsaP256Length`, `rsaOrEcdsaStyleSignature` adları tuzak. |
