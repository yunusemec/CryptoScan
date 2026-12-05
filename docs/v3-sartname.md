# T-002 – Hold-out corpus v3 üretimi
**Ajan:** Gemini CLI · **Çalışma yeri:** `Desktop/CorpusV3/` (boş, git dışı, izole klasör) · **Oturum:** taze, depo bağlamı yok

## Hedef
Bir C# kriptografik hata tarayıcısını ölçmek için etiketli bir **hold-out test kümesi** üret. Tarayıcının kodunu, önceki test kümelerini veya dokümanlarını GÖRMEYECEKSİN. Bu klasörün dışındaki hiçbir dosyayı açma, kalıcı hafızaya bu iş hakkında bir şey kaydetme. Amaç tarayıcıyı gerçekçi ve çeşitli kodla zorlamak.

## Kurallar
| Kimlik | Hata |
|---|---|
| CRY001 | Eski/kırık algoritma: MD5, SHA1, DES, TripleDES, RC2 (HMACMD5/HMACSHA1 dahil) |
| CRY002 | Güvensiz mod: ECB (`CipherMode.ECB`, `EncryptEcb`/`DecryptEcb`) |
| CRY003 | Koda gömülü ya da tahmin edilebilir anahtar/IV/nonce/salt. Gizli olmayan değerlerden (uygulama adı, makine adı, kiracı kimliği, sayaç, tarih) kurulmuş anahtar da tahmin edilebilirdir. |
| CRY004 | `System.Random` (veya türevi/sarmalayıcısı) ile üretilip güvenlik amaçlı kullanılan değer: anahtar, IV, salt, token, parola, OTP, oturum/istek kimliği, kurtarma kodu |
| CRY005 | Kuantuma dayanıksız asimetrik: RSA, DSA, ECDsa, ECDiffieHellman |

## Dağılım (toplam 60 dosya)
- Her kural için 6 hatalı + 4 temiz dosya (50 dosya). Hatalı: 1 kolay, 5 zor. Temiz: en az 3'ü tuzak (hata kelimesi/tipi geçiyor ama açık yok) ya da güvenli alternatif.
- CRY003 ve CRY004'ün zor örneklerinin en az yarısı, hatanın **değerin nereye gittiğine** bağlı olduğu durumlar olsun (aynı `Random` bir yerde zararsız, başka yerde token).
- 10 "gerçekçi" dosya: 80–150 satır, birden fazla sınıf, gerçek bir uygulamadan alınmış gibi (ör. API anahtarı yönetimi, şifreli önbellek, e-posta doğrulama bağlantısı, IoT cihaz eşleştirme, sağlık kaydı dışa aktarımı, oyun sunucusu oturumu, fatura imzalama, CLI parola kasası). En az 3'ü tamamen temiz; diğerleri birden fazla kurala ait hata içerebilir.

## Çeşitlilik
Farklı C# özellikleri kullan: generic'ler, extension metotlar, lambda/LINQ, record'lar, partial class, local function, expression-bodied üyeler, property + backing field, `static readonly`, yapılandırma/options nesneleri, dependency injection, interface arkasına saklanmış uygulamalar, async/await, `Span<byte>`/`stackalloc`, `switch` ifadeleri, factory/builder, kalıtım/override, iterator (`yield`), `using` alias, `Lazy<T>`, olay/temsilci. Her dosya farklı bir hile denesin; aynı kalıbı tekrarlama.

## Etiket konumu (tam olarak buna uy)
Etiket, hatalı satırın HEMEN ÜSTÜNE: `// EXPECT: CRY00X`. Aynı satırda iki hata varsa iki etiket alt alta.
- **CRY001 / CRY005:** algoritmanın oluşturulduğu ya da adıyla seçildiği satır (`MD5.Create()`, `new RSACryptoServiceProvider()`, `HashAlgorithmName.SHA1`, metot grubu olarak geçen `SHA1.Create`, tip argümanı `Foo<HMACMD5>()` …).
- **CRY002:** ECB değerinin koda girdiği satır (`CipherMode.ECB` yazılan satır, sabit/alan/property bildirimi ya da `EncryptEcb` çağrısı). Değerin sonradan taşındığı `aes.Mode = x;` satırı etiketlenmez.
- **CRY003:** tek bir gömülü literal/sabit anahtara gidiyorsa (doğrudan, hash'lenerek ya da dönüştürülerek) → literal'in tanımlandığı satır. Birden fazla parçanın birleştirilmesiyle kuruluyorsa → birleştirmenin yapıldığı satır. Boyutu verilmiş ama hiç doldurulmayan tampon → ayrıldığı satır.
- **CRY004:** `Random` çıktısının üretildiği satır (`.Next(...)`, `.NextBytes(...)`, `.GetItems(...)`, `.NextInt64()` …).
- Temiz dosyanın ilk satırı: `// EXPECT: NONE`.
- Başka kurala ait bir hata dosyaya girerse onu da etiketle.

## Biçim
- **Bütün yollar bu klasörün (`Desktop/CorpusV3/`) içindedir.** Başka bir depo, `tests/` klasörü ya da üst dizin yok; hiçbir dosyayı bu klasörün dışına yazma.
- Yol: `./tests/CorpusV3/CRY00X/<Ad>.cs`, gerçekçi dosyalar `./tests/CorpusV3/Realistic/<Ad>.cs`.
- Dosya adı içeriği ele vermesin (`EcbTrap.cs` değil, `InvoiceExporter.cs`).
- Her dosya tek başına derlenebilir (.NET 8, sadece BCL). Namespace'ler çakışmasın.
- Derleme projesi `./tests/CorpusV3Build/` altında; `tests/CorpusV3/` içinde yalnızca `.cs` dosyaları.

## Kabul ölçütleri
- `dotnet build tests/CorpusV3Build` → 0 hata. (Makinede .NET 9 SDK var, hedef `net8.0`.)
- Bir doğrulama script'i: her EXPECT etiketinin altında kod satırı var; temiz dosyalarda yalnızca ilk satırda NONE; hatalı dosyalarda en az bir etiket. Script'i bilerek bozulmuş bir kopya üzerinde de dene.
- `NOTES.md` **klasör kökünde** (tests/ içinde değil): her dosya için tek satır (ne test ediyor, neden zor/tuzak), kural bazında etiket sayıları, verdiğin tartışmalı etiket kararları.

## Rapor
Klasör kökünde `REPORT.md`: dosya/etiket sayıları, derleme ve doğrulama sonucu, tartışmalı kararlar. (Bu görevde PR yok; çıktı Yunus tarafından kontrol edilip depoya taşınacak.)
