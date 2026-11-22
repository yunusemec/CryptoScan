# M2 ölçüm raporu — beş kural, etiketli corpus üzerinde

Çalıştırma:

```
dotnet run --project tools/Evaluate -- tests/Corpus
```

Corpus: 45 dosya, 44 etiket, 15 temiz (`// EXPECT: NONE`) dosya.
Eşleşme ölçütü: **aynı dosya + aynı kural + aynı satır** (yalnızca birincil konum).

## Skor tablosu

| Kural | Beklenen | Bulunan | TP | FP | FN | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CRY001 — eski/kırık algoritma | 12 | 12 | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CRY002 — güvensiz şifreleme modu | 8 | 8 | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CRY003 — koda gömülü anahtar/IV | 10 | 10 | 9 | 1 | 1 | 0.900 | 0.900 | 0.900 |
| CRY004 — zayıf rastgelelik | 6 | 4 | 4 | 0 | 2 | 1.000 | 0.667 | 0.800 |
| CRY005 — kuantuma dayanıksız asimetrik | 8 | 8 | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **TOPLAM** | **44** | **42** | **41** | **1** | **3** | **0.976** | **0.932** | **0.953** |

Birim testleri: 120 test, hepsi geçiyor. Corpus `tests/CorpusBuild` ile temiz derleniyor
(semantik çözümlemenin geçerli olması buna bağlı).

## Ölçümün geçerliliği

Corpus ayrı bir oturumda, tarayıcı kodu görülmeden üretildi ve donduruldu. Kuralları yazan
oturum `tests/Corpus/` altındaki hiçbir dosyayı açmadı; kurallar oturumun kendi yazdığı
satır içi örneklerle geliştirildi, corpus yalnızca ölçüm için çalıştırıldı. Ölçümden sonra
yapılan düzeltmeler de corpus dosyalarına bakılmadan, yalnızca toplu çıktı (dosya + satır +
kuralın kendi bulgu gerekçesi) ve genellenebilir anlamsal gerekçelerle yapıldı; her düzeltme
kendi birim testiyle geldi. Corpus'a özel hiçbir şey (dosya adı, satır numarası, örneğe özel
desen) kurallarda yer almıyor.

İlk ölçümden bu yana gidişat: F1 0.929 → 0.943 → 0.953.

## Açık kalan farklar

### CRY003 — 1 yanlış pozitif

`CRY002/AesGcmAuthenticated.cs:9` (temiz ilan edilmiş dosya)
Gerekçe: *"Anahtar malzemesi (nonce) tahmin edilebilir: değer boş ya da hiç doldurulmamış
(tümü sıfır)."*

Yani 9. satırdaki `new byte[...]` tampon ayırması, tarayıcıya göre hiç doldurulmuyor; dosya
temiz olduğuna göre doldurma, değer izleyicisinin tanımadığı bir biçimde yapılıyor. Ölçüm
sonrası tanınan doldurma biçimleri (hepsi birim testli): `RandomNumberGenerator.Fill/GetBytes`
(dizi, `Span`, `AsSpan()` penceresi ve `AsSpan(0, n)` dilimi dahil), `Buffer.BlockCopy`,
`Array.Copy`, `Array.Fill`, `CopyTo`, `BinaryPrimitives.Write*`, `stream.Read`, takma ad
yerel değişkenler (`Span<byte> view = nonce`), eleman yazma ve `buffer[i]++`, alıcı
konumundan doldurma (`nonce.FillRandom()`, `span.Fill/Clear`) ve kaynak koddaki yardımcı
metotlar (dönüş ya da tampon parametresi üzerinden).

Corpus'u okuyabilen biri için tek soru şu: **o dosyada nonce hangi ifadeyle dolduruluyor?**
Yukarıdaki listede olmayan bir biçimse izleyiciye eklenir (genellenebilir bir boşluktur).
Dosyada nonce gerçekten sabit/sıfır kalıyorsa bulgu doğrudur ve etiket tartışmalıdır.

### CRY004 — 2 kaçırılan

- `CRY004/InjectedRandomApiToken.cs:20`
- `CRY004/RandomSharedResetToken.cs:14`

CRY004, `System.Random` çağrılarını doğrudan bildirmez; önce güvenlik amaçlı bir *hedef*
arar (kripto API'lerinin anahtar malzemesi girdileri; adı güvenlik değeri belirten
değişken/alan/özellik/metot/parametre; böyle bir hedefe yapılan atama), sonra değeri geriye
izler. Bu iki dosyada değer, bu hedeflerin hiçbirine bağlanamadı: ya üretilen değer adı
güvenlik değeri belirtmeyen bir yere gidiyor (ör. `buffer`/`bytes` adlı bir yerelden doğrudan
bir DTO'ya), ya da hedef adı baş ad kuralına takılıyor.

Kapsam, bilerek dar tutuldu: ölçüm sırasında denenen "adı güvenlik değeri belirten metot/tip
içindeki her `Random` çağrısını bildir" kuralı, temiz bir corpus dosyasında (aynı sınıfta
CSPRNG ile token üretimi + `Random` ile yeniden deneme bekleme süresi) yanlış pozitif üretti
ve hiçbir kaçırılanı kazandırmadı; geri alındı. CLAUDE.md'nin "`Random`'ın kripto dışı
kullanımı bulgu değildir, bu ayrım kuralın özü" ilkesi burada kesinlik lehine karar verdi.

### CRY003 — 1 kaçırılan

`CRY003/KeyConcatAndZeroIv.cs:17`. Dosyadaki diğer etiket(ler) yakalandı. 17. satırdaki
anahtar, tanınan birleştirme biçimlerinden biriyle kurulmuyor olabilir (tanınanlar: string
`+`, `string.Concat`, `string.Join`, `$"{A}{B}"`, `Enumerable.Concat`) ya da parçalarından
biri koda gömülü değil — tarayıcı şu an **tamamı** gömülü olan birleştirmeleri bildiriyor.
Kısmen gömülü anahtarları da bildirmek (bir parçası sabit, diğeri dışarıdan) tartışılabilir
bir genişletme; kesinliği düşürme riski olduğu için ölçüm görülmeden karar verilmedi.

## Kuralların tespit yüzeyi (özet)

| Kural | Tespit yolları | Bulgunun konduğu satır |
|---|---|---|
| CRY001 | `new X()`, aile tipi üzerindeki statik çağrılar (`MD5.Create`, `SHA1.HashData`), dönüş tipi aileden olan çerçeve çağrıları, adıyla seçim (`HashAlgorithm.Create("MD5")`, `HashAlgorithmName.SHA1`) | algoritmanın oluşturulduğu/seçildiği satır |
| CRY002 | `CipherMode.ECB` başvuruları (alias dahil), `(CipherMode)2`, `EncryptEcb`/`DecryptEcb` | ECB değerinin koda girdiği satır |
| CRY003 | anahtar malzemesi hedefleri + geriye değer izleme; adı anahtar malzemesi belirten bildirimler | literal'in tanımlandığı / tamponun ayrıldığı satır |
| CRY004 | güvenlik amaçlı hedefler + geriye değer izleme | `Random` çıktısının üretildiği satır |
| CRY005 | `new RSACryptoServiceProvider()`, `RSA.Create()`, `cert.GetRSAPrivateKey()`, imza formatlayıcıları, `cert.PrivateKey`, adıyla seçim | anahtarın/algoritmanın koda girdiği satır |

Ortak altyapı: `Rules/Analysis/` — `CryptoTypeTable` (sembol çözümleme ve aile eşleme),
`ExpressionContext` (karşılaştırma/desen/`nameof` bağlamlarını ayıklama), `NameSegments`
(ad çözümleme ve baş ad kuralı), `KeyMaterial` (anahtar malzemesi hedefleri),
`ValueOriginResolver` (geriye değer izleme).
