# M2 ölçüm raporu — beş kural, etiketli corpus üzerinde

Çalıştırma:

```
dotnet run --project tools/Evaluate -- tests/Corpus
```

Corpus: 45 dosya, 44 etiket, 15 temiz (`// EXPECT: NONE`) dosya.
Eşleşme ölçütü: **aynı dosya + aynı kural + aynı satır** (yalnızca birincil konum).

## Ölçüm üç aşamada ilerledi

Aşamaları ayrı tutmak önemli: yalnızca **1. aşama** kör bir ölçümdür, yani
tarayıcının daha önce hiç görmediği örnekler üzerindeki gerçek başarımıdır.
Sonraki aşamalar corpus'tan alınan geri bildirimle iyileştirilmiş sonuçlardır.

| Aşama | TP | FP | FN | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|---:|---:|---:|
| 1. Kör ilk ölçüm (corpus hiç görülmeden) | 39 | 1 | 5 | 0.975 | 0.886 | **0.929** |
| 2. M2 içi düzeltmeler (yine körlemesine, yalnızca ölçüm çıktısıyla) | 41 | 1 | 3 | 0.976 | 0.932 | **0.953** |
| 3. Corpus teşhisiyle yapılan düzeltmeler | 44 | 0 | 0 | 1.000 | 1.000 | **1.000** |

### Kural bazında

| Kural | 1. aşama F1 | 2. aşama F1 | 3. aşama: TP/FP/FN | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|:--:|---:|---:|---:|
| CRY001 — eski/kırık algoritma | 1.000 | 1.000 | 12 / 0 / 0 | 1.000 | 1.000 | **1.000** |
| CRY002 — güvensiz şifreleme modu | 1.000 | 1.000 | 8 / 0 / 0 | 1.000 | 1.000 | **1.000** |
| CRY003 — koda gömülü anahtar/IV | 0.824 | 0.900 | 10 / 0 / 0 | 1.000 | 1.000 | **1.000** |
| CRY004 — zayıf rastgelelik | 0.727 | 0.800 | 6 / 0 / 0 | 1.000 | 1.000 | **1.000** |
| CRY005 — kuantuma dayanıksız asimetrik | 1.000 | 1.000 | 8 / 0 / 0 | 1.000 | 1.000 | **1.000** |

Birim testleri: 135 test, hepsi geçiyor. Corpus `tests/CorpusBuild` ile temiz derleniyor
(semantik çözümlemenin geçerli olması buna bağlı).

## Corpus artık bir geliştirme kümesidir

Corpus ayrı bir oturumda, tarayıcı kodu görülmeden üretildi ve donduruldu. 1. ve 2.
aşamada kural yazan oturum corpus dosyalarını hiç açmadı: kurallar oturumun kendi yazdığı
satır içi örneklerle geliştirildi, corpus yalnızca ölçüm için çalıştırıldı. 2. aşamadaki
düzeltmeler de dosyalar açılmadan, yalnızca toplu ölçüm çıktısıyla (dosya + satır + kuralın
kendi bulgu gerekçesi) ve genellenebilir anlamsal gerekçelerle yapıldı.

**3. aşamada bu körlük bilerek bırakıldı:** kalan dört farkın nedeni corpus'a bakılarak
teşhis edildi ve düzeltmeler bu teşhise göre yapıldı. Bu yüzden 0.977'lik skor artık
görülmemiş veri üzerindeki başarım değil, **geliştirme kümesi üzerindeki uyum**dur.
Raporlanacak kör başarım 1. aşamadır (F1 0.929); 3. aşama, kuralların son hâlinin bu
örnek kümesini ne kadar açıkladığını gösterir.

Sonraki ölçümlerin yine kör olması için yeni, görülmemiş etiketli örnekler (hold-out
kümesi) gerekir. Öneri: M3 öncesinde ayrı bir oturumda ikinci bir corpus üretilsin ve
yalnızca son ölçümde bir kez çalıştırılsın.

Her aşamada, her düzeltme kendi birim testiyle geldi; corpus'a özel hiçbir şey (dosya adı,
satır numarası, örneğe özel desen) kurallarda yer almıyor.

## 3. aşamada yapılan düzeltmeler

Teşhisler Yunus'tan geldi (corpus'u okuyabilen taraf), düzeltmeler genellenebilir biçimde
yazıldı:

1. **Nesne başlatıcı atamaları izleniyor.** Alana/özelliğe yazma, onu tanımlayan tipin
   dışından da gelebilir (`new Envelope { Nonce = RandomNumberGenerator.GetBytes(12) }`);
   değer izleyicisinin kapsamı artık tipin bildirimi değil dosyanın tamamı.
2. **Boş değerler yer tutucudur, gömülü sır değil.** `string.Empty`,
   `Array.Empty<byte>()`, `[]`, `""`, `new byte[0]` anahtar olarak kullanılamaz; C#'ta
   null olmayan başlangıç değeri olarak yaygındır. Gerçek değer sonradan atanır ve
   izleyici o atamayı bulur. (Boyutu olan ama hiç doldurulmayan tampon — `new byte[16]` —
   tahmin edilebilir anahtar olarak bildirilmeye devam ediyor.)
3. **StringBuilder üzerinden akış izleniyor.** `sb.Append(...)` builder'a yazma sayılır,
   `sb.ToString()` değeri taşır; böylece karakter karakter kurulan token'lar güvenlik
   adlı metodun dönüş değerine kadar izlenebiliyor. `Task<T>`/`ValueTask<T>` dönüşleri
   açılıyor ve `Async` gibi ekler baş adı değiştirmiyor (`CreateTokenAsync` bir token üretir).
4. **Düşük entropili parçalı birleştirme gömülü sayılıyor.** `"key-" + tenantId`,
   `$"service-key-{counter}"`, `string.Format("key-{0}", id)`: değişken parça yalnızca
   sayı/bool/enum ise anahtarı tahmin edilemez yapmaz. En az bir parçanın gerçekten koda
   gömülü olması aranıyor; dışarıdan gelen bir sırla birleştirme bulgu üretmiyor.

5. **Dizi elemanı, `new string(char[])` ve birleştirme değer taşır.** Karakter karakter
   kurulan bir değerin akışı artık uçtan uca izleniyor:
   `_source.Next(...)` → `chars[i] = ...` → `new string(chars)` → `"ak_" + ...` →
   güvenlik adlı metodun dönüşü. Birleştirme parçalarına inme yalnızca CRY004 için
   açık; CRY003 birleştirmeyi tek bir "montaj" kaynağı olarak görmeye devam ediyor,
   çünkü bulgusunu parçaların bildirim satırlarına değil anahtarın kurulduğu satıra
   koyuyor.

6. **Özet alma değeri gizlemez.** `SHA256.HashData(x)`, `hash.ComputeHash(x)` ve
   benzerleri değer taşıyıcısı sayılıyor: özet geri döndürülemez ama
   *belirlenimcidir*, yani sabit bir girdinin özeti de sabittir. Koda gömülü bir
   metinden türetilen anahtar gizli değildir. Girdi dışarıdan geliyorsa (parametre,
   ortam değişkeni) zincir orada kopar ve bulgu üretilmez.

Yan düzeltme: statik çağrılarda (`string.Format`, `string.Concat`) "alıcı" bir değer değil
tip adıdır; parça listesine alınmamalı.

## Açık fark kalmadı — son farkın teşhisi

Corpus'ta düzeltme gerekmedi; etiketler tutarlıydı. `KeyConcatAndZeroIv.cs` incelemesi:
tarayıcının o dosyadaki tek bulgusu 20. satırdaydı (sıfır IV, `aes.IV` hedefi); 9./10.
satırdaki `const` bildirimlerine bulgu konmuyordu. Yani "bulgu const satırına kayıyor,
etiket birleştirme satırında" türünden bir tutarsızlık yoktu ve
`KeyDerivedFromConstField`'daki etiket yerleşimiyle çelişki oluşmuyordu.

Kaçırılan satır şuydu:

```csharp
aes.Key = SHA256.HashData(Enc.UTF8.GetBytes(Prefix + "-" + Suffix + tenant.Length));
```

Zincirin iç halkaları zaten çözülüyordu: `Enc` alias'ı sembol üzerinden `System.Text.Encoding`'e
bağlanıyor, `Prefix + "-" + Suffix` semantic model tarafından tek bir sabite katlanıyor,
`tenant.Length` ise entropi katmayan bir sayı olarak ayıklanıyor. Kopan tek halka en dıştaki
**özet çağrısıydı**: `SHA256.HashData(...)` değer taşıyıcısı sayılmıyordu. Düzeltmeden sonra
bulgu, anahtarın kurulduğu satıra konuyor.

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
(ad çözümleme, baş ad kuralı ve kriptografi dışı sözcükler), `KeyMaterial` (anahtar
malzemesi hedefleri), `ValueOriginResolver` (geriye değer izleme: bildirim başlatıcısı,
atamalar, nesne başlatıcılar, eleman yazmaları, tamponu dolduran çağrılar, takma adlar,
`StringBuilder`, kaynak metot dönüşleri ve değer taşıyan dönüşümler).

## Deneyip geri alınanlar

- **"Güvenlik adlı metot/tip içindeki her `Random` çağrısını bildir"** (CWE-338 tarzı
  kapsam kuralı): temiz bir corpus dosyasında yanlış pozitif üretti (aynı sınıfta CSPRNG
  ile token üretimi + `Random` ile yeniden deneme bekleme süresi) ve hiçbir kaçırılanı
  kazandırmadı. CLAUDE.md'nin "`Random`'ın kripto dışı kullanımı bulgu değildir, bu ayrım
  kuralın özü" ilkesi kesinlik lehine karar verdi; ayrım artık birim testle korunuyor.
