# CryptoScan – Kriptografik Kod Analizi ve Kuantum Sonrası Geçiş Aracı

## Proje
C# kaynak kodunu tarayıp kriptografik envanter (CBOM) çıkaran, hatalı kripto kullanımlarını bulan, LLM ile düzeltme öneren ve düzeltmeyi doğrulayan bir araç. Fırat Üniversitesi Yazılım Mühendisliği bitirme projesi (danışman: Prof. Dr. Fatih Özkaynak), TÜBİTAK 2209-A başvurusuyla aynı kapsam.

## Teknoloji
- .NET 8, C#
- Roslyn (`Microsoft.CodeAnalysis.CSharp`): sözdizimi ağacı + semantic model. Regex ile tespit YOK; tip ve sembol çözümlemesiyle tespit.
- Komut satırı aracı (CLI): `cryptoscan scan <klasör> --out findings.json`,
  `cryptoscan cbom <klasör> --out cbom.json`
- Testler: xUnit. CBOM çıktısı, depoda tutulan resmî CycloneDX 1.6 JSON
  şemasıyla doğrulanır (`tests/CryptoScan.Tests/Schemas/`, JsonSchema.Net).

## Klasör yapısı
```
src/CryptoScan.Core/      # kurallar, tarayıcı motoru, bulgu modeli, envanter + CBOM
src/CryptoScan.Cli/       # komut satırı
tests/CryptoScan.Tests/   # birim testleri
tests/Corpus/             # etiketli test örnekleri (Yunus yazar)
tools/Evaluate/           # corpus üzerinde kesinlik/duyarlılık hesabı
docs/
```

## Kurallar (ilk sürüm: sadece bu 5)
| Kimlik | Tespit | Örnek |
|---|---|---|
| CRY001 | Eski/kırık algoritma | `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2` |
| CRY002 | Güvensiz şifreleme modu | `CipherMode.ECB` |
| CRY003 | Koda gömülü anahtar/IV | `aes.Key = new byte[]{...}`, sabit string'den `Encoding.GetBytes` ile anahtar |
| CRY004 | Zayıf rastgelelik | `System.Random` ile üretilip Key/IV/salt/token'a giden değer |
| CRY005 | Kuantuma dayanıksız asimetrik | `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman` |

Her bulgu: kural kimliği, dosya, satır, sütun, önem derecesi, kısa açıklama, kullanılan algoritma adı.

## Kesin kurallar
- `tests/Corpus/` içindeki dosyaları ve `// EXPECT:` etiketlerini **asla değiştirme, ekleme, silme**. Corpus ayrı bir oturumda, tarayıcı kodu görülmeden üretildi, Yunus tarafından kontrol edilip donduruldu; ölçümün geçerliliği buna bağlı. Corpus'ta bir hata görürsen sadece bildir.
- Kural yazarken `tests/Corpus/` altındaki `.cs` dosyalarını ve `README.md`'yi **okuma**. Corpus sadece `tools/Evaluate` ile, kural bittikten sonra çalıştırılır. Kuralları kendi birim testlerinle (inline örnekler) geliştir.
- Bir kuralın corpus skorunu yükseltmek için corpus'a özel hack yazma (dosya adına, satır numarasına bakmak vb.).
- Kapsam dışı (sonraki aşamalar): LLM düzeltici, doğrulayıcı, diğer diller. Sorulmadan bunlara başlama.
- Envanter/CBOM kuralların yanında **ayrı bir geçiştir** (`ScanRequest.CollectInventory`,
  varsayılan kapalı). Envantere dokunan değişiklikler beş kuralın davranışını
  değiştirmemeli; v1 ve v2 Evaluate skorları sabit kalmalı (1.000 ve 0.872).

## Corpus etiket biçimi
Her `.cs` dosyasında, hatalı satırın hemen üstünde:
```csharp
// EXPECT: CRY002
```
Hatasız (temiz) dosyaların ilk satırı:
```csharp
// EXPECT: NONE
```

## Değerlendirme
`tools/Evaluate`, corpus'u tarayıp beklenen etiketlerle karşılaştırır; kural bazında TP/FP/FN, kesinlik, duyarlılık ve F1 yazdırır. Eşleşme = aynı dosya + aynı kural + aynı satır.

**Satır kuralı:** Corpus etiketleri sorunun *kaynağı* olan satırda: literal'in tanımlandığı, `Random` çıktısının üretildiği, `CipherMode.ECB`'nin yazıldığı satır. Değerin sonradan kullanıldığı satır (`aes.Key = ...`) etiketsiz. Bu yüzden her bulgunun:
- `Line` (birincil konum) = kaynak satırı,
- `RelatedLines` (isteğe bağlı) = değerin kullanıldığı satır(lar).
Evaluate yalnızca birincil konumu eşleştirir. Bunun için tarayıcının değeri geriye doğru izlemesi gerekir (yerel değişken, alan, sabit, aynı sınıftaki metot dönüşü). Tam veri akışı analizi gerekmez.

Corpus derleme projesi: `tests/CorpusBuild/` (`dotnet build tests/CorpusBuild`). Makinede .NET 9 SDK var, hedef `net8.0`.

## Kilometre taşları
1. **M1** – İskelet + CRY002 (ECB) uçtan uca: CLI çalışıyor, corpus'ta skor çıkıyor.
2. **M2** – Kalan 4 kural, hepsi corpus'ta ölçülmüş.
3. **M3** – CBOM çıktısı (CycloneDX formatı).
4. **M4** – LLM düzeltici: bulgu + kod parçası → yama önerisi.
5. **M5** – Doğrulayıcı: yamayı uygula → derle → testleri koş → yeniden tara.

Şu anki hedef: **M4** (M1, M2 ve M3 tamam).

M3 (`docs/M3-cbom.md`): envanter geçişi + CycloneDX 1.6 CBOM çıktısı
(`cryptoscan cbom`), her varlıkta kuantum durumu, çıktı resmî şemayla
doğrulanıyor. Beş kuralın davranışı değişmedi: v1 F1 = 1.000, v2 F1 = 0.872.

M2 ölçümü (`docs/M2-olcum.md`): kör ilk ölçümde toplam F1 = 0.929; corpus teşhisiyle
yapılan düzeltmelerden sonra beş kuralın hepsi 44/44, F1 = 1.000. **Corpus artık bir
geliştirme kümesidir**, kör test kümesi değil: yeni bir kör ölçüm için ayrı bir oturumda
ikinci (hold-out) corpus üretilmeli ve yalnızca son ölçümde bir kez çalıştırılmalı.
