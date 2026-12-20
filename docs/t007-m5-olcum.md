# T-007 kural açıkları ve M5 ilk sürüm (IV veri akışı)

> K-38, 06.12.2026, `dev` @ `eefc696`. Koordinatör onayı: öneriler taslak olarak gösterilir, sıradaki iş T-007, IV veri akışı kontrolü M5 doğrulayıcısına.

## T-007: üç kural açığı
Her açık için önce corpus'a bakmadan birim testi yazıldı (K-12, `tests/CryptoScan.Tests/RuleGapTests.cs`, 22 test), sonra düzeltme yapıldı.

| Açık | Değişiklik | Commit |
|---|---|---|
| 2. Çıktı tamponunu dolduran BCL çağrıları | Çerçeve metodunun yazılabilir `Span<T>`/`Memory<T>` parametresine giden tampon doldurulmuş sayılıyor. `SHA256.HashData(src, dst)`, `HMACSHA256.HashData(key, src, dst)` buna örnek; girdiler `ReadOnlySpan` olarak tanımlı. Ad listesi değil parametre tipi esas (K-06). | `84f665f` |
| 1. Arayüz/soyut üye arkasındaki doldurma | Soyut ya da arayüz metoduna giden tampon için aynı derlemedeki uygulamalar bulunuyor. Görünen uygulama parametreye yazıyorsa kaynağı izleniyor (`Random.NextBytes` → CRY004, üretim satırında). Uygulama görünmüyorsa tampon "bilinmeyen yerde dolduruldu" sayılıyor ve CRY003 verilmiyor. Tamponu yalnızca okuyan uygulamada CRY003 sürüyor. | `76bedc5` |
| 3. Gizli olmayan parçalardan kurulan anahtar | Makine/kullanıcı adı, tarih/saat ve sabit metinden kurulan anahtar CRY003 "tahmin edilebilir" (High) olarak bildiriliyor. Parametreden, yapılandırmadan ya da rastgele üreticiden gelen parça bilinmeyen sayılıyor ve bulgu üretmiyor. | `d3f4f37` |

### Etki (yalnızca kurallar)
| Küme | Önce | Sonra | Not |
|---|---:|---:|---|
| v1 | 1.000 | 1.000 | |
| v2 | 0.872 | 0.896 | CRY004 +1 TP (açık 1), CRY003 +1 TP (açık 3) |
| v3 | 0.870 | 0.891 | CRY003 −1 FP, CRY004 +1 TP |
| v4 | 0.863 | 0.894 | CRY003 −1 FP (açık 2) ve −1 FP (açık 1), CRY004 +1 TP |
| GD (20 depo) | 314 bulgu | 314 bulgu | Yeni ya da kaybolan bulgu yok; kesinlik 0.887 değişmedi |

Bütün kümeler daha önce görüldü. v2–v4'teki artış geliştirme kümesinde ölçüldü ve kanıt sayılmaz (K-15). Etkinin kanıtı v5 hold-out'ta (K-35 protokolü) ölçülür. GD'nin değişmemesi, bu açıkların incelenen gerçek projelerde görülmediğini gösteriyor. Değişiklikler GD'de yeni yanlış pozitif de üretmedi.

v4'te `TenantKeyDeriver` (açık 3'ün çıktığı dosya) hâlâ kaçırılıyor. Corpus koduna yeniden bakılmadı. Açığın genel tarifine göre en olası neden şu: anahtarın parçalarından biri parametreden geliyor ve tasarım gereği "bilinmeyen" sayılıyor (kiracı/kimlik gibi adlara göre karar verilmiyor; ad tabanlı sezgiden kaçınma, K-06).

Bilinen sınır: kaynak koddaki bir metodun adı tüketici listesindeyse (`Write`, `Send`...), yazılabilir span parametresine yazsa bile tampon doldurulmuş sayılmıyor. Testte bu yüzden `Generate` kullanıldı. Ayrı bir iş olarak not edildi.

## M5 ilk sürüm: IV veri akışı (`IvFlowCheck`)
M4(b) örnekleminde derlenip bulguyu kaldıran ama yanlış olan önerilerin hepsi IV yönetimiydi. `FixVerifier`, diğer ölçütleri geçen öneriye ek olarak üç hatayı arıyor ve bulursa `IvMisuse` veriyor:
1. Şifrelemede rastgele IV üretiliyor ama çıktıya yazılmıyor. Çıktı sayılan yerler: dönüş değeri, kopyalama/akışa yazma, out/ref parametresi, atama, tuple.
2. Çözmede yeni rastgele IV kullanılıyor (ya da `GenerateIV()` çağrılıyor).
3. IV ortam değişkeninden ya da metin sabitinden geliyor.

Kontrol sözdizimi düzeyinde bir sezgisel; yalnızca önerilen üyeye bakıyor. CRY002/CRY003 düzeltmelerinde istisna yok. Diğer kurallarda hata özgün üyede de aynen varsa öneri reddedilmiyor, çünkü hatayı öneri getirmemiş. 10 birim testi var (`IvFlowCheckTests`).

### M4(b) önerilerine etkisi (aynı öneriler, önbellekten; model yeniden çağrılmadı)
| | f8 (K-37) | f8 + M5 |
|---|---:|---:|
| Aynı 117 hedefte otomatik ölçütü geçen | 59 (0.504) | 55 (0.470) |
| `IvMisuse` | – | 4 |
| Örneklemdeki 3 "yanlış"tan yakalanan | – | 3 |
| Örneklemdeki 17 "doğru/kısmen"den yanlışlıkla reddedilen | – | 0 |

Dördüncü yakalanan öneri örneklemde değildi. Elle okundu: çözme yolunda yeni rastgele IV üretiyor, yani doğru bir yakalama.

**Önemli sınır:** kontrol, örneklemdeki yanlışlar görüldükten sonra tasarlandı. "3/3 yakalandı" örneklem içi bir sayı, kontrolün genel başarısı değil. Örneklemde kalan 17 önerinin 14'ü doğru (≈0.82, aynı sınırla).

T-007 sonrası kümede (yeni doğru pozitiflerle birlikte) 121 hedef var. Bunların 55'i (0.455) bütün ölçütleri geçiyor. Yeni 4 hedeften biri `StillReported`, üçü `CompileError`.

## Sonraki adımlar (öneri)
- v5 hold-out: T-007 ve M5 değişiklikleri birikti. K-35 protokolüyle üretilip bir kez ölçülebilir. Kararı koordinatör/Yunus verir.
- M5 kapsamı: anahtar akışı (anahtar ortam değişkeninden okunuyor ama sabit bir varsayılana düşüyor mu?), CRY004 düzeltmesinde `Random` alanının başka yerde kullanılmaya devam etmesi.
- Düzeltme istemi iyileştirmeleri (serbest metin kod bloğu, derleme hatasını geri verip bir kez yeniden deneme). Ölçümleri v5'te kanıt sayılır.
