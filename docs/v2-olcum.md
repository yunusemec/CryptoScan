# v2 (hold-out) ölçüm raporu — tek seferlik kör ölçüm

> **Tek seferlik kör ölçüm, düzeltme yapılmadı.** Bu ölçüm, `tests/CorpusV2` kümesi
> tarayıcıya hiç gösterilmeden bir kez çalıştırıldı. Kurallarda, değer izleyicisinde ve
> ad sözlüklerinde hiçbir değişiklik yapılmadı; `tests/CorpusV2` altındaki `.cs` dosyaları
> okunmadı. Aşağıdaki sayılar, tarayıcının **görmediği** örnekler üzerindeki başarımıdır.

Çalıştırma:

```
dotnet build tests/CorpusV2Build
dotnet run --project tools/Evaluate -- tests/CorpusV2
```

Küme: 60 dosya, 53 etiket, 23 temiz (`// EXPECT: NONE`) dosya. Kural klasörlerinin yanında
bir de `Realistic/` klasörü var (karışık senaryolar). `tests/CorpusV2Build` temiz derleniyor,
yani semantik çözümleme geçerli.

## Skor tablosu (olduğu gibi)

```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
---------------------------------------------------------------------------
CRY001         12       10    10     0     2      1.000       0.833   0.909
CRY002         10       11    10     1     0      0.909       1.000   0.952
CRY003         12        7     7     0     5      1.000       0.583   0.737
CRY004          9        2     2     0     7      1.000       0.222   0.364
CRY005         10       10     9     1     1      0.900       0.900   0.900
---------------------------------------------------------------------------
TOPLAM         53       40    38     2    15      0.950       0.717   0.817
```

## v1 ile karşılaştırma

| Ölçüm | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|
| v1, kör ilk ölçüm (45 dosya / 44 etiket) | 0.975 | 0.886 | 0.929 |
| v1, corpus teşhisiyle düzeltmelerden sonra (geliştirme kümesi) | 1.000 | 1.000 | 1.000 |
| **v2, kör (60 dosya / 53 etiket)** | **0.950** | **0.717** | **0.817** |

Okunması gereken şey şu: v1'deki 1.000, kuralların o örnek kümesine uyumudur; görülmemiş
veri üzerindeki başarım 0.817'dir. İki kör ölçüm arasındaki fark (0.929 → 0.817) büyük
ölçüde v2'nin daha geniş ve daha gerçekçi olmasından kaynaklanıyor: 53 etiketin yanında 23
temiz dosya var ve `Realistic/` senaryoları tek bir kuralı değil karışık kullanımları
hedefliyor.

Kesinlik iki kümede de yüksek (0.950): tarayıcı bildirdiği şeyde büyük ölçüde doğru.
Zayıf taraf duyarlılık (0.717), yani kaçırma.

## Yanlış pozitifler (2)

| Dosya:satır | Algoritma | Durum | Bulgunun gerekçesi |
|---|---|---|---|
| `CRY002/ComplianceReportBuilder.cs:17` | ECB | dosya temiz ilan edilmiş | ECB şifreleme modu seçiliyor. |
| `CRY005/AttestationProviderRegistry.cs:31` | ECDsa | bu satırda etiket yok | ECDsa kuantum bilgisayarlara dayanıksız (Shor algoritması). |

İkinci satır aynı dosyada bir kaçırılanla eşleşiyor (etiket 25. satırda, bulgu 31. satırda):
bu, "doğru dosya, yanlış satır" durumudur — kuralın konum sözleşmesi ile etiketin konumu bu
şekilde ayrışıyor. Birincisi ise ECB'nin yapılandırma dışı bir bağlamda geçtiği bir temiz
dosya; CRY002'nin ayıkladığı bağlamlar (karşılaştırma, desen eşleme, `nameof`) bu kullanımı
kapsamıyor.

## Kaçırılanlar (15)

Kaçırılan bir etikette bulgu üretilmediği için tarayıcıdan gelecek bir gerekçe yok; liste
dosya:satır olarak verilir.

| Kural | Dosya:satır |
|---|---|
| CRY001 | `CRY001/ArtifactIndexer.cs:19`, `CRY001/InboundHookValidator.cs:19` |
| CRY003 | `CRY003/OutboundQueueCipher.cs:23`, `CRY003/TenantKeyRing.cs:22`, `Realistic/DeviceEnrollmentBroker.cs:25`, `Realistic/FileVaultService.cs:22`, `Realistic/SessionManager.cs:66` |
| CRY004 | `CRY004/CredentialBootstrapper.cs:19`, `CRY004/EphemeralChannelKeys.cs:16`, `CRY004/OtpDispatcher.cs:26`, `CRY004/RecoveryCodeMinter.cs:18`, `Realistic/AccessTokenFactory.cs:43`, `Realistic/DeviceEnrollmentBroker.cs:33`, `Realistic/SessionManager.cs:53` |
| CRY005 | `CRY005/AttestationProviderRegistry.cs:25` |

## Kural bazında okuma

- **CRY002 (F1 0.952)** ve **CRY001 (0.909)**, **CRY005 (0.900)**: tip ve sembol
  çözümlemesine dayanan kurallar görülmemiş kodda da iyi çalışıyor. Bu beklenen sonuç:
  tespit, adlandırmadan bağımsız olarak taban tip zinciri ve sembol kimliği üzerinden
  yapılıyor.
- **CRY003 (0.737)**: gömülü anahtar tespiti, değerin hedefe kadar izlenebilmesine bağlı.
  Beş kaçırılan, v1'de karşılaşılmayan akış biçimleri olduğunu gösteriyor.
- **CRY004 (0.364, duyarlılık 0.222)**: en zayıf halka. Kural iki şeye birlikte dayanıyor:
  (a) güvenlik amaçlı hedefin **adını** tanımak, (b) değeri o hedefe kadar **izleyebilmek**.
  V1'de bu iki liste o kümedeki örneklere göre olgunlaştı; yeni adlandırma ve akış
  biçimlerinde dokuz etiketin yedisi kaçtı. Kesinliğin 1.000 kalması, yaklaşımın yanlış
  alarm üretmediğini ama kapsamının dar olduğunu söylüyor.

Genel sonuç: sembol/tip tabanlı kurallar genelleşiyor, ad ve veri akışı tabanlı kurallar
(CRY003, özellikle CRY004) genelleşmiyor. Bu, M4/M5'te LLM destekli bir katmanın en çok
değer katacağı yeri de işaret ediyor.

## Bundan sonrası (bu raporda yapılmadı)

Bu ölçümden sonra kurallara yapılacak her düzeltme, `tests/CorpusV2`'yi de bir geliştirme
kümesine dönüştürür. Sırayla:

1. Bu rapordaki 15 kaçırılan ve 2 yanlış pozitif incelenip genellenebilir düzeltmeler
   yazılabilir (öncelik CRY004 ve CRY003).
2. Düzeltmelerden sonraki skor, "v2 geliştirme kümesi üzerindeki uyum" olarak
   raporlanmalı; kör başarım olarak **bu rapordaki 0.817** kalır.
3. Üçüncü bir kör ölçüm isteniyorsa yine ayrı bir oturumda üretilmiş, görülmemiş bir
   küme (v3) gerekir.

Tez/TÜBİTAK metninde raporlanacak kör başarım: **kesinlik 0.950, duyarlılık 0.717,
F1 0.817** (60 dosya, 53 etiket, 23 temiz dosya).

---

# Ölçüm sonrası düzeltmeler (v2 artık geliştirme kümesi)

Yukarıdaki kör ölçümden sonra, yalnızca **sembol ve yapı düzeyindeki** açıklar kapatıldı.
Bu noktadan itibaren `tests/CorpusV2` de bir geliştirme kümesidir: aşağıdaki skor, kuralların
son hâlinin bu örnekleri ne kadar açıkladığını gösterir, kör başarımı değil. Kör sayı
bu raporun ilk yarısındaki **F1 0.817** olarak kalır.

Kapsam dışı bırakılanlar (bilinçli): **CRY004'ün tamamı** ve **CRY003'ün tahmin edilebilir
birleştirme tarafı**. Bu iki alan ad ve veri akışı sezgilerine dayandığı için kural
yazarak genelleştirilmesi zor; M4'te LLM destekli katmanla ele alınacak.

## Yapılan düzeltmeler

1. **CRY001 — metot grubu.** `["compat"] = SHA1.Create` gibi, çağrılmadan temsilci olarak
   geçen fabrikalar. Algoritma burada seçilir; bulgu metot grubunun yazıldığı satıra konur.
2. **CRY001 — generic tip argümanı.** `Sign<HMACMD5>(key, data)`: algoritma tip
   argümanıyla seçiliyor. Yalnızca çağrılan metodun ve oluşturulan nesnenin tip
   argümanlarına bakılır; alan/değişken tip bildirimleri oluşturma sayılmaz. Bulgu, tip
   argümanının yazıldığı satırda.
3. **CRY005 — metot grubu kaydı + temsilci çağrısı.** `registry.Register("software",
   ECDsa.Create)` kayıt satırında bildiriliyor; `factory()` çağrısı artık oluşturma
   sayılmıyor (`MethodKind.DelegateInvoke` ayıklanıyor). Bu, hem kaçırılanı hem de aynı
   dosyadaki "doğru dosya, yanlış satır" yanlış pozitifini kapattı.
4. **CRY002 — arama anahtarı yanlış pozitifi.** Sözlük/indeks başlatıcısında ve indeks
   erişiminde anahtar olarak kullanılan `CipherMode.ECB` yapılandırma değildir
   (`[CipherMode.ECB] = "yasak"`, `{ CipherMode.ECB, "..." }`, `notes[CipherMode.ECB]`).
   Politika/rapor tabloları artık temiz geçiyor.
5. **CRY003 — ctor'da ayrılıp doldurulmayan alan.** Bu şekil zaten çalışıyordu; test
   yazarken ortaya çıkan gerçek boşluk şuydu: tamponu **yalnızca okuyan** çağrılar
   doldurma sayılıyordu. İki ayrım eklendi — değer taşıyan dönüşümler
   (`Convert.ToHexString`, `Encoding.GetBytes`, `ToArray`, `HashData`…) girdilerini okur,
   doldurmaz; kaynak koddaki yardımcı metotlar ise ancak gövdesinde parametreye gerçekten
   yazıyorsa üretici sayılır (gövde bu dosyada değilse temkinli davranılır). Böylece
   `Audit(_iv)` gibi bir günlükleme çağrısı, sıfır bir IV'yi "doldurulmuş" göstermiyor.

Beş düzeltmenin hepsi birim testli (toplam 145 test geçiyor) ve hiçbiri corpus'a özel
değil: dosya adı, satır numarası ya da örneğe özel desen kullanılmıyor.

## v2 skoru (düzeltmelerden sonra)

```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
---------------------------------------------------------------------------
CRY001         12       12    12     0     0      1.000       1.000   1.000
CRY002         10       10    10     0     0      1.000       1.000   1.000
CRY003         12        7     7     0     5      1.000       0.583   0.737
CRY004          9        2     2     0     7      1.000       0.222   0.364
CRY005         10       10    10     0     0      1.000       1.000   1.000
---------------------------------------------------------------------------
TOPLAM         53       41    41     0    12      1.000       0.774   0.872
```

| | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|
| v2, kör ölçüm | 0.950 | 0.717 | 0.817 |
| v2, sembol/yapı düzeltmelerinden sonra | **1.000** | **0.774** | **0.872** |

Sembol tabanlı üç kural (CRY001, CRY002, CRY005) v2'de de tam isabete ulaştı ve yanlış
pozitif kalmadı. Duyarlılıktaki eksiğin tamamı artık kapsam dışı bıraktığımız iki alanda:
CRY003 (5 kaçırılan) ve CRY004 (7 kaçırılan).

**v1 gerileme kontrolü:** `tests/Corpus` üzerinde 44/44, kesinlik/duyarlılık/F1 = 1.000 —
düzeltmeler v1'de hiçbir şeyi bozmadı.

## M4'e devredilen kaçırılanlar (12)

| Kural | Dosya:satır |
|---|---|
| CRY003 | `CRY003/OutboundQueueCipher.cs:23`, `CRY003/TenantKeyRing.cs:22`, `Realistic/DeviceEnrollmentBroker.cs:25`, `Realistic/FileVaultService.cs:22`, `Realistic/SessionManager.cs:66` |
| CRY004 | `CRY004/CredentialBootstrapper.cs:19`, `CRY004/EphemeralChannelKeys.cs:16`, `CRY004/OtpDispatcher.cs:26`, `CRY004/RecoveryCodeMinter.cs:18`, `Realistic/AccessTokenFactory.cs:43`, `Realistic/DeviceEnrollmentBroker.cs:33`, `Realistic/SessionManager.cs:53` |

Üçüncü bir kör ölçüm isteniyorsa ayrı bir oturumda üretilmiş, görülmemiş bir küme (v3)
gerekir.
