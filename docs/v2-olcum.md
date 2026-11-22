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
