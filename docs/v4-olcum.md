# v4 (hold-out) ölçüm raporu: tek seferlik kör ölçüm

> **Tek seferlik kör ölçüm, düzeltme yapılmadı.** Şartnameyi ve kümeyi Gemini (agy) izole bir klasörde kendisi yazdı (K-35). Tarayıcı geliştiricisi (Claude Code) şartnameyi, üretim notlarını ve `.cs` dosyalarını ölçümden önce açmadı. Ölçümden önce yalnızca dağılım sayılarını (manifestten), denetim ve derleme sonucunu doğruladı. Ölçümden sonra küme `tests/CorpusV4` olarak depoya alındı ve artık geliştirme kümesi (K-15).

## Ölçüm koşulları
| | |
|---|---|
| Tarih | 06.12.2026 (`results/20261206_v4_kor_olcum/`, git dışı) |
| Tarayıcı | `dev` @ `477455e`, temiz ağaç. LLM ayarı bu commit'te donduruldu: `configs/llm-qwen3-4b.json` (qwen3:4b, prompt p2, `verifyCry003: literal`, K-34) |
| Küme | 60 dosya, 50 etiket. Dağılım v3 ile birebir aynı (kural klasörü başına 10 dosya: 4 temiz, 6 hatalı; `Realistic/` 10 dosya: 3 temiz, 7 hatalı). Etiketler kodda değil `labels.csv` manifestinde. |
| Üretim | Gemini 4 Neon (High), agy 1.5.25, `--new-project`, oturum `be9d4650-…`, 05:32–05:45 (TR), yerel commit `eba52d4` (`docs/v4-uretim-kaydi.md`) |
| Ölçüm öncesi doğrulama | Klasör/kural sayıları manifestten yalnızca sayı olarak çıkarıldı ve tabloyla eşleşti. Manifest ile disk birebir uyumlu. İpucu veren yorum ya da dosya adı sayısı 0. `validate_corpus.py` GEÇTİ, `dotnet build` 0 hata/0 uyarı. `labels.csv` SHA-256 üretim kaydıyla aynı. |
| Komut | `Evaluate <corpus> --labels labels.csv` (yalnızca kurallar), aynısı `--llm configs/llm-qwen3-4b.json` ile (hibrit) |

## Skor tablosu (olduğu gibi)

Yalnızca kurallar:
```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
CRY001         12       12    12     0     0      1.000       1.000   1.000
CRY002          8        8     8     0     0      1.000       1.000   1.000
CRY003          9       11     8     3     1      0.727       0.889   0.800
CRY004         10        2     2     0     8      1.000       0.200   0.333
CRY005         11       12    11     1     0      0.917       1.000   0.957
TOPLAM         50       45    41     4     9      0.911       0.820   0.863
```

Hibrit (kurallar + yerel LLM, 34 aday: 33 CRY004, 1 CRY003 doğrulaması):
```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
CRY001         12       12    12     0     0      1.000       1.000   1.000
CRY002          8        8     8     0     0      1.000       1.000   1.000
CRY003          9       10     8     2     1      0.800       0.889   0.842
CRY004         10       10     9     1     1      0.900       0.900   0.900
CRY005         11       12    11     1     0      0.917       1.000   0.957
TOPLAM         50       52    48     4     2      0.923       0.960   0.941
```

## Kör ölçümlerin karşılaştırması
| Ölçüm | Yalnızca kurallar F1 | Hibrit F1 | CRY004 F1 (kural → hibrit) |
|---|---:|---:|---:|
| v2 kör (K-17) | 0.817 | — | — |
| v3 kör (K-31; hibrit v3'te dondurulmuş ayarla, K-33) | 0.870 | 0.905 | 0.462 → 0.889 |
| **v4 kör (tam kör, K-35)** | **0.863** | **0.941** | **0.333 → 0.900** |

Eşleştirilmiş karşılaştırma (50 etiket üzerinde): hibrit 7 etiketi kural tabanlıdan fazla buldu, kural tabanlının bulup hibritin kaçırdığı etiket yok. Kesin McNemar testi b = 7, c = 0, iki yönlü p = 0.016. Yanlış pozitif sayısı iki ayarda da 4.

## Yanlış pozitifler ve kaçırılanlar (ölçümden sonra)
Ölçümden sonra ilgili satırlar okundu.

**Yalnızca kurallar, FP (4):**
- CRY003, 3 FP:
  - `EnvelopeIvProvider.cs:33`: IV tamponu bir arayüz (`IBlockMaterialSource.Populate`) üzerinden dolduruluyor ve arkadaki uygulama `Random.NextBytes` kullanıyor. Tarayıcı arayüzün içini görmediği için tamponu "hiç doldurulmamış" sayıyor. Asıl sorun CRY004 (satır 18) ve o kaçırıldı. v3'teki `AccountProvisioner` ile aynı desen.
  - `KeyDerivationGateway.cs:28`: `stackalloc` tuz tamponu `SHA512.HashData(salt, hashSalt)` ile dolduruluyor. Tarayıcı bu çağrının hedef tamponu doldurduğunu bilmiyor. Gerçek bir tarayıcı hatası.
  - `InvoiceSettlementService.cs:35`: `SecretConfigKey = "Erp:SettlementKeyName"`, yani bir ayar adı sabiti. GD'deki desenin aynısı.
- CRY005, 1 FP: `FederationHandshake.cs:15`. Etiket `ECDiffieHellman.Create(...)` satırında (16). Tarayıcı bir üst satırdaki `new Lazy<ECDiffieHellman>(` tip argümanını da bildiriyor. Bu bir satır sözleşmesi farkı: K-09 tip argümanını "seçim" sayıyor, ama aynı nesne için iki bildirim gereksiz.

**Hibrit:** Ayar adı sabitini LLM doğrulaması düşürdü. Yerine bir CRY004 FP geldi: `MediaPipelineService.cs:44`, test karesi için tohumlu `Random` ile bayt üretimi (model tohum parametresini güvenlik değeri sandı).

**Kaçırılanlar:**
- Yalnızca kurallar 9: 8'i CRY004, 1'i CRY003. CRY003 kaçırması `TenantKeyDeriver.cs:16`: anahtar kiracı adı, makine adı ve aydan kurulan bir metnin SHA-256'sı, yani tahmin edilebilir; tarayıcı gizli olmayan parçalardan kurulan anahtarı tanımıyor.
- Hibrit 2: aynı CRY003 ve `EnvelopeIvProvider.cs:18`. Model `Random`'un arayüz arkasında bir tamponu doldurduğunu gördü ama tamponun IV olduğunu göremedi, "güvenlik dışı" dedi.

## Yorum
1. **Ana sonuç:** Tam kör bir kümede hibrit katman F1'i 0.863'ten 0.941'e çıkardı. Kazancın tamamı CRY004'ten geliyor: OTP, kurtarma kodu, cihaz kodu, oturum tanıtıcısı, çerez kimliği. Bunlar değerin güvenlik amacının adından değil kullanımından anlaşıldığı durumlar. v3'teki sonuç (CRY004 0.462 → 0.889) bağımsız bir kümede tekrarlandı.
2. **K-34 kararı tuttu.** CRY003 doğrulaması bu kez doğru bulgu düşürmedi; düşürdüğü tek bulgu gerçekten ayar adıydı.
3. Sembol tabanlı kurallar (CRY001/002/005) yeni üreticide de kararlı. CRY005'teki tek FP bir satır sözleşmesi farkı.
4. Kalan açıklar iki yerde. Birincisi arayüz arkasındaki doldurma: hem CRY003 FP'si hem CRY004 FN'si üretiyor (v3 ve v4'te aynı). İkincisi çıktı tamponu dolduran BCL çağrıları (`HashData(src, dst)`) ve gizli olmayan parçalardan kurulan anahtar. Bunlar kural tarafında düzeltilebilir. v4 artık geliştirme kümesi olduğu için düzeltmelerin etkisi yeni bir hold-out'ta ölçülür.
5. Gemini'nin gerçek kod zorluklarını (ayar adı sabitleri, test verisi `Random`'u) kümeye koyması, GD'de görülen hataların kontrollü bir kümede de görünmesini sağladı.

## Sınırlamalar
1. **Küçük küme.** 50 etiket, kural başına 8–12. McNemar anlamlı, ama kural bazında güven aralıkları geniş.
2. **Tek üretici, tek model ailesi.** v3 ve v4 aynı araçla (Gemini/agy) üretildi; üretici yanlılığı ortak olabilir. Brif v3 dağılımını ve GD'de görülen zorlukları içeriyordu, yani küme brif üzerinden tarayıcı geliştiricisinin bilgisinden etkilendi (bilerek: koordinatör kararı).
3. **İzolasyon beyana dayanıyor.** agy oturumu yalnızca izole klasöre yazdığını ve dışarıyı okumadığını beyan etti; agy günlüğü tarayıcı geliştiricisi tarafından açılmadı. Ek bir teknik kanıt yok.
4. Etiketlerde düzeltme yapılmadı; sonuç olduğu gibi.

## Depoya alınanlar (ölçümden sonra)
- `tests/CorpusV4/` (60 `.cs` + `labels.csv`), `tests/CorpusV4Build/`: derleme projesi ve üreticinin `validate_corpus.py`'si. Yollar depoya göre uyarlandı, mantık değişmedi.
- `docs/v4-sartname.md`, `docs/v4-uretim-notlari.md`, `docs/v4-uretim-kaydi.md`, `tasks/T-006.md`.
- `tests/corpus.lock` yenilendi (227 dosya). CI'ya v4 yapı denetimi, derleme ve `--labels ... --min-f1 0.862` gerileme kapısı eklendi.
