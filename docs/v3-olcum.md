# v3 (hold-out) ölçüm raporu: tek seferlik kör ölçüm

> **Tek seferlik kör ölçüm, düzeltme yapılmadı.** Küme ölçümden önce depoya girmedi; tarayıcı
> geliştiricisi (Claude Code) `.cs` dosyalarını ve üretim notlarını ölçümden önce okumadı.
> Ölçümden sonra küme `tests/CorpusV3` olarak depoya alındı ve artık geliştirme kümesidir (K-15).

## Ölçüm koşulları
| | |
|---|---|
| Tarih | 06.12.2026 00:19 (`results/20261206-001927_v3_kor_olcum/`, git dışı) |
| Tarayıcı | `dev` @ `ec9a5dd`; `src/` en son `9267b1d`'de (M3) değişti, yani v2 sonrası sembol düzeltmeleri + M3 |
| Ortam | Windows 11, .NET SDK 9.0.308, şarjda, temiz git ağacı |
| Komut | `dotnet run --project tools/Evaluate -c Release -- <Desktop/CorpusV3/tests/CorpusV3> --json ...` |
| Küme | 60 dosya, 50 etiket; kural klasörü başına 10 dosya + `Realistic/` 10 dosya. Ölçümden önce üreticinin yapı denetimi (`validate_corpus.py`) GEÇTİ ve `CorpusV3Build` 0 hata/0 uyarı ile derlendi. |

## Skor tablosu (olduğu gibi)

```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
---------------------------------------------------------------------------
CRY001         12       12    12     0     0      1.000       1.000   1.000
CRY002          8        8     8     0     0      1.000       1.000   1.000
CRY003          9        8     6     2     3      0.750       0.667   0.706
CRY004         10        3     3     0     7      1.000       0.300   0.462
CRY005         11       11    11     0     0      1.000       1.000   1.000
---------------------------------------------------------------------------
TOPLAM         50       42    40     2    10      0.952       0.800   0.870
```

## Kör ölçümlerin karşılaştırması

| Ölçüm | Tarayıcı | Kesinlik | Duyarlılık | F1 |
|---|---|---:|---:|---:|
| v1 kör (45 dosya / 44 etiket) | M2 öncesi düzeltmeler | 0.975 | 0.886 | 0.929 |
| v2 kör (60 dosya / 53 etiket) | M2 sonu | 0.950 | 0.717 | 0.817 |
| **v3 kör (60 dosya / 50 etiket)** | **v2 düzeltmeleri + M3** | **0.952** | **0.800** | **0.870** |

v2'den sonra yapılan sembol/yapı düzeltmeleri (v2'de 0.817 → 0.872) görülmemiş veride de
tuttu: CRY001, CRY002 ve CRY005 v3'te tam isabet. Kalan açık v2'dekiyle aynı yerde:
CRY003'ün tahmin edilebilirlik kısmı ve CRY004. Yani "sembol/tip tabanlı tespit genelleşiyor,
amaç anlamayı gerektiren tespit genelleşmiyor" yorumu (K-17) ikinci bir bağımsız kümede de
doğrulandı. M4'teki LLM katmanının hedefi bu iki kural.

## Yanlış pozitifler (2)

| Dosya:satır | Ne oldu |
|---|---|
| `CRY003/LedgerFileWriter.cs:11` | Doğru bulgu, yanlış satır. Etiket alan bildiriminin satırında (10), tarayıcı çok satırlı dizi başlatıcısının ilk satırını (11) bildiriyor. Aynı yer FN olarak da sayıldı. K-09 çok satırlı başlatıcıda hangi satırın geçerli olduğunu söylemiyor; bu bir konum sözleşmesi farkı. |
| `CRY004/AccountProvisioner.cs:37` | Tuz, arayüz üzerinden (`IRandomSource.Fill`) dolduruluyor. Tarayıcı arayüz çağrısının içini görmediği için tamponu "hiç doldurulmamış" sayıp CRY003 verdi. Asıl sorun CRY004 (arkadaki `System.Random`, satır 21) ve o kaçırıldı. Tarayıcı bir şeylerin yanlış olduğunu sezdi ama gerekçesi yanlış. |

## Kaçırılanlar (10)
- **CRY004 (7):** 5'i kural klasöründe, 2'si `Realistic/`. `Random` çıktısının güvenlik amaçlı bir değere (kod, jeton, tuz) gittiği, ama bunun ad ya da tip ile değil kullanım bağlamıyla anlaşıldığı durumlar.
- **CRY003 (3):** biri yukarıdaki satır farkı, ikisi tahmin edilebilir anahtar malzemesi.

Satır toleransı tanınsaydı (±1) `LedgerFileWriter` TP sayılırdı: CRY003 F1 0.824, toplam F1 0.891. Ana sayı yine **0.870**; tolerans yalnızca açıklama için verildi.

## Sınırlamalar (raporda yazılacak)
1. **Şartname sızıntısı (K-18):** v3 şartnamesinin ilk hâli 30.11.2026'da T-001 sırasında tarayıcı geliştiricisi tarafından okundu (örnek yok; dağılım ve odak). O tarihten bu ölçüme kadar `src/` değişmedi (son değişiklik `9267b1d`, 23.11.2026), yani bu bilgiyle kural yazılmadı. Yine de tam kör üst sınır için şartnamesi depoya hiç girmemiş bir v4 gerekir.
2. **Üretici kaydı eksik:** Kümenin dosyaları 30.11.2026 15:04–16:31 arasında oluştu. Bu zaman aralığı Antigravity (Gemini) etkinliğiyle örtüşüyor, ama üretim notlarında üreten model ya da oturum yazmıyor. Üreten oturumun depodan gerçekten yalıtılmış olduğu da kayıtla doğrulanamıyor. Bundan sonraki hold-out'larda üretim kartı model, araç, oturum ve yalıtım bilgisini özetinde kaydetmeli.
3. Küme küçük (50 etiket); kural başına 8–12 etiket olduğundan kural bazında F1'in güven aralığı geniş.

## Depoya alınanlar (ölçümden sonra)
- `tests/CorpusV3/` (60 `.cs`), `tests/CorpusV3Build/` (derleme projesi + üreticinin `validate_corpus.py`'si, yolu depoya göre ayarlandı)
- `docs/v3-sartname.md` (T-002 kartı), `docs/v3-uretim-notlari.md` (üretim notları)
- `tests/corpus.lock` yenilendi (166 dosya); CI'ya v3 yapı denetimi, derleme ve `--min-f1 0.869` gerileme kapısı eklendi.
