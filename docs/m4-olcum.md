# M4 ölçümü: yerel LLM ile hibrit katman

> Sıfır bütçe (A-1 → K-33). Model yerel çalışıyor (Ollama, GTX 1650 Ti 4 GB) ve kod makineden çıkmıyor. LLM yalnızca iki tür adaya uygulanıyor. Diğer bulgular kural tabanlı kalıyor.

## Tasarım
| | |
|---|---|
| CRY004 adayı | Kuralın bildirmediği her `System.Random` üretici çağrısı (`Next*`, `GetItems`, `Shuffle`). Soru: "bu değer güvenlik amaçlı mı?" Cevap `security` ise CRY004 bulgusu eklenir. |
| CRY003 doğrulaması | Kuralın bildirim yolundan (adı sır belirten bildirim) gelen bulgusu. Soru: "bu değer gerçekten sır mı, yoksa bir ad/tanımlayıcı mı?" Cevap `not_secret` ise bulgu düşürülür. Hedefe bağlı bulgular (değer bir kripto API'sine gidiyor) sorulmuyor. |
| Kararsızlık | `unclear` ya da çözülemeyen yanıt hiçbir şeyi değiştirmiyor; o durumda kural sonucu geçerli. |
| Bağlam | Hedefin içinde bulunduğu üye, tipin başlığı, `Random` alanının bildirimi ve aynı dosyadaki en fazla 3 çağıran. **Yorumlar boşlukla değiştiriliyor** (`// EXPECT:` etiketleri ve açıklama yorumları sızmasın). Dosya yolu prompt'a girmiyor (corpus klasör adı kural kimliğini ele verir). 240 karakterden uzun satırlar kırpılıyor. |
| Çıktı | JSON şemasıyla yapılandırılmış çıktı: önce tek cümlelik gerekçe, sonra etiket. Sıcaklık 0, tohum 20261206, bağlam 4096. |
| Tekrarlanabilirlik | Yanıt önbelleği (JSONL, anahtar: model + ayarlar + prompt). Önbellekle yeniden koşmak aynı sayıları verir. Ayar dosyası sonuç klasörüne kopyalanıyor. |
| Kod | `src/CryptoScan.Core/Llm/`, `tools/Evaluate --llm`, `tools/gd_llm_review.py`; 19 birim + 5 pytest testi (model çağrılmaz, sahte istemci). |

Modeller: `qwen2.5-coder:3b` (1.9 GB) ve `qwen3:4b` (2.5 GB, düşünme kipi kapalı). İkisi de 4 GB VRAM'e sığıyor. Aday başına medyan süre GD'de 3.1 sn ve 7.6 sn.

## Geliştirme (v1, v2)
Prompt v1/v2 karar kayıtlarına bakılarak bir kez revize edildi (p1 → p2): "fiyat, miktar, tohum verisi güvenlik dışıdır", "Base64/hex kodlaması değeri sır olmaktan çıkarmaz", "`security` için değerin hangi sırra dönüştüğünü adlandırabilmelisin".

| Ayar | v1 F1 | v2 F1 | v2 CRY004 F1 |
|---|---:|---:|---:|
| Yalnızca kurallar | 1.000 | 0.872 | 0.364 |
| qwen2.5-coder:3b, p1 | 0.977 | 0.922 | 0.842 |
| qwen2.5-coder:3b, p2 | 1.000 | 0.931 | 0.889 |
| **qwen3:4b, p2** | **1.000** | **0.940** | **0.941** |

## v3: dondurulmuş ayarla tek ölçüm
Ayar `configs/llm-qwen3-4b.json` (p2), `dev` @ `6193a76`. v3 prompt geliştirmede kullanılmadı ve karar kayıtları ölçümden önce açılmadı. v3 M4 öncesinde bir kez ölçülmüş bir küme. Bu yüzden hold-out değil, "prompt'un görmediği küme". Sonuç olduğu gibi:

```
Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1
CRY001         12       12    12     0     0      1.000       1.000   1.000
CRY002          8        8     8     0     0      1.000       1.000   1.000
CRY003          9        6     4     2     5      0.667       0.444   0.533
CRY004         10        8     8     0     2      1.000       0.800   0.889
CRY005         11       11    11     0     0      1.000       1.000   1.000
TOPLAM         50       45    43     2     7      0.956       0.860   0.905
```

| | Kesinlik | Duyarlılık | F1 | CRY003 F1 | CRY004 F1 |
|---|---:|---:|---:|---:|---:|
| Yalnızca kurallar (K-31) | 0.952 | 0.800 | 0.870 | 0.706 | 0.462 |
| Hibrit, qwen3:4b p2 | 0.956 | 0.860 | **0.905** | 0.533 | **0.889** |

- **CRY004:** 18 adaydan 5'i eklendi, hepsi doğru. Hiç yanlış alarm yok. Kaçan 2: arayüz arkasındaki `Random` (model `unclear` dedi) ve yedek kodları (model güvenlik dışı saydı).
- **CRY003:** 3 doğrulamanın 2'si doğru bulguyu düşürdü. Biri tümü sıfır bir nonce tamponu (tahmin edilebilir anahtar malzemesi), diğeri yapılandırmadan birleştirilip özetlenen bir değer. Doğrulama GD'deki ad sabitleri için tasarlanmıştı. "Tahmin edilebilir" türündeki bulgulara uygulanması bir tasarım hatası (aşağıda).

## GD: 20 gerçek depo
Aynı tarama (`dev`, 314 bulgu, K-32 işaretlemesi). 699 aday var: 658 CRY004 adayı ve 41 CRY003 doğrulaması. LLM'in eklediği CRY004 bulguları aynı kılavuzla elle işaretlendi (`docs/gd/llm_cry004_labels.txt`).

| | CRY003 kesinlik | Düşürülen (TP/FP/Belirsiz) | CRY004 eklenen (TP/FP/Belirsiz) | Toplam kesinlik |
|---|---:|---|---|---:|
| Yalnızca kurallar | 0.508 | | | 0.887 |
| qwen2.5-coder:3b | 0.871 | 4 / 26 / 1 | 5 / 256 / 1 | 0.511 |
| **qwen3:4b** | **0.909** | **1 / 27 / 1** | **5 / 8 / 1** | **0.946** |

Toplam kesinlik qwen3 ile 280 TP, 16 FP ve 3 belirsizden hesaplandı. En kötü durumda 0.936.

- **CRY003 doğrulaması gerçek kodda işe yarıyor.** Ad sabitlerinden gelen 27 FP düştü, karşılığında 1 doğru bulgu kaybedildi.
- **CRY004'te model boyutu belirleyici.** 3B model gerçek kodda görüntü efektlerini, test verisini ve oyun mantığını "güvenlik" saydı ve 256 FP üretti. 4B model 658 adaydan yalnızca 14'ünü ekledi.
- **Kuralların kaçırdığı gerçek sorunlar** (iki model de buldu):
  - Duplicati parola özeti tuzunu `new Random().NextBytes` ile üretiyor (2 yer).
  - SimpleIdServer OAuth cihaz akışındaki `user_code`'u 4 haneli `Random` ile üretiyor.
  - PowerShell testlerinde test parolası `Random` ile üretiliyor.
- qwen3'ün 8 CRY004 FP'si: kıyaslama ve test veri üreteçleri (5), sorgu dilinin RANDOM() işlevi, tek tohumlu test verisi ve test simülasyonu.

## Yorum
1. Sembol/tip tabanlı kurallar ile amaç anlamayı gerektiren yargı (K-17) arasındaki ayrım işe yarıyor. LLM yalnızca kuralın susmak zorunda kaldığı yerde soruluyor. Bu, maliyeti düşük tutuyor (GD'de 6,7 milyon satır için 699 soru) ve kural sonuçlarını bozmuyor.
2. CRY004 duyarlılığı v2 ve v3'te ciddi arttı: v2'de 0.22'den 0.89'a, v3'te 0.30'dan 0.80'e. Bunu yaparken gerçek kodda kesinlik korundu (qwen3).
3. Doğrulama kipinin kapsamı önemli: ad sabitleri için doğru, tahmin edilebilir değerler için yanlış.

## Sınırlamalar
1. **v3 tam kör değil.** v3 M4 öncesinde ölçüldü ve depoya alındı (K-31). Prompt v3 görülmeden yazıldı, ama tarayıcı geliştiricisi v3'ün kaçırma türlerini rapordan biliyordu. Tam kör sayı için v4 gerekir.
2. **K-12 ihlali (kısmi).** p1 → p2 revizyonundan önce v1'deki 2 CRY003 karar kaydı kod parçasıyla birlikte okundu (KeyProviderBase64, 2 satır) ve v1/v2 karar gerekçeleri incelendi. v1 ve v2 zaten geliştirme kümeleri, ama corpus kodu okunmamalıydı. Bundan sonra corpus karar kayıtları kod parçasız, yalnızca dosya:satır/etiket olarak incelenecek.
3. **GD işaretlemesi tek kişilik**, CRY004 eklemelerinin bir kısmı yol kategorisine göre işaretlendi (görüntü efekti, test verisi). Belirsiz olanların kullanımları kodda arandı.
4. **Duyarlılık GD'de ölçülemiyor.** Modelin `not_security` dediği 644 aday arasında gerçek sorun olup olmadığı bilinmiyor.
5. **Küçük küme.** v3'te kural başına 8–12 etiket var; CRY004'teki artış (3 → 8 TP) büyük, CRY003'teki düşüş 2 bulgu.
6. Ollama çalıştırıcısı 4 GB GPU'da uzun koşularda kilitlendi. Model boşaltılıp yeniden denenerek aşıldı; sonuçları etkilemiyor.

## Sonraki adım önerisi
CRY003 doğrulamasını yalnızca "koda gömülü metin/sabit" türüne uygulamak (tahmin edilebilir sıfır değerleri hariç tutmak). Bu değişiklik v3'e bakılarak önerildiği için etkisi ancak v4'te ölçülebilir (K-15).
