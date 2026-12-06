# M4(b) ölçümü: yerel modelle düzeltme önerisi

> K-37. Sıfır bütçe, yerel model (Ollama, GTX 1650 Ti 4 GB); kod makineden çıkmıyor. Ölçüm `dev` @ `24a9129`, istem `f8` (dondurulmuş), 06.12.2026.

## Ne ölçülüyor
Kuralların **doğru bulduğu** (etiketle eşleşen) her bulgu için modelden bulgunun içinde bulunduğu üyenin (metot, özellik, alan, yapıcı) düzeltilmiş hâli isteniyor. Yanlış pozitifler sorulmuyor: olmayan bir sorunun düzeltmesi ölçülecek bir şey değil. Aynı üyedeki birden çok bulgu tek istekte soruluyor ve hepsinin birlikte kaybolması bekleniyor. CRY005 (kuantum sonrası geçiş) .NET 8'de API karşılığı olmadığı için kapsam dışı; envanterde öneri metniyle kalıyor.

**Otomatik ölçüt** (`FixVerifier`): öneri kaynağa uygulanıyor, kümenin tamamı yeniden derlenip taranıyor. Öneri "düzeltildi" (`Fixed`) sayılıyor, eğer:
1. tek bir C# üyesi olarak ayrıştırılıyorsa,
2. dosyada yeni derleme hatası yoksa (önce/sonra hata metinleri çoklu küme olarak karşılaştırılıyor),
3. hedeflenen kural üyede artık bildirilmiyorsa,
4. üyede başka bir kuraldan yeni bulgu yoksa.

Diğer durumlar: `NotAMember` (ayrıştırılamadı ya da birden çok üye), `CompileError`, `StillReported`, `NewFinding`, `NoProposal` (yanıt yok ya da çözülemedi).

Bu ölçüt **anlamsal doğruluğu sınamıyor**: derlenen ve bulguyu kaldıran bir öneri davranışı bozabilir. Bunun için ayrıca elle örneklem incelemesi yapıldı (aşağıda).

## İstem ve ayar
- İstem yalnızca v1 (`tests/Corpus`) üzerinde ayarlandı (f1 → f8), sonra donduruldu. v2–v4 ayar sırasında kullanılmadı. Bu yüzden v2–v4 sayıları "istemin görmediği küme" sayılıyor. Ama hold-out değil: v2–v4 kural geliştirmede daha önce görüldü (K-15).
- Biçim: JSON şeması, kod satır dizisi (`code_lines`) ve tek cümlelik gerekçe. Sıcaklık 0, tohum 20261206, jeton sınırı üye uzunluğuna göre 384–2048.
- Modele verilenler: bildirilen satırlar ve kural mesajı, kurala özgü düzeltme yönergesi (.NET 8 API'leri), dosyanın `using` yönergeleri (takma adlar için) ve üyenin metni.
- Tek onarım: model son `}` satırını sık sık yazmadığı için sondaki eksik kapanış parantezleri (en çok 3) tamamlanıyor. Başka hiçbir düzeltme yapılmıyor.
- Ayar sırasında görülenler (kodda `FixSuggester` başındaki notlar):
  - Kod tek bir JSON dizesinde istendiğinde kaçış karakterleri kodu bozdu.
  - Serbest metinde qwen3 düşünmeye kaçtı ve jeton sınırında kesildi.
  - Satır dizisinde model kapanış satırını atladı.
  - Dosyada `using System.Linq` olmadığında LINQ `Concat` kullandı.

## Sonuç (v1–v4, 117 hedef)
| Model | v1 (ayar kümesi) | v2–v4 (ayarda kullanılmadı) | Toplam | Öneri başına süre |
|---|---:|---:|---:|---:|
| **qwen2.5-coder:3b** | **20/31 (0.645)** | **39/86 (0.453)** | **59/117 (0.504)** | 5.9 sn |
| qwen3:4b | 16/31 (0.516) | 31/86 (0.360) | 47/117 (0.402) | 14.6 sn |

Eşleştirilmiş karşılaştırma (aynı 117 hedef): yalnızca coder'ın düzelttiği 31, yalnızca qwen3'ün düzelttiği 19; kesin McNemar p = 0.119. Fark anlamlı değil, ama coder 2.5 kat hızlı. qwen3 yapılandırılmış çıktıda jeton bozuyor ("`byte: data`", "`Pad.PK: PKCS7`"); coder'da bu görülmedi. **Düzeltme için qwen2.5-coder:3b, sınıflandırma için qwen3:4b** (K-33) kullanılıyor.

Kurala göre (qwen2.5-coder:3b, v1–v4):

| Kural | Düzeltildi | Oran |
|---|---:|---:|
| CRY001 kırık algoritma | 28/40 | 0.700 |
| CRY002 ECB | 11/33 | 0.333 |
| CRY003 gömülü sır | 14/29 | 0.483 |
| CRY004 zayıf rastgele | 5/13 | 0.385 |
| Aynı üyede iki kural | 1/2 | – |

Durum dağılımı (coder): `Fixed` 59, `NotAMember` 27, `CompileError` 25, `StillReported` 6, `NewFinding` 0.

`NotAMember` (27) nedenleri:
- birden çok üye döndürme, yani yardımcı metot ekleme; istem bunu yasakladığı hâlde (11);
- sözdizimi hatası (metot içinde `using` yönergesi, `switch` ifadesi/deyimi karışması, eksik `;`; 10);
- ham JSON ya da tekrar döngüsü (3);
- enterpolasyonlu dizenin `$` işaretinde kesilmesi, yani JSON içinde tırnak kaçışı (3).

`CompileError` çoğunlukla var olmayan API'ler (`Aes.Encrypt`, `ICryptoTransform.GetOutputBlockSize`, `RandomNumberGenerator.CreateRandomBytes`) ya da dosyada `using` olmayan LINQ.

v4'te oran belirgin düşük (8/29). Biçim hataları (`NotAMember` 13/29) burada yoğunlaşıyor. Medyan üye uzunluğu kümeler arasında benzer (250–303 karakter), ama v4'te birkaç uzun üye ortalamayı yükseltiyor (387; v1–v3'te 248–298). v4 üyelerinde enterpolasyonlu dizeler ve `CryptoStream` blokları da daha sık. Bunlar gözlem; düşüşün nedeni olup olmadıkları ayrıca ölçülmedi.

## Elle anlamsal inceleme
`Fixed` sayılan 59 önerinin 20'si rastgele seçildi (tohum 20261206) ve tek kodlayıcı (Claude Code) tarafından okundu (`docs/m4b/ornek_inceleme.csv`):

| Karar | Sayı | Anlamı |
|---|---:|---|
| Doğru | 14 | Güvenlik sorunu gideriliyor, davranış korunuyor. Çıktı biçiminin kaçınılmaz değişimi (özet/MAC uzunluğu, IV'nin şifreli metne eklenmesi) doğru sayıldı. |
| Kısmen | 3 | Sorun gideriliyor ama gereksiz davranış değişikliği var ya da uyumluluk kırılabilir: bildirilmeyen dalın değişmesi, eski parolaları doğrulamak için tutulan PRF'nin değişmesi, tuzun ortam değişkenine taşınması. |
| Yanlış | 3 | Derleniyor ve bulgu kayboluyor, ama sonuç hatalı. İkisi IV yönetimi: rastgele IV üretilip döndürülmüyor, ya da çözücüye yeni IV veriliyor; ikisinde de veri çözülemez. Üçüncüsünde sabit IV ortam değişkenine taşınıyor ama hâlâ sabit. |

Anlamsal doğruluk (örneklemde): 14/20 = 0.70; kısmenler dahil 17/20. Kaba tahminle tüm hedeflerin **yaklaşık üçte biri** (0.504 × 0.70 ≈ 0.35) için hem otomatik ölçütü geçen hem anlamsal olarak doğru bir öneri üretiliyor. Bu tahmin 20'lik tek kodlayıcılı örnekleme dayanıyor; güven aralığı geniş. İkinci göz kontrolü (Yunus) yapılırsa uyum raporlanmalı.

## Yorum
- Otomatik ölçüt gerekli ama yetmiyor. Yanlış kararların hepsi şifreleme modu ve IV ile ilgili (CRY002/CRY003). Bu sınıf için doğrulayıcıya bir veri akışı kontrolü eklenebilir: üretilen IV dönüş değerine ya da bir çıkış parametresine akıyor mu, çözme yolunda IV girdiden mi okunuyor? Bu M5 (doğrulayıcı) kapsamında.
- Ürün için sonuç: öneri kullanıcıya **"doğrulanmış öneri"** olarak değil, "derlenen ve bulguyu kaldıran bir taslak" olarak gösterilmeli. Kabul kararı insanda kalmalı. CRY001 (algoritma değişimi) en güvenilir sınıf.
- İyileştirme yönleri, ölçülmedi:
  - kod için serbest metin + kod bloğu (coder düşünmeye kaçmıyor olabilir; JSON tırnak kaçışı ortadan kalkar);
  - "birden çok üye" yanıtlarında yalnızca hedef üyeyi alma;
  - derleme hatasını modele geri verip bir kez yeniden deneme.

  Bunlar v2–v4 hataları görüldükten sonra tasarlanacağı için, ölçümleri ancak yeni bir kümede kanıt sayılır (v5, K-37).

## Tekrar
```
dotnet run --project tools/Evaluate -c Release -- tests/CorpusV2 --fix configs/llm-qwen25coder3b.json --llm-cache results/llm-cache.jsonl --fix-log out.jsonl
dotnet run --project tools/Evaluate -c Release -- tests/CorpusV4 --labels tests/CorpusV4/labels.csv --fix configs/llm-qwen25coder3b.json --llm-cache results/llm-cache.jsonl
```
Öneri kayıtları (özgün üye, önerilen üye, durum, gerekçe): `docs/m4b/<corpus>_<model>.jsonl`. Önbellek (`results/llm-cache.jsonl`) depoda değil. Önbellek olmadan yeniden koşmak aynı model sürümüyle aynı yanıtları vermeli (sıcaklık 0, sabit tohum), ama Ollama/GPU sürümüne bağlı küçük sapma olabilir.
