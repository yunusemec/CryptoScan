# CryptoScan

C# kodundaki hatalı ve eski kriptografi kullanımını bulan, kuantum sonrası geçiş için kriptografik envanter (CycloneDX 1.6 CBOM) çıkaran ve yerel bir dil modeliyle taslak düzeltme öneren statik analiz aracı.

Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği, YMH455 Bitirme Projesi. Danışman: Prof. Dr. Fatih Özkaynak.

## Ne yapar

```mermaid
flowchart LR
    A[C# kaynak kodu] --> B[Roslyn semantic model<br/>+ değer izleme]
    B --> C[5 kural<br/>CRY001–CRY005]
    B --> D[Kriptografik envanter]
    D --> E[CBOM<br/>CycloneDX 1.6]
    C --> F{Hibrit katman<br/>yerel LLM}
    F --> G[Bulgular]
    G --> H[Düzeltme önerisi<br/>yerel LLM]
    H --> I[Doğrulayıcı<br/>derle + yeniden tara + IV akışı]
```

1. **Tarama.** Kod tek bir Roslyn derlemesinde toplanır; tespit sembol ve tip çözümlemesine dayanır, regex kullanılmaz. Anahtar, IV ve rastgele değerlerin nereden geldiği yöntem içinde ve alanlar arasında izlenir.
2. **Envanter ve CBOM.** Koddaki her kriptografik varlık (algoritma, mod, anahtar boyu, dolgu, konumlar) toplanır ve kuantum durumuna göre sınıflandırılır. Çıktı resmî CycloneDX 1.6 şemasıyla doğrulanır.
3. **Hibrit katman (isteğe bağlı).** Kuralların karar veremediği iki aday türü yerel modele sorulur: kuralın bildirmediği `System.Random` çağrıları ("güvenlik amaçlı mı?") ve koda gömülü sabit bulguları ("gerçekten sır mı?"). Kararsız yanıt kural sonucunu değiştirmez.
4. **Düzeltme önerisi (isteğe bağlı).** Bulgunun bulunduğu üye yerel modele verilir, düzeltilmiş üye istenir. Öneri otomatik denetlenir: dosya derleniyor mu, bulgu kayboldu mu, yeni bulgu çıktı mı, IV doğru yönetiliyor mu. Denetimi geçen öneri de **taslaktır**; anlamsal doğruluk ayrıca gözden geçirilmelidir.

Kod makineden çıkmaz: LLM katmanı yerel [Ollama](https://ollama.com) ile çalışır, ücretli API kullanılmaz.

## Kurallar

| Kimlik | Tespit | Örnek |
|---|---|---|
| CRY001 | Eski/kırık algoritma | `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2` |
| CRY002 | Güvensiz şifreleme modu | `CipherMode.ECB`, `EncryptEcb` |
| CRY003 | Koda gömülü ya da tahmin edilebilir anahtar/IV | gömülü literal, hiç doldurulmayan tampon, makine adından türetilen anahtar |
| CRY004 | Zayıf rastgelelik | güvenlik amaçlı `System.Random` |
| CRY005 | Kuantuma dayanıksız asimetrik algoritma | `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman` |

Bulgu, sorunun kaynağı olan satırda raporlanır (ör. anahtarın tanımlandığı satır); değerin kullanıldığı satırlar `relatedLines` alanındadır.

## Kurulum

Gerekenler: [.NET 8 SDK](https://dotnet.microsoft.com/download) (9 da çalışır).

```
git clone https://github.com/yunusemec/CryptoScan.git
cd CryptoScan
dotnet build CryptoScan.sln -c Release
```

LLM özellikleri için (isteğe bağlı): Ollama ve iki küçük model. Ölçümler 4 GB VRAM'li bir dizüstü GPU'da (GTX 1650 Ti) yapıldı.

```
ollama pull qwen3:4b            # hibrit sınıflandırma
ollama pull qwen2.5-coder:3b    # düzeltme önerisi
```

## Kullanım

### Komut satırı

```
dotnet run --project src/CryptoScan.Cli -c Release -- scan ./src --out findings.json
dotnet run --project src/CryptoScan.Cli -c Release -- cbom ./src --out cbom.json
dotnet run --project src/CryptoScan.Cli -c Release -- rules
```

`scan` seçenekleri: `--rules CRY001,CRY002`, `--format text|json|github`, `--fail-on-findings` (bulgu varsa çıkış kodu 1), `--verbose` (hedef kodun derleme hataları). `cbom` seçenekleri: `--serial urn:uuid:...` (yinelenebilir çıktı), `--quiet`.

Örnek proje `samples/demo/` altında (bilerek hatalı kod):

```
dotnet run --project src/CryptoScan.Cli -c Release -- scan samples/demo
```

### Web arayüzü

```
dotnet run --project src/CryptoScan.Web -c Release
```

Tarayıcıda <http://127.0.0.1:5080> açılır. Kod yapıştırılır ya da `.cs`/`.zip` yüklenir; sonuçta bulgular (kod satırıyla), envanter tablosu, `cbom.json` ve `findings.json` indirme düğmeleri görünür. Ollama çalışıyorsa "Hibrit" seçeneği ve her bulgunun yanında "Düzeltme öner" düğmesi açılır; öneri önce/sonra görünümüyle ve denetim sonucuyla gösterilir. Sunucu yalnızca `127.0.0.1`'i dinler. LLM yanıtları `data/web/llm-cache.jsonl` dosyasında önbelleğe alınır (git dışı).

LLM ayarları ölçümde dondurulmuş dosyalardır: `configs/llm-qwen3-4b.json` (hibrit) ve `configs/llm-qwen25coder3b.json` (düzeltme). Başka yol için `--CryptoScan:HybridConfig=...`, `--CryptoScan:FixConfig=...`; başka adres için `--urls http://127.0.0.1:5090`.

Süre: 4 GB GPU'da model belleğe tam sığmadığında aday başına onlarca saniye sürebilir. Örnek projede hibrit tarama ilk seferde yaklaşık 2 dakika, tek düzeltme önerisi yaklaşık 80 saniye sürdü; önbellekten tekrar anında gelir.

### GitHub Action

Depo kökündeki `action.yml` bir composite Action'dır. PR'da tüm klasör derlenip taranır, yalnızca PR'da değişen `.cs` dosyalarının bulguları raporlanır:

- değişen satırlarda satır içi uyarı (kritik/yüksek `error`, orta `warning`, düşük `notice`),
- PR'a tek bir özet yorum (sonraki çalıştırmalarda aynı yorum güncellenir),
- iş özeti (`$GITHUB_STEP_SUMMARY`) ve `findings.json`, `cbom.json`, `summary.md` iş çıktısı.

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write   # özet yorum için
jobs:
  cryptoscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yunusemec/CryptoScan@master
        with:
          path: .                 # taranacak klasör
          only-changed: "true"    # PR'da yalnızca değişen dosyalar
          comment: "true"         # PR özet yorumu
          fail-on-findings: "false"
          cbom: "true"
```

Bu depoda `.github/workflows/cryptoscan.yml` aynı Action'ı kullanır: PR'larda depoyu tarar, `dev`/`master`'a push'ta `samples/demo`'yu tarayarak Action'ın duman testini yapar. Depo private olduğu sürece Action başka depolardan ancak deponun Actions erişim ayarı (Settings → Actions → General → Access) izin verirse kullanılabilir. LLM katmanı CI'da çalışmaz; Action yalnızca kural tabanlı taramadır.

GitHub bir adımda her düzeyden sınırlı sayıda satır içi uyarı gösterir; Action en önemlileri önce yazar, tam liste özet yorumda (ilk 100 satır) ve `findings.json`'dadır.

## Ölçüm sonuçları

Sayılar `docs/` altındaki ölçüm raporlarından alınmıştır; karar kayıtları `kararlar.md`'dedir.

**Ölçüm disiplini.** Kurallar etiketli test kümelerine bakılmadan, birim testleriyle geliştirildi. Her yeni test kümesi (hold-out) depoyu görmemiş ayrı bir oturumda, depo dışındaki bir klasörde üretildi ve **bir kez** ölçüldü; sonuç olduğu gibi raporlandı. Ölçülen küme ardından depoya alınıp geliştirme kümesi oldu, CI bu kümelerde gerilemeyi denetler. v4 ve v5'in şartnamesini de üretici oturum yazdı ve geliştirici ölçümden önce görmedi (tam kör).

### Etiketli kör ölçümler (F1)

| Küme | Yalnızca kurallar | Hibrit (kurallar + qwen3:4b) | Rapor |
|---|---|---|---|
| v2 (kör) | 0.817 (kesinlik 0.950, duyarlılık 0.717) | – | `docs/v2-olcum.md` |
| v3 (kör, şartname sınırlaması K-18) | 0.870 (kesinlik 0.952, duyarlılık 0.800) | 0.905 | `docs/v3-olcum.md`, `docs/m4-olcum.md` |
| v4 (tam kör, 60 dosya, 50 etiket) | 0.863 (kesinlik 0.911, duyarlılık 0.820) | **0.941** (kesinlik 0.923, duyarlılık 0.960), McNemar p = 0.016 | `docs/v4-olcum.md` |
| v5 (tam kör, 60 dosya, 50 etiket) | 0.879 (kesinlik 0.976, duyarlılık 0.800) | **0.947** (kesinlik 1.000, duyarlılık 0.900), McNemar p = 0.031 | `docs/v5-olcum.md` |

v3 hibrit sonucu ayarın dondurulduğu ilk ölçümdür ama v3 kuralların geliştirme sürecinde açılmış bir kümedir; ana sayılar v4 ve v5'tir. CRY001, CRY002 ve CRY005 v4–v5'te tam ya da tama yakın isabetli; kayıp CRY003 ve CRY004'te. Hibrit katmanın kazancı neredeyse tamamen CRY004'ten geliyor (v5'te 0.462 → 0.889).

### Gerçek dünya örneklemi (GD)

20 açık kaynak C# deposu (sabit commit'ler, `configs/gd.toml`), 28.187 dosya, 6,77 milyon satır, 314 bulgu. Etiketli küme olmadığı için yalnızca kesinlik raporlanır (`docs/gd-olcum.md`, `docs/m4-olcum.md`).

| | Kesinlik | En kötü durum (belirsizler yanlış sayılırsa) |
|---|---:|---:|
| Yalnızca kurallar | 0.887 | 0.879 |
| Hibrit (qwen3:4b) | 0.946 | 0.936 |

Kural bazında: CRY001 ve CRY005'te 240 bulgunun hepsi doğru; CRY003 yalnızca kurallarla 0.508 (çoğu yanlış alarm adında "Key"/"Secret" geçen ayar adı sabitleri), hibrit doğrulamayla 0.909.

### Düzeltme önerisi ve doğrulayıcı

| | Otomatik denetimi geçen | Elle anlamsal inceleme | Rapor |
|---|---|---|---|
| Geliştirme kümeleri (v1–v4) | 59/117 (0.504) | 20'lik örneklemde 14 doğru, 3 kısmen, 3 yanlış | `docs/m4b-olcum.md` |
| v5 (tam kör) | 10/25 (0.400) | 10'unun hepsi okundu: 9 doğru, 1 yanlış | `docs/v5-olcum.md` |

v5'te tüm hedeflerin yaklaşık 0.36'sı için hem denetimi geçen hem anlamsal olarak doğru öneri üretildi. Algoritma değişimlerinde (MD5/SHA1 → SHA-256, DES/TripleDES/RC2 → AES) ve gömülü sırrın ortam değişkenine taşınmasında başarılı; mod değişimi (CRY002) v5'te 0/8. IV veri akışı denetimi (M5) v5'te örneklem dışında 1 doğru ret, 0 yanlış ret, 1 kaçırma verdi; bu sayılar bir başarı oranı değil, yalnızca yönü gösteriyor (`docs/t007-m5-olcum.md`).

## Sınırlılıklar

- **Kapsam:** yalnızca C# ve beş kural. Diğer diller ve IDE eklentisi kapsam dışı.
- **Kümeler sentetik:** v2–v5 etiketli kümeleri ayrı yapay zekâ oturumlarında üretildi (v4 ve v5 Gemini ile; v3'ün üretici kaydı eksik, `docs/v3-olcum.md`). Her kümede 50–53 etiket var. Gerçek kodu temsil gücü sınırlı; GD örneklemi bunu kısmen dengeliyor ama duyarlılık ölçmüyor.
- **Tek işaretleyici:** GD bulgularını tek kişi işaretledi. Bu öznelliği ölçmek için ayrılan %10'luk kör kontrol örneklemi ikinci bir işaretleyiciyle işaretlenmedi; iki işaretleyici uyumu raporlanamıyor.
- **Kuralların zayıf yanları:** CRY004 yalnızca kurallarla düşük duyarlılıkta (v5'te 0.300): `Random`'un güvenlik amacı çoğu zaman yalnızca anlamdan çıkıyor. CRY003 gerçek kodda ad tabanlı yanlış alarmlar veriyor (hibrit doğrulama bunu büyük ölçüde gideriyor). CRY002, CTR anahtar akışı ya da CBC-MAC için tek blokta kullanılan ECB'yi de bildiriyor.
- **LLM katmanı:** küçük yerel modeller (3–4B), sıcaklık 0 ve sabit tohumla çalışır, yanıtlar önbelleğe alınır; yine de farklı donanım ya da Ollama sürümünde yanıtlar değişebilir. Hibrit katmanın eklediği bulgular için düzeltme önerisi verilmez.
- **Düzeltme önerileri taslaktır:** otomatik denetim derlemeyi, yeniden taramayı ve IV akışını sınar, anlamsal eşdeğerliği sınamaz. Algoritma değişiminde anahtar/IV uzunluğu ve karşı tarafla uyumluluk (ör. imza doğrulayan sistem, eski parola özetleri) elle değerlendirilmelidir. Parola özetlemede SHA-256 önerisi yeterli değildir (PBKDF2/Argon2 gibi yavaş türetme gerekir).
- **CRY005 için düzeltme yok:** .NET 8'de kuantum sonrası algoritma API'si yok; bu bulgular CBOM'daki geçiş listesine girer.
- **Küçük örneklemler:** hold-out başına 50 etiket ve M5'te bir avuç aday; sonuçlar yön gösterir, genel başarı oranı olarak okunmamalıdır.

## Proje yapısı

| Klasör | İçerik |
|---|---|
| `src/CryptoScan.Core` | Tarayıcı, kurallar, envanter/CBOM, LLM katmanı, düzeltme ve doğrulayıcı |
| `src/CryptoScan.Cli` | `cryptoscan` komut satırı |
| `src/CryptoScan.Web` | Yerel web arayüzü (ASP.NET Core) |
| `tools/Evaluate` | Etiketli kümelerde ölçüm aracı |
| `tests/CryptoScan.Tests` | Birim testleri (xUnit) |
| `tests/Corpus*` | Ölçülmüş etiketli kümeler (dokunulmaz, `tests/corpus.lock`) |
| `samples/demo` | Demo için bilerek hatalı örnek proje |
| `docs/` | Ölçüm raporları |
| `kararlar.md` | Proje kararları (tek doğruluk kaynağı) |

## Geliştirme

```
dotnet build CryptoScan.sln
dotnet test CryptoScan.sln
dotnet run --project tools/Evaluate -- tests/Corpus --no-details
python tools/corpus_lock.py --check
python -m pytest -q tools/python_tests
```

CI (`.github/workflows/tests.yml`) her push ve PR'da derleme, birim testleri, corpus kilidi ve v1–v5 gerileme eşiklerini denetler.

## Lisans

Henüz belirlenmedi. Depo şimdilik private.
