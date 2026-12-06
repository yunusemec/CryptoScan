# Kararlar: CryptoScan (YMH455 Bitirme Projesi)

Son güncelleme: 06.12.2026

Bu dosya projenin tek doğruluk kaynağıdır. Her ajan göreve başlamadan önce baştan sona okur.

## Kullanım kuralları
- `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` ya da bir görev kartı bu dosyayla çelişirse bu dosya geçerlidir.
- Ajanlar bu dosyayı ve öteki beyin dosyalarını (K-26) değiştirmez. Öneriler görev sonu özetinde "Karar önerileri" başlığıyla yazılır.
- Küçük teknik kararları Claude Code verir ve buraya işler; kapsam, ölçüm protokolü ve bütçe kararları beyindedir (K-20). Ölçümü etkileyebilecek ve burada yazmayan bir karar gerekiyorsa uygulama: seçenekleri yazıp sor.
- Özetlerde ve commit mesajlarında kararlara numarasıyla atıf yapılır (ör. K-12).

## 1. Proje ve kapsam
- **K-01** Proje: "CryptoScan – Yapay Zekâ Destekli Kriptografik Kod Analizi ve Kuantum Sonrası Geçiş Aracı". Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği, YMH455 Bitirme Projesi; danışman Prof. Dr. Fatih Özkaynak. TÜBİTAK 2209-A başvurusuyla aynı kapsam (bireysel, 9 ay, 12.000 TL: API + bulut GPU).
- **K-02** Problem ve hedef kullanıcı: C# kodundaki hatalı/eski kriptografi ve kuantuma dayanıksız algoritmalar fark edilmeden kalıyor; kurumların kuantum sonrası geçiş için kriptografik envantere (CBOM) ihtiyacı var. Hedef kullanıcı büyük kurumların yazılım/güvenlik ekipleri.
- **K-03** Kapsam: yalnızca C#, beş kural (K-05). Kapsam dışı: diğer diller, IDE eklentisi.
- **K-04** Mimari: C# proje → tarayıcı (Roslyn semantic model, değer izleme) → bulgular + envanter → CBOM (CycloneDX 1.6) → LLM katmanı (aday sınıflandırma + düzeltme önerisi) → doğrulayıcı (yama → derle → test → yeniden tara).

## 2. Tarayıcı ve kurallar
- **K-05** Kurallar:

  | Kimlik | Tespit | Örnek |
  |---|---|---|
  | CRY001 | Eski/kırık algoritma | `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2` |
  | CRY002 | Güvensiz şifreleme modu | `CipherMode.ECB`, `EncryptEcb` |
  | CRY003 | Koda gömülü / tahmin edilebilir anahtar/IV | gömülü literal, doldurulmayan tampon |
  | CRY004 | Zayıf rastgelelik | güvenlik amaçlı `System.Random` |
  | CRY005 | Kuantuma dayanıksız asimetrik | `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman` |

- **K-06** Teknoloji: .NET 8 hedef (makinede .NET 9 SDK), C#. Roslyn `Microsoft.CodeAnalysis.CSharp` 4.8: sözdizimi ağacı + semantic model. **Regex ile tespit yok**; tespit tip ve sembol çözümlemesine dayanır. Testler xUnit.
- **K-07** CLI: `cryptoscan scan <klasör> --out findings.json`, `cryptoscan cbom <klasör> --out cbom.json`, `cryptoscan rules`.
- **K-08** Bulgu modeli: kural kimliği, dosya, satır, sütun, önem derecesi, kısa açıklama, algoritma adı, isteğe bağlı `RelatedLines`.
- **K-09** Satır kuralı: bulgu sorunun *kaynağında*. CRY001/005: algoritmanın oluşturulduğu/seçildiği satır. CRY002: ECB değerinin koda girdiği satır. CRY003: tek literal → tanımlandığı satır; birleştirme → birleştirme satırı; doldurulmayan tampon → ayrıldığı satır. CRY004: `Random` çıktısının üretildiği satır. Değerin sonradan kullanıldığı satırlar `RelatedLines`'a gider.
- **K-10** Envanter/CBOM kurallardan ayrı bir geçiştir (`ScanRequest.CollectInventory`, varsayılan kapalı). Envantere dokunan bir değişiklik beş kuralın davranışını değiştirmez. CBOM resmî CycloneDX 1.6 şemasıyla doğrulanır (`docs/M3-cbom.md`).

## 3. Ölçüm ve kör test disiplini
Raporun güvenilirliği bu bölüme bağlıdır. İhlal edilirse ölçüm çöpe gider.
- **K-11** Corpus dosyalarına dokunulmaz. `tests/Corpus*/` altındaki `.cs` dosyaları ve `// EXPECT:` etiketleri değiştirilmez, eklenmez, silinmez; hata görülürse yalnızca raporlanır. CI bunu `tests/corpus.lock` ile denetler (K-22).
- **K-12** Kural geliştiren ajan `tests/Corpus*/` altındaki `.cs` dosyalarını ve corpus not dosyalarını okumaz. Kurallar inline birim testleriyle geliştirilir; corpus yalnızca `tools/Evaluate` ile, iş bittikten sonra koşturulur.
- **K-13** Corpus'a özel kod yok: dosya adına, satır numarasına, namespace'e bakan kod yazılmaz.
- **K-14** Hold-out üretimi izoledir: depoyu hiç görmemiş taze bir oturumda, depo dışındaki bir klasörde yapılır. Üreten oturum tarayıcı kodunu, önceki corpus'ları ve `docs/`'u görmez; bilgi aktarımı için kalıcı hafıza kullanılmaz. Hold-out şartnameleri (dağılım, odak) depoya girmez; ölçüm bittikten sonra `docs/` altına eklenebilir.
- **K-15** Hold-out bir kez ölçülür ve sonuç olduğu gibi raporlanır. Sonuca bakılarak düzeltme yapılırsa o küme geliştirme kümesine dönüşür; düzeltmenin etkisi bir sonraki hold-out'ta ölçülür.
- **K-16** Gerileme: her birleştirmede v1 ve v2 Evaluate çalışır; bir skor düşerse açıkça yazılır. CI eşikleri K-22'de.
- **K-17** Raporlanacak sayılar: v1 kör ilk ölçüm F1 0.929 (sonra geliştirme kümesi, 1.000). **v2 kör F1 0.817 (kesinlik 0.950, duyarlılık 0.717) ana sayıdır**; sembol düzeltmelerinden sonra 0.872 (geliştirme). Kalan 12 FN (CRY004 ve CRY003'ün tahmin edilebilir birleştirme kısmı) M4'e bırakıldı. Yorum: sembol/tip tabanlı tespit genelleşiyor, amaç anlamayı gerektiren tespit genelleşmiyor; LLM katmanının gerekçesi budur.
- **K-18** v3 hold-out sınırlaması: v3 şartnamesinin ilk hâli (örnek yok, yalnızca dağılım ve odak) 30.11.2026'da T-001 sırasında Claude Code tarafından okundu; şartname git geçmişinde (`5d820f8`) duruyor. v3 ölçüm raporunda bu yazılır. Tam kör üst sınır için şartnamesi depoya hiç girmemiş bir v4 gerekir.
- **K-19** Ölçülmemiş bir hold-out (git dışı izole klasörde ya da depoya yeni eklenmiş bir `tests/CorpusVN/`) ölçüm kartı gelmeden açılmaz, içeriğine ima edilmez.
- **K-31** v3 hold-out 06.12.2026'da bir kez kör ölçüldü (tarayıcı `ec9a5dd`): **F1 0.870 (kesinlik 0.952, duyarlılık 0.800)**; CRY001/002/005 tam isabet, CRY003 0.706, CRY004 0.462 (`docs/v3-olcum.md`). Ölçümden sonra `tests/CorpusV3` olarak depoya alındı, artık geliştirme kümesi; CI v3 eşiği `--min-f1 0.869`. Sınırlamalar: K-18 ve üretici kaydının eksikliği. Bundan sonraki hold-out kartları özetinde üreten model/araç/oturum ve yalıtım bilgisini kaydeder.

## 4. Ekip, araçlar ve akış
- **K-20** Roller. Beyin: Yunus ve proje sohbetindeki Claude (kapsam, protokol, görev tanımları, rapor). Uygulayıcılar: Claude Code (ana geliştirici: tarayıcı, kurallar, envanter/CBOM, LLM katmanı, doğrulayıcı; Gemini'yi yönetir ve işini birleştirir) ve Gemini (Antigravity CLI `agy`: hold-out üretimi, mekanik işler, yan işler). Mekanik ve iyi tanımlı işler Gemini'ye; tasarım, protokol, değerlendirme ve rapor Claude'da.
- **K-21** `data/`, `results/`, dış depolar ve gizli bilgiler (`.env`, API anahtarları) git'e girmez. Her deney/çalıştırma bir config dosyasından çalışır (kodda sabit sayı yok) ve `results/<yyyyMMdd-HHmmss>_<ad>/` altına çıktıları, `metrics.csv`'yi, config kopyasını, donanım ve git commit bilgisini yazar.
- **K-22** CI (`.github/workflows/tests.yml`, her push ve PR'da, Ubuntu): Python yardımcı testleri (`tools/python_tests`, pytest), corpus kilidi (`python tools/corpus_lock.py --check`), v2 yapı denetimi (`tests/CorpusV2Build/validate_corpus.py`), `dotnet build`, `dotnet test`, Evaluate v1 `--fail-on-mismatch` (tam isabet), Evaluate v2 `--min-f1 0.895`, v3 `--min-f1 0.890` ve v4 `--labels tests/CorpusV4/labels.csv --min-f1 0.893` (T-007 sonrası, K-38), v5 `--labels tests/CorpusV5/labels.csv --min-f1 0.878` (K-40); ayrıca beş corpus derleme projesi ve v2–v5 yapı denetimleri. Skor bilerek yükselirse eşik burada ve workflow'da birlikte güncellenir. Kilit yalnızca yeni bir corpus depoya eklenince `--write` ile yenilenir.
- **K-23** Dallar ve klasörler:

  | Klasör (Masaüstü) | Dal | Kim |
  |---|---|---|
  | `CryptoScan/` | `master` | Bitmiş ve testleri geçen hâl. Kod yazılmaz; yalnızca `dev`'den `--no-ff` birleştirme. |
  | `CryptoScan-claude/` (worktree) | `dev` | Claude Code'un çalışma dalı. |
  | `CryptoScan-gemini/` (worktree) | `gemini/<T-id>-<ad>` | Gemini. `git merge dev` ile güncellenir. |
  | `CorpusV4/` vb. (git dışı) | — | Yalnızca izole hold-out üretimi (K-14). |

  Ana dal adı `master` olarak kaldı (devirdeki "main" ile aynı rol): GitHub varsayılan dalı, eski commit ve belge bağlantıları bozulmasın diye yeniden adlandırılmadı. Gemini dalını Claude Code inceler (diff + `dotnet test` + Evaluate) ve `dev`'e `--no-ff` ile birleştirir; Gemini push yapmaz. `dev` → `master` birleştirmesi bir kilometre taşı ya da görev bitince, CI yeşilken Claude Code tarafından yapılır. Bu düzen T-001'deki PR akışının yerini aldı (06.12.2026).
- **K-24** Görev kartları `T-XXX` numarasıyla sürer. Gemini kartları, özetleri ve günlükleri depo dışında `Desktop/gorevler/bitirme/` altındadır (`T-XXX_<konu>.md`, `T-XXX_ozet.md`, `T-XXX_agy.log`). İzlenebilirlik için Gemini dalı birleştirilirken kart ve özet `tasks/` altına kopyalanır; hold-out kartları bunun dışındadır (K-14). Claude Code'un kendi işleri commit mesajlarında ve görev sonu özetinde izlenir.
- **K-25** `agy` headless çağrısı: `agy -p "<görev>" --settings C:\Users\yyunu\Desktop\gorevler\bitirme\agy_settings.json --add-dir C:\Users\yyunu\Desktop\gorevler\bitirme`, çalışma klasörü `CryptoScan-gemini/`. `--settings` olmadan headless komut izinleri reddedilir; gereken komut izin listesine eklenir. Hold-out üretiminde çalışma klasörü yalnızca izole klasördür ve depo eklenmez.
- **K-26** Beyin dosyaları: `kararlar.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`. `AGENTS.md` kısa ortak ajan talimatıdır; `GEMINI.md` yalnızca onu içe aktarır (`@./AGENTS.md`). Uygulayıcı ajanlar bu dosyalara dokunmaz; Claude Code beynin kararlarını işler.
- **K-27** Görev sonu özeti (her ajanda aynı): durum, ne yapıldı, eklenen/değişen dosyalar, sayılar (tablo: birim test sayısı, build/test sonucu, kod değiştiyse v1/v2 Evaluate), açık sorular/riskler, karar önerileri.
- **K-28** Commit mesajları Türkçe, kısa, görev kimliğiyle başlar (`T-004: ...`). Commit ve PR metinlerine model adı yazılmaz. Kodun çekirdek adımları Türkçe yorumlarla açıklanır.
- **K-29** Python yardımcı betikleri `tools/` altında, testleri `tools/python_tests/` altında (pytest) durur ve CI'da koşar.
- **K-30** Literatür taraması proje sohbetindeki Claude'da (Consensus Remote Control oturumunda yok); thread künye bilgisini (cilt/sayı/sayfa) web aramasıyla doğrular.

- **K-32** GD (gerçek dünya) protokolü: 20 depo (`configs/gd.toml`, sabit commit); seçim kuralı birincil dil C#, public, fork/arşiv değil, son 3 yılda push, ≥200 yıldız, <500 MB, kodda `System.Security.Cryptography`, kripto kütüphaneleri ve eğitim depoları hariç. Her bulgu elle **TP / FP / BELIRSIZ** olarak ve tek satırlık gerekçeyle işaretlenir (`docs/gd/labels.txt`). TP: kural deseni o konumda var (güvenlik dışı amaç ya da protokol zorunluluğu gerekçede belirtilir). Yalnızca kesinlik raporlanır; BELIRSIZ kesinlik dışında tutulur, en kötü durumda FP sayılır. `test/`, `samples/`, `sandbox/` vb. klasörlerdeki bulgular ayrı bağlamda sayılır. Tek işaretleyici sınırlılığı için sabit tohumla (20261206) %10'luk rastgele örneklem ayrılır ve Yunus bunu kararları görmeden işaretler (`docs/gd/kontrol_ornegi_kor.csv`). İşaretleme verisi `docs/gd/` altında git'e girer (çalıştırma çıktısı değil, elle üretilmiş veri). Sonuç 06.12.2026: kesinlik 0.887 (en kötü 0.879), CRY003 0.508 (`docs/gd-olcum.md`).
- **K-33** M4 LLM katmanı (A-1 kapandı, 06.12.2026): **sıfır bütçe**, ücretli API yok. Ana yol yerel model: Ollama + `qwen3:4b` (düşünme kipi kapalı), karşılaştırma `qwen2.5-coder:3b`; GTX 1650 Ti 4 GB. LLM yalnızca iki adaya uygulanır: (a) kuralın bildirmediği `System.Random` üretici çağrıları → "güvenlik amaçlı mı?" (evet ise CRY004 eklenir), (b) CRY003'ün bildirim yolu bulguları → "gerçekten sır mı?" (değilse düşürülür). `unclear`/çözülemeyen yanıt kural sonucunu değiştirmez. Prompt'a yorumlar ayıklanmış kod parçası gider, dosya yolu gitmez. Sıcaklık 0, sabit tohum, yanıt önbelleği; ayar `configs/llm-*.json`, prompt sürümü kodda (`LlmPrompts.Version`) ve ayar dosyasıyla eşleşmek zorunda. Değerlendirme: v1/v2'de geliştirme, v3 dondurulmuş ayarla tek ölçüm, GD'de elle işaretli bulgularla kesinlik. Sonuç (prompt p2, qwen3:4b): v3 F1 0.870 → **0.905** (CRY004 0.462 → 0.889, CRY003 0.706 → 0.533), GD toplam kesinlik 0.887 → **0.946**, CRY003 0.508 → 0.909 (`docs/m4-olcum.md`). Ücretsiz bulut katmanı (ör. Gemini) isteğe bağlı karşılaştırma için kalır; o katmanın verisi sağlayıcının ürün geliştirmesinde kullanıldığından (ai.google.dev/pricing, 06.12.2026) yalnızca yayımlanmış corpus örnekleri gönderilebilir, gerçek proje kodu ve GD kodu gönderilmez. Corpus karar kayıtları bundan sonra kod parçasız incelenir (K-12; p2 revizyonunda v1'den 2 parça okundu, raporda yazılı).
- **K-34** CRY003 doğrulaması yalnızca bildirim yolundaki **koda gömülü sabitlere** uygulanır (`verifyCry003: "literal"`); tahmin edilebilir (boş/tümü sıfır) değerler sorulmaz (koordinatör onayı, 06.12.2026). Gerekçe: v3'te model tümü sıfır bir nonce tamponunu "sır değil" sayıp doğru bulguyu düşürdü. Değişiklik v3'e bakılarak yapıldığı için etkisi v4'te ölçülür (K-15). Geliştirme kümelerinde etkisiz: v1 1.000, v2 0.940, GD CRY003 0.909 (aynı). v4 ölçümü için ayar `configs/llm-qwen3-4b.json` (p2, literal) bu kararın commit'inde dondurulur.
- **K-35** v4 hold-out protokolü: Gemini (agy, `--new-project`) izole klasörde (`Desktop/CorpusV4_uretim/`, depo dışı) **şartnameyi de kendisi yazar**; brif (v3 ile aynı boyut ve kategori/pozitif-negatif dağılımı, gerçek kodda görülen zorluklar) kartta (T-006, izole klasörde). Etiketler koddan ayrı `labels.csv` manifestinde (`file,rule,line`, temiz dosya `NONE`); kodda ipucu veren yorum ve dosya adı yok. Evaluate `--labels` ile okur (yorum etiketleriyle eşdeğerliği v2/v3'te doğrulandı). Claude Code şartnameyi, üretim notlarını ve `.cs` dosyalarını ölçümden önce açmaz; yalnızca `dogrulama.txt` (sayılar, denetim ve derleme sonucu) ve `kayit.md`'yi (agy sürümü, model, oturum, zaman, yerel commit) okur ve dağılımı manifestten yalnızca sayı olarak doğrular. Ölçüm bir kez yapılır: yalnızca kurallar ve hibrit (K-34 ayarı); sonuç olduğu gibi raporlanır, sonra küme `tests/CorpusV4` olarak depoya alınır.
- **K-36** v4 hold-out 06.12.2026'da bir kez kör ölçüldü (`dev` @ `477455e`, K-34 ayarı): **yalnızca kurallar F1 0.863 (kesinlik 0.911, duyarlılık 0.820), hibrit F1 0.941 (kesinlik 0.923, duyarlılık 0.960)**; CRY004 0.333 → 0.900; eşleştirilmiş kesin McNemar b = 7, c = 0, p = 0.016 (`docs/v4-olcum.md`). Bu, M4'ün ana sayısıdır (tam kör). Ölçümden sonra `tests/CorpusV4` (etiketler `labels.csv`) depoya alındı, artık geliştirme kümesi; CI v4 eşiği `--labels ... --min-f1 0.862` (yalnızca kurallar). Kalan açıklar: arayüz arkasındaki doldurma (CRY003 FP + CRY004 FN), çıktı tamponu dolduran BCL çağrıları, gizli olmayan parçalardan kurulan anahtar.
- **K-37** M4(b) düzeltme önerisi (koordinatör kararı, 06.12.2026): kuralların doğru bulduğu her bulgu için bulgunun üyesi yerel modele verilip düzeltilmiş üye istenir; aynı üyedeki bulgular tek istekte. **Ölçüt:** öneri tek üye olarak ayrıştırılır, dosyada yeni derleme hatası yok, hedeflenen kural üyede artık bildirilmiyor, üyede yeni bulgu yok (`FixVerifier`). Anlamsal doğruluk bu ölçütle sınanmaz; `Fixed` önerilerden rastgele örneklem elle okunur. CRY005 kapsam dışı (.NET 8'de PQC API'si yok). İstem yalnızca v1'de ayarlanıp donduruldu (`f8`, `24a9129`); düzeltmede `qwen2.5-coder:3b`, sınıflandırmada `qwen3:4b` (K-33). Sonuç: **59/117 (0.504) otomatik ölçütü geçti; v1 0.645, v2–v4 0.453**; qwen3:4b 0.402 (McNemar p = 0.119); 20'lik örneklemde 14 doğru, 3 kısmen, 3 yanlış (yanlışların hepsi IV yönetimi) (`docs/m4b-olcum.md`). Öneri ürün içinde "doğrulanmış" diye değil taslak olarak gösterilir. Üç kural açığı `tasks/T-007.md` sonraki iş paketi; v5 hold-out ancak düzeltmeler (T-007 ve istem iyileştirmeleri) biriktiğinde üretilir, şimdi değil.
- **K-38** T-007 ve M5 ilk sürüm (koordinatör onayı, 06.12.2026: öneriler taslak gösterilir, sıradaki iş T-007, IV veri akışı M5'e). Üç kural açığı kapatıldı: yazılabilir Span/Memory çıktı parametreli BCL çağrıları tamponu doldurur; arayüz/soyut üye arkasındaki doldurma uygulamalardan izlenir (görünmüyorsa bilinmeyen, CRY003 yok); makine/kullanıcı adı, tarih ve sabit metinden kurulan anahtar CRY003 tahmin edilebilir (parametre/yapılandırma parçası bilinmeyen). Yalnızca kurallar: v1 1.000, v2 0.872 → 0.896, v3 0.870 → 0.891, v4 0.863 → 0.894 (geliştirme kümeleri, K-15: kanıt değil); GD 314 bulgu değişmedi. CI eşikleri K-22'de yükseltildi. M5: `IvFlowCheck` düzeltme önerisinde IV'nin çıktıya yazılmamasını, çözmede yeni rastgele IV'yi ve sabit kaynaklı IV'yi `IvMisuse` olarak reddeder; M4(b) önerilerinde 4 öneri yakalandı, örneklemdeki 3 yanlışın üçü (örneklem içi, kontrol onlardan sonra tasarlandı) (`docs/t007-m5-olcum.md`). Etkinin kanıtı v5 hold-out'ta ölçülür; v5 zamanı açık karar.
- **K-39** v5 hold-out (koordinatör onayı, 06.12.2026), ölçümden önce kayda geçirildi: üretim K-35 protokolüyle, v4 brifinin aynısıyla (T-008, izole `Desktop/CorpusV5_uretim/`, Gemini `agy --new-project`, şartnameyi de yazar). Claude Code yalnızca `dogrulama.txt`, `kayit.md` ve manifestteki sayıları okur. Ölçüm bir kez, `dev` @ `4848d5e` ile yapılır ve üç ayrı sonuç raporlanır: (1) yalnızca kurallar; (2) hibrit, `configs/llm-qwen3-4b.json` (p2, CRY003 doğrulaması literal); (3) düzeltme önerisi, `configs/llm-qwen25coder3b.json`, istem f8, `FixVerifier` + M5 `IvFlowCheck`. Düzeltme için `Fixed` önerilerden 20'lik rastgele örneklem (tohum 20261206, 20'den azsa hepsi) elle anlamsal incelenir; M5'in örneklem dışı sayısı buradan çıkar. Sonuç olduğu gibi raporlanır; ardından küme `tests/CorpusV5` olarak depoya alınır (kilit, CI kapısı) ve geliştirme kümesi olur.
- **K-40** v5 hold-out 06.12.2026'da K-39 protokolüyle bir kez tam kör ölçüldü (`dev` @ `bef9be8`, kod `4848d5e` ile aynı): **yalnızca kurallar F1 0.879 (kesinlik 0.976, duyarlılık 0.800); hibrit F1 0.947 (kesinlik 1.000, duyarlılık 0.900)**, eşleştirilmiş kesin McNemar b = 6, c = 0, p = 0.031 (v4 sonucu ikinci bağımsız kümede tekrarlandı). Düzeltme önerisi: 25 hedefin 10'u (0.400) otomatik ölçütü geçti; 10'unun hepsi elle okundu, 9 doğru, 1 yanlış (AES'e geçişte IV 8 bayt kaldı); tüm hedeflerin ≈0.36'sı için doğru öneri. M5 örneklem dışı: 11 adayda 1 doğru ret, 0 yanlış ret, 1 kaçırma (IV uzunluğu, M5 kalıplarında yok). Kalan açıklar: CRY004 sarmalayıcı arkasındaki `Random`, `Lazy` lambdasındaki sabit tuz; parametre parçalı anahtar tasarım gereği bilinmeyen (K-38). Öneri tarafında `RandomNumberGenerator` API hataları (5 derleme hatası) ve CRY002'de 0/8 (`docs/v5-olcum.md`). Küme `tests/CorpusV5` (etiketler `labels.csv`) olarak depoya alındı, kilit yenilendi, CI v5 kapısı `--min-f1 0.878`; artık geliştirme kümesi.

## 5. Kilometre taşları
| # | İş | Durum |
|---|---|---|
| M1 | İskelet + CRY002 + Evaluate | ✅ 22.11.2026 |
| M2 | Kalan 4 kural | ✅ 23.11.2026 (`docs/M2-olcum.md`) |
| v2 | Hold-out kör ölçüm | ✅ F1 0.817 (`docs/v2-olcum.md`) |
| M3 | Envanter + CycloneDX 1.6 CBOM | ✅ 23.11.2026 (`docs/M3-cbom.md`) |
| T-001/T-003 | İki ajanlı düzen | ✅ 30.11.2026 |
| T-004 | Çalışma düzeni devri (dev, kararlar.md, CI, agy) | ✅ 06.12.2026 |
| v3 | Hold-out kör ölçüm | ✅ F1 0.870 (`docs/v3-olcum.md`) |
| v4 | Tam kör hold-out (Gemini şartname + üretim) | ✅ kurallar F1 0.863, hibrit 0.941 (`docs/v4-olcum.md`) |
| v5 | Tam kör hold-out (v4 brifi, T-007 + M5 sonrası) | ✅ kurallar F1 0.879, hibrit 0.947, düzeltme 10/25 geçti, 9/10 elle doğru (`docs/v5-olcum.md`) |
| M4 | LLM katmanı: (a) CRY004/CRY003 adaylarını "güvenlik amaçlı mı?" diye sınıflandırma (hibrit), (b) düzeltme önerisi; 2209-A hipotezleri (H1–H3) burada sınanır | (a) ✅ hibrit katman, v3 F1 0.905, GD kesinlik 0.946 (`docs/m4-olcum.md`); (b) ✅ düzeltme önerisi, otomatik ölçütü geçen 0.504, örneklemde anlamsal doğru 14/20 (`docs/m4b-olcum.md`) |
| M5 | Doğrulayıcı; "N hatanın %X'i düzeltildi" tablosu | ilk sürüm: derleme + yeniden tarama (K-37) ve IV veri akışı (K-38); 121 hedefin 55'i tüm ölçütleri geçiyor (`docs/t007-m5-olcum.md`); v5 kör: 1 doğru ret, 0 yanlış ret, 1 kaçırma (`docs/v5-olcum.md`) |
| GD | Gerçek dünya örneklemi (GitHub'dan C# projeleri) | ✅ 20 depo, 314 bulgu, kesinlik 0.887 (`docs/gd-olcum.md`); ikinci göz kontrolü Yunus'ta |
| Demo | README, GitHub Action, public repo | A-4 |

## 6. Açık kararlar
- ~~**A-1**~~ M4 LLM katmanı: kapandı (K-33; sıfır bütçe, yerel model, koordinatör onayı 06.12.2026).
- ~~**A-2**~~ v3 ölçüm zamanı: kapandı (K-31; Yunus zamanlamayı Claude Code'a bıraktı).
- ~~**A-3**~~ GD protokolü: kapandı (K-32; koordinatör onayı, 06.12.2026).
- **A-4** Reponun public yapılma zamanı. Yunus.

## 7. Karar geçmişi
| Tarih | Karar |
|---|---|
| 22.11.2026 | K-05–K-09: beş kural, Roslyn semantik tespit, bulgu modeli ve satır kuralı (M1–M2). |
| 23.11.2026 | K-15, K-17: v2 tek seferlik kör ölçüm (F1 0.817); sonrasında v2 geliştirme kümesi. K-10: envanter ayrı geçiş, CycloneDX 1.6 (M3). |
| 30.11.2026 | K-11–K-14: kör test disiplini AGENTS.md'ye yazıldı; hold-out şartnamesi depodan çıkarıldı. K-18: v3 sınırlama notu (T-001, T-003). |
| 06.12.2026 | YMH463 çalışma düzeni devri (T-004): kararlar tek kaynakta toplandı (K-01–K-30); `dev` dalı ve worktree düzeni (K-23), Gemini = `agy` ve kartlar `gorevler/bitirme/` (K-24, K-25), CI ve corpus kilidi (K-22), sonuç/config düzeni (K-21). |
| 06.12.2026 | K-31: v3 tek seferlik kör ölçüm, F1 0.870; v3 depoya alındı, CI'ya v3 kapısı eklendi. A-2 kapandı. |
| 06.12.2026 | T-005 (Gemini): GD toplama düzeneği ve 20 aday birleştirildi; A-3 protokol önerisi yazıldı. |
| 06.12.2026 | K-32: GD protokolü onaylandı (A-3 kapandı); 314 bulgu işaretlendi, kesinlik 0.887; %10 kör kontrol örneklemi ayrıldı. |
| 06.12.2026 | K-33: M4 yerel LLM katmanı (A-1 kapandı): qwen3:4b, CRY004 adayları + CRY003 doğrulaması; v3 0.870 → 0.905, GD kesinlik 0.887 → 0.946. |
| 06.12.2026 | K-34: CRY003 doğrulaması yalnızca gömülü sabitlere; K-35: v4 hold-out protokolü (Gemini şartnameyi de yazar, etiket manifesti). |
| 06.12.2026 | K-36: v4 tek seferlik tam kör ölçüm; kurallar 0.863, hibrit 0.941; v4 depoya alındı, CI'ya v4 kapısı eklendi. |
| 06.12.2026 | K-37: M4(b) düzeltme önerisi ve derleme + yeniden tarama ölçütü; 117 hedefin 59'u geçti, örneklemde 14/20 anlamsal doğru; T-007 sıraya alındı, v5 ertelendi. |
| 06.12.2026 | K-38: T-007 üç kural açığı kapatıldı (v2 0.896, v3 0.891, v4 0.894; GD değişmedi); M5 IV veri akışı kontrolü; CI eşikleri yükseltildi. |
| 06.12.2026 | K-39: v5 hold-out protokolü ve ölçüm ayarları ölçümden önce donduruldu (kurallar, hibrit, düzeltme + M5 ayrı raporlanacak). |
| 06.12.2026 | K-40: v5 tek seferlik tam kör ölçüm; kurallar 0.879, hibrit 0.947 (p = 0.031), düzeltme 10/25 (9/10 elle doğru); v5 depoya alındı, CI'ya v5 kapısı eklendi. |
