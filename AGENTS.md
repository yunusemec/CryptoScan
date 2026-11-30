# CryptoScan – Ajanlar İçin Ortak Kurallar

Bu dosya iki kodlama ajanının (Claude Code ve Gemini CLI) **tek ortak kural kaynağıdır**. `CLAUDE.md` ve `GEMINI.md` sadece role özgü notları içerir. Bu dosyayla çelişen bir şey görürsen burası geçerlidir.

## Proje
C# kaynak kodunu tarayıp kriptografik envanter (CBOM) çıkaran, hatalı kripto kullanımlarını bulan, LLM ile düzeltme öneren ve düzeltmeyi doğrulayan bir araç. Fırat Üniversitesi Yazılım Mühendisliği bitirme projesi (Prof. Dr. Fatih Özkaynak), TÜBİTAK 2209-A başvurusuyla aynı kapsam.

## Ekip ve roller
| Kim | Rol |
|---|---|
| Yunus + Claude (sohbet) | **Yönetim.** Plan, görev kartları, kararlar, sonuçların kontrolü, PR onayı. |
| Claude Code | **Ana geliştirici.** Tarayıcı, kurallar, envanter/CBOM, LLM düzeltici çekirdeği, doğrulayıcı. |
| Gemini CLI | **Bağımsız test + inceleme + yan işler.** Hold-out corpus üretimi (izole klasörde), PR incelemesi, GitHub Action, gerçek dünya örneklemi, README/doküman. |

Ajanlar kendi kendine iş seçmez: her iş bir **görev kartıyla** gelir. Kartın kapsamı dışına çıkma; gerekli gördüğün ek işi raporda öner.

## Çalışma düzeni
**Klasörler (masaüstü):**
```
CryptoScan/          master – entegrasyon. Ajanlar burada kod yazmaz.
CryptoScan-claude/   git worktree – Claude Code'un dalları (claude/<görev-id>-<kısa-ad>)
CryptoScan-gemini/   git worktree – Gemini'nin dalları (gemini/<görev-id>-<kısa-ad>)
CorpusV3/            git DIŞI, izole klasör – sadece Gemini corpus üretimi
```

**Bir görevin akışı:**
1. Yunus görev kartını ajana verir.
2. Ajan kendi worktree'sinde `master`'ı çeker, yeni dal açar: `git switch -c <ajan>/<id>-<ad> origin/master`.
3. Kartı `tasks/<id>.md` olarak dala ekler, işi yapar, testleri koşturur.
4. Kartın sonuna **Rapor** bölümünü yazar (şablon aşağıda).
5. Push + PR: `gh pr create --base master`. PR açıklaması = rapor.
6. Diğer ajan inceleme kartıyla PR'ı inceler (`gh pr diff`, `gh pr review --comment`). Onay yetkisi ajanda değil, Yunus'ta.
7. Yunus onaylar, merge eder (`gh pr merge --squash`).

**Kurallar:**
- Kendi worktree'n dışındaki klasörlere yazma. `master`'a doğrudan commit/push yok. Tek istisna: kartında açıkça "çalışma yeri: master" yazan kurulum/bakım görevleri.
- Görev dalını ilk kez gönderirken: `git push -u origin <ajan>/<id>-<ad>`.
- Kartın gövdesini değiştirme; sadece sonuna **Rapor** bölümünü ekle.
- **Hold-out üretim kartları depoya girmez.** Yeni bir test kümesinin şartnamesi (dağılım, odak noktaları) sadece izole üretim klasöründe durur; geliştirici ajan onu görmemeli. Ölçüm bitince şartname `docs/` altına eklenebilir.
- Başka ajanın açık dalına commit atma; bir sorun görürsen PR yorumu yaz.
- Commit mesajları Türkçe, kısa, görev kimliğiyle başlar: `T-004: ...`
- Her PR'da: `dotnet build` temiz, `dotnet test` yeşil, v1 ve v2 Evaluate skorları raporda.

## Teknoloji
- .NET 8 hedef (makinede .NET 9 SDK), C#.
- Roslyn (`Microsoft.CodeAnalysis.CSharp` 4.8): sözdizimi ağacı + semantic model. **Regex ile tespit yok**; tip ve sembol çözümlemesi.
- CLI: `cryptoscan scan <klasör> --out findings.json`, `cryptoscan cbom <klasör> --out cbom.json`, `cryptoscan rules`
- Testler: xUnit. CBOM çıktısı resmî CycloneDX 1.6 şemasıyla doğrulanır.

## Klasör yapısı
```
src/CryptoScan.Core/      kurallar, tarayıcı motoru, bulgu modeli, envanter + CBOM
src/CryptoScan.Cli/       komut satırı
tests/CryptoScan.Tests/   birim testleri
tests/Corpus/             corpus v1 (geliştirme kümesi)
tests/CorpusV2/           corpus v2 (geliştirme kümesi, bir kez kör ölçüldü)
tests/CorpusBuild/, tests/CorpusV2Build/   corpus derleme projeleri
tools/Evaluate/           kesinlik/duyarlılık hesabı
docs/                     ölçüm raporları (M2-olcum, v2-olcum, M3-cbom ...)
tasks/                    görev kartları + raporlar
```

## Kurallar (tespit)
| Kimlik | Tespit | Örnek |
|---|---|---|
| CRY001 | Eski/kırık algoritma | `MD5`, `SHA1`, `DES`, `TripleDES`, `RC2` |
| CRY002 | Güvensiz şifreleme modu | `CipherMode.ECB`, `EncryptEcb` |
| CRY003 | Koda gömülü / tahmin edilebilir anahtar/IV | gömülü literal, doldurulmayan tampon |
| CRY004 | Zayıf rastgelelik | güvenlik amaçlı `System.Random` |
| CRY005 | Kuantuma dayanıksız asimetrik | `RSA`, `DSA`, `ECDsa`, `ECDiffieHellman` |

Her bulgu: kural kimliği, dosya, satır, sütun, önem derecesi, kısa açıklama, algoritma adı, isteğe bağlı `RelatedLines`.

**Satır kuralı:** bulgu sorunun *kaynağında*. CRY001/005: algoritmanın oluşturulduğu/seçildiği satır. CRY002: ECB değerinin koda girdiği satır. CRY003: tek literal → tanımlandığı satır; birleştirme → birleştirme satırı; doldurulmayan tampon → ayrıldığı satır. CRY004: `Random` çıktısının üretildiği satır. Değerin sonradan kullanıldığı satır `RelatedLines`'a gider.

## Ölçüm ve kör test disiplini (EN ÖNEMLİ BÖLÜM)
Raporun güvenilirliği buna bağlı. İhlal edilirse ölçüm çöpe gider.

1. **Corpus dosyalarına dokunma.** `tests/Corpus*/` altındaki `.cs` dosyalarını ve `// EXPECT:` etiketlerini asla değiştirme, ekleme, silme. Hata görürsen sadece raporla.
2. **Kural yazarken corpus okuma.** Kural/kod geliştiren ajan `tests/Corpus*/` altındaki `.cs` dosyalarını ve corpus not dosyalarını okumaz. Kurallar kendi birim testleri (inline örnekler) ile geliştirilir; corpus sadece `tools/Evaluate` ile, iş bittikten sonra koşturulur.
3. **Corpus'a özel hack yok.** Dosya adına, satır numarasına, namespace'e bakan kod yazılmaz.
4. **Hold-out üretimi izole.** Yeni bir hold-out corpus, depoyu hiç görmemiş taze bir oturumda, depo dışındaki izole bir klasörde üretilir. Üreten oturum tarayıcı kodunu, önceki corpus'ları ve `docs/`'u görmez; bilgi aktarımı için kalıcı hafıza (ör. `save_memory`) kullanılmaz.
5. **Hold-out bir kez ölçülür.** Sonuç olduğu gibi raporlanır. Sonuca bakılarak düzeltme yapılırsa o küme geliştirme kümesine dönüşür; düzeltmenin etkisi bir sonraki hold-out'ta ölçülür.
6. **Gerileme.** Her PR'da v1 ve v2 Evaluate çalıştırılır; bir skor düşerse PR'da açıkça yazılır.

Güncel skorlar: v1 F1 = 1.000 (geliştirme), v2 kör F1 = **0.817**, v2 düzeltme sonrası 0.872 (geliştirme). Kalan 12 FN (CRY004 ve CRY003'ün tahmin edilebilir birleştirme kısmı) M4'teki LLM katmanına bırakıldı.

## Kilometre taşları
| # | İş | Durum |
|---|---|---|
| M1 | İskelet + CRY002 + Evaluate | ✅ |
| M2 | Kalan 4 kural | ✅ |
| v2 | Hold-out ölçümü | ✅ kör F1 0.817 |
| M3 | Envanter + CycloneDX 1.6 CBOM | ✅ (`docs/M3-cbom.md`) |
| M4 | LLM katmanı: (a) aday sınıflandırma (CRY004/CRY003 için "bu değer güvenlik amaçlı mı?"), (b) düzeltme önerisi | tasarım aşamasında, karar Yunus'ta |
| M5 | Doğrulayıcı: yama → derle → test → yeniden tara | — |
| v3 | Gemini'nin ürettiği hold-out (farklı model). Not: şartnamenin ilk hâli 30 Kasım'da T-001 sırasında Claude Code tarafından okundu (örnek yok, sadece dağılım ve odak); ölçüm raporunda bu sınırlama yazılacak. | üretiliyor |
| GD | Gerçek dünya örneklemi (GitHub C# projeleri) | — |
| Demo | README, GitHub Action, public repo | — |

## Rapor şablonu (her görev kartının sonuna)
```markdown
## Rapor
- **Durum:** tamam / kısmen / engellendi
- **Yapılanlar:** (madde madde, kısa)
- **Kararlar:** (kartta olmayan, senin verdiğin kararlar ve gerekçesi)
- **Testler:** birim test sayısı, `dotnet build` / `dotnet test` sonucu
- **Ölçüm:** v1 ve v2 Evaluate tablosu (kod değiştiyse)
- **Açık sorular / riskler:**
- **Dal / PR:** <dal adı>, <PR linki>
```
