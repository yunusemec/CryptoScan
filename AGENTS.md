# CryptoScan – Ajan Talimatı

C# kodunu Roslyn ile tarayıp hatalı kripto kullanımını bulan, CBOM çıkaran, LLM ile düzeltme önerip doğrulayan araç (YMH455 bitirme projesi). **Göreve başlamadan önce `kararlar.md`'yi baştan sona oku. Bu dosyayla çelişirse `kararlar.md` geçerlidir.**

## Kör test disiplini (en önemli kural, K-11–K-19)
1. `tests/Corpus*/` altındaki dosyalara ve `// EXPECT:` etiketlerine dokunma. CI `tests/corpus.lock` ile denetler.
2. Kural/kod geliştirirken corpus `.cs` dosyalarını ve corpus notlarını okuma. Kuralları inline birim testleriyle geliştir; corpus yalnızca iş bitince `tools/Evaluate` ile.
3. Dosya adına, satır numarasına, namespace'e bakan corpus'a özel kod yazma.
4. Ölçülmemiş hold-out'u (git dışı izole klasör ya da depoya yeni eklenmiş `tests/CorpusVN/`) açma, içeriğine ima etme.
5. Bu proje hakkında kalıcı hafızaya (ör. `save_memory`) bilgi kaydetme; hold-out üretim oturumlarının kör kalması buna bağlı.

## Nerede çalışırsın (K-23)
- Gemini: yalnızca `CryptoScan-gemini/` worktree'sinde, kartta yazan `gemini/<T-id>-<ad>` dalında. İşe başlarken `git merge dev`. Push yapma, PR açma; Claude Code inceleyip birleştirir.
- Claude Code: `CryptoScan-claude/` worktree'sinde, `dev` dalında.
- `CryptoScan/` (master) klasöründe kimse kod yazmaz.
- Beyin dosyalarına (`kararlar.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`) dokunma; önerini özete yaz.
- Kartın kapsamı dışına çıkma; gerekli gördüğün ek işi özette öner.

## Komutlar
```
dotnet build CryptoScan.sln
dotnet test CryptoScan.sln
dotnet run --project tools/Evaluate -- tests/Corpus   --no-details   # v1, F1 1.000 beklenir
dotnet run --project tools/Evaluate -- tests/CorpusV2 --no-details   # v2, F1 >= 0.872
python tools/corpus_lock.py --check
python -m pytest -q tools/python_tests
```

## Kod kuralları
- Tespit Roslyn semantic model ile; regex ile tespit yok (K-06).
- Deney ve toplu çalıştırmalar config dosyasından çalışır, çıktılar `results/<yyyyMMdd-HHmmss>_<ad>/` altına (K-21). `data/` ve `results/` git'e girmez.
- Çekirdek adımları Türkçe yorumlarla açıkla. Commit mesajı Türkçe, `T-XXX: ...`; model adı yazma (K-28).
- Python yardımcı betiği yazarsan testini `tools/python_tests/` altına ekle (K-29).

## Görev sonu özeti (K-27)
Kartın yanına `T-XXX_ozet.md` olarak yaz:
```markdown
# T-XXX özeti
- **Durum:** tamam / kısmen / engellendi
- **Yapılanlar:** madde madde
- **Dosyalar:** eklenen / değişen
- **Sayılar:** | ölçüt | değer | (birim test sayısı, build/test, kod değiştiyse v1/v2 Evaluate)
- **Açık sorular / riskler:**
- **Karar önerileri:**
- **Dal / commit:**
```
