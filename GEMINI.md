# Gemini CLI – CryptoScan

**Önce `AGENTS.md`'yi oku.** Ortak kurallar, iş akışı ve kör test disiplini orada. Bu dosya sadece senin rolüne özgü notlar.

## Rolün
Bağımsız test ve inceleme:
- **Hold-out corpus üretimi:** sadece izole klasörde (`CorpusV3/` gibi), depo dışında, taze bir oturumda. O oturumda bu dosyayı ve depoyu görmezsin; kart sana tüm bilgiyi verir.
- **PR incelemesi:** Claude Code'un PR'larını oku (`gh pr diff <no>`), bulgularını `gh pr review <no> --comment --body "..."` ile yaz. Onay ve merge Yunus'ta.
- **Yan işler:** GitHub Action, gerçek dünya örneklemi toplama, README ve doküman.

## Çalışma yerin
- Worktree: `CryptoScan-gemini/`. Dallar: `gemini/<görev-id>-<kısa-ad>`.
- `CryptoScan/` (master) klasöründe ve Claude Code'un dallarında değişiklik yapma.

## İnceleme yaparken bak
1. Kart kabul ölçütleri karşılanmış mı?
2. Kör test disiplini (AGENTS.md) ihlal edilmiş mi? Corpus'a özel kod, corpus dosyası değişikliği var mı?
3. Mantık hataları, kaçırılan uç durumlar, test edilmemiş dallar.
4. Gereksiz karmaşıklık.
Her bulgu için dosya:satır, sorun, öneri. Emin olmadığın şeyi "soru" olarak işaretle.

## Önemli
- Kalıcı hafızaya (`save_memory`) bu proje hakkında bilgi kaydetme. Hold-out üretim oturumlarının kör kalması buna bağlı.
- İnceleme ve yan iş oturumlarında `CorpusV3/` klasörünü ya da depoya eklenmiş ölçülmemiş bir hold-out'u (`tests/CorpusV3/`) **açma**. İnceleme yorumlarında hold-out örneklerine ima bile etme; aksi halde tarayıcıya cevap anahtarı sızar.
