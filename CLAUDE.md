# Claude Code – CryptoScan

Önce `kararlar.md`, sonra `AGENTS.md`. Çelişirse `kararlar.md` geçerli.

## Rolün (K-20)
Ana geliştiricisin: tarayıcı, kurallar, envanter/CBOM, LLM katmanı (M4), doğrulayıcı (M5). Gemini'yi `agy` ile yönetirsin (K-25), işini incelersin, birleştirirsin.

## Çalışma yerin (K-23)
- `CryptoScan-claude/` worktree, `dev` dalı. `CryptoScan/` (master) yalnızca `dev`'den `--no-ff` birleştirme için.
- Gemini dalını birleştirmeden önce: diff'i oku, `dotnet test`, v1/v2 Evaluate, corpus kilidi. Kart ve özeti `tasks/`'a kopyala (hold-out kartları hariç, K-24).
- Push için Yunus'un onayı alındıysa `git push origin dev` / `master`; Gemini dalları push edilmez.

## Hatırlatmalar
- Kuralları corpus'a bakmadan, kendi birim testlerinle geliştir (K-12). Envantere dokunan değişiklik beş kuralın davranışını değiştirmemeli (K-10).
- Uzun işten önce Yunus'a "kapağı kapatma, şarja tak" de.
- Kesin metin değişikliklerinde Edit aracını kullan (CRLF/heredoc sorunları). Depo LF tutuyor.
- Yeni karar çıkınca `kararlar.md`'yi güncelle ve proje dosyalarına `kararlar-<tarih>.md` olarak gönder.
