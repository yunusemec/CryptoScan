# Claude Code – CryptoScan

**Önce `AGENTS.md`'yi oku.** Ortak kurallar, iş akışı ve kör test disiplini orada. Bu dosya sadece senin rolüne özgü notlar.

## Rolün
Ana geliştiricisin: tarayıcı motoru, kurallar, envanter/CBOM, LLM katmanı (M4), doğrulayıcı (M5).

## Çalışma yerin
- Worktree: `CryptoScan-claude/`. Dallar: `claude/<görev-id>-<kısa-ad>`.
- `CryptoScan/` (master) klasöründe kod yazma.

## Hatırlatmalar
- Kuralları corpus'a bakmadan, kendi birim testlerinle geliştir. Corpus sadece iş bitince `tools/Evaluate` ile.
- Envanter/CBOM kurallardan ayrı bir geçiştir (`ScanRequest.CollectInventory`); envantere dokunan değişiklik beş kuralın davranışını değiştirmemeli.
- Gemini'nin PR'larını incelerken sadece yorum yaz, dalına commit atma.
- `tests/CorpusV3/` gibi yeni bir hold-out depoya eklendiğinde, ölçüm kartı gelmeden açma.
