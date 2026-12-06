# T-006 Üretim Kaydı

- **agy sürümü:** `1.5.25`
- **Kullanılan model:** `Gemini 4 Neon (High)`
- **Oturum / konuşma kimliği:** `be9d4650-6d97-4af4-bc88-cd1dd323f3f1`
- **Başlangıç zamanı:** `2026-12-06T05:32:19+03:00`
- **Bitiş zamanı:** `2026-12-06T05:45:30+03:00`
- **Araç zinciri:** .NET SDK `9.0.308` (hedef `net8.0`), Python `3.13.15`, Git `2.56.0.windows.2`
- **Yerel git commit kimliği (ana üretim commit'i):** `eba52d4b393fb03b884e03bfc8b2a8c106cd39bd` (`eba52d4`)

## İzolasyon Beyanı
Bu görev boyunca `C:\Users\yyunu\Desktop\CorpusV4_uretim` klasörü dışındaki hiçbir dosya veya klasör ajan tarafından okunmamış, listelenmemiş ya da aranmamıştır. Kalıcı hafızaya bu görevle ilgili hiçbir kayıt eklenmemiştir. Ağ erişimi yapılmamıştır. Uzak git deposu eklenmemiş ve push yapılmamıştır.

## Okunan ve Yazılan Klasörler
- **Okunan klasörler:**
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim`
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\corpus` (ve alt klasörleri: `CRY001`, `CRY002`, `CRY003`, `CRY004`, `CRY005`, `Realistic`)
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\CorpusV4Build`
- **Yazılan klasörler:**
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim`
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\corpus` (`CRY001`, `CRY002`, `CRY003`, `CRY004`, `CRY005`, `Realistic`)
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\CorpusV4Build`
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\_tmp_val_test` (doğrulama betiğinin bozulmuş kopya testi için geçici olarak oluşturulup test sonrasında tamamen silindi)
  - `C:\Users\yyunu\Desktop\CorpusV4_uretim\.git`

## Doğrulama Özeti
- `python validate_corpus.py`: `GEÇTİ` (60 dosya, 50 etiket; bozulmuş geçici kopyada 11 hata yakalanıp `BAŞARISIZ` dönüldüğü doğrulandı)
- `dotnet build CorpusV4Build --no-incremental --nologo`: `Build succeeded. 0 Warning(s), 0 Error(s)`


## dogrulama.txt
```
Klasor Dagilimi
---------------
Klasor     | Dosya | Temiz | Hatali | CRY001 | CRY002 | CRY003 | CRY004 | CRY005 | Etiket
-----------|-------|-------|--------|--------|--------|--------|--------|--------|-------
CRY001     |    10 |     4 |      6 |      8 |      0 |      0 |      0 |      0 |      8
CRY002     |    10 |     4 |      6 |      0 |      6 |      0 |      0 |      0 |      6
CRY003     |    10 |     4 |      6 |      0 |      0 |      6 |      0 |      0 |      6
CRY004     |    10 |     4 |      6 |      0 |      0 |      0 |      6 |      0 |      6
CRY005     |    10 |     4 |      6 |      0 |      0 |      0 |      0 |      8 |      8
Realistic  |    10 |     3 |      7 |      4 |      2 |      3 |      4 |      3 |     16
-----------|-------|-------|--------|--------|--------|--------|--------|--------|-------
Toplam     |    60 |    23 |     37 |     12 |      8 |      9 |     10 |     11 |     50

Toplam dosya: 60 (23 temiz, 37 hatali)
Toplam etiket: 50

validate_corpus.py son satiri:
GEÇTİ

dotnet build CorpusV4Build ozet satiri:
Build succeeded. 0 Warning(s), 0 Error(s)

SHA-256 Ozetleri
----------------
labels.csv: a1e8af19aa6101c7c2669f56a0ce69e4b06cdd8a6d58ddc767f76d5f65744771
corpus/ (goreli / dosya yoluna gore sirali birlesik ozet; her dosya icin yol + LF + icerik + LF): 32a850a2c2f53d98c504c2abb2562f7d70d7105927bca60028f5a29718278f10
```
