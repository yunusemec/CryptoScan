# Gerçek dünya (GD) ölçümü: 20 açık kaynak C# projesi

> Etiketli bir test kümesi değil. Bulgular tek kişi tarafından (Claude Code) elle işaretlendi ve yalnızca **kesinlik** raporlanıyor. Kaçırılanlar (duyarlılık) bu yöntemle ölçülemez (K-32).

## Ölçüm koşulları
| | |
|---|---|
| Örneklem | `configs/gd.toml`: 20 depo, her biri sabit commit'te (T-005; seçim kuralı K-32) |
| Tarama | `python tools/gd_collect.py --config configs/gd.toml`, tarayıcı `dev` @ `14b244f` (`src/` en son `9267b1d`), temiz ağaç, 06.12.2026 |
| Çıktı | `results/20261206-003105_gd/` + slskd'nin ağ hatası sonrası tekrarı `results/20261206-010749_gd/` (git dışı) |
| Boyut | 20 depo, 28.187 `.cs` dosyası, 6.765.058 satır, 314 bulgu |
| İşaretleme | `docs/gd/labels.txt` (bulgu başına karar + tek satırlık gerekçe), birleştirme ve tablolar `tools/gd_review.py` |

## İşaretleme kılavuzu
- **TP:** Kuralın tanımladığı desen (K-05) o konumda gerçekten var. Amacın güvenlik dışı olması (önbellek adı için MD5) ya da bir protokolün dayatması (PostgreSQL md5 kimlik doğrulaması, HOTP için HMAC-SHA1) bulguyu yanlış yapmaz. Bu durumlar gerekçede ayrıca belirtildi.
- **FP:** Desen yok. Örneğin adında "Key" geçen bir ayar adı sabiti, CTR anahtar akışı üretmek için tek blokta çağrılan `EncryptEcb`, güvenli rastgeleyle üretilen bir parola ya da yanlış satır.
- **BELIRSIZ:** Bulgunun doğru olup olmadığı görülen bağlamdan anlaşılmıyor ya da desen var ama kuralın amacına uyup uymadığı tartışmalı. Kesinlik hesabının dışında tutuldu; en kötü durumda FP sayılıyor.
- **Bağlam:** Klasör yolunda test, sample, sandbox ya da example geçen bulgular `test-ornek`, kalanlar `uretim` (`gd_review.context_of`).

## Sonuçlar

| Kural | Bulgu | TP | FP | Belirsiz | Kesinlik | En kötü |
|---|---:|---:|---:|---:|---:|---:|
| CRY001 | 63 | 63 | 0 | 0 | 1.000 | 1.000 |
| CRY002 | 9 | 2 | 5 | 2 | 0.286 | 0.222 |
| CRY003 | 62 | 31 | 30 | 1 | 0.508 | 0.500 |
| CRY004 | 3 | 3 | 0 | 0 | 1.000 | 1.000 |
| CRY005 | 177 | 177 | 0 | 0 | 1.000 | 1.000 |
| **Toplam** | **314** | **276** | **35** | **3** | **0.887** | **0.879** |

Bağlama göre: üretim kodunda 185 bulgu, kesinlik 0.836. Test ve örnek kodunda 129 bulgu, kesinlik 0.961. Fark neredeyse tamamen CRY003'ten geliyor: üretimde 0.219, testte 0.828.

## Yorum
1. **Sembol tabanlı kurallar gerçek kodda da isabetli.** CRY001 ve CRY005'te 240 bulgunun hepsi doğru. Bu, v2 ve v3 kör ölçümlerindeki tablonun gerçek kodda da geçerli olduğunu gösteriyor. CRY001 bulgularının 10'unda amaç güvenlik dışı, 21'inde algoritmayı bir protokol ya da uyumluluk dayatıyor. Bunlar kuralın tanımına göre doğru bulgular, ama bir geliştiricinin öncelik listesinde aşağıda kalır. Bu ayrım M4'teki LLM katmanı için doğal bir iş: "bu kullanım güvenlik amaçlı mı?"
2. **CRY003'ün asıl zaafı ad tabanlı sezgi.** 30 FP'nin 23'ü, adında `Key`, `Password` ya da `Secret` geçen, ama değeri bir ayar, dosya ya da parametre *adı* olan string sabitleri. Örnekler: `SERVER_PASSPHRASE = "server-passphrase"`, `ParameterTokenSecret = "oauth_token_secret"`. Kalan 7 FP'nin ikisi yanlış satır, biri güvenli rastgeleyle üretilmiş parola, biri açık anahtar, üçü kriptografik olmayan değerler (CSRF nonce'u, URL'deki API anahtarı, zamanlama eşitlemesi için sahte parola). Corpus'larda bu tür ad sabitleri yoktu. Bu yüzden v1–v3'te CRY003 kesinliği yüksek göründü ama gerçek kodda düştü.
3. **CRY002'nin FP'leri doğru bir yapıdan geliyor.** 5 FP'nin hepsi, CTR anahtar akışı ya da CBC-MAC için tek blokta kullanılan `EncryptEcb` veya ECB kurulumu (MEGA ve Internxt istemcileri). Veri ECB ile şifrelenmiyor. LiteDB'nin veritabanı dosyasını gerçekten AES-ECB ile şifrelemesi doğru yakalandı.
4. **CRY004 çok az tetiklendi (3 bulgu, hepsi doğru).** Duyarlılık bu yöntemle ölçülemiyor. v2 ve v3'te CRY004 duyarlılığı 0.22 ve 0.30'du, yani gerçek kodda da kaçırma olduğu tahmin edilebilir.

Bu sonuçlardan çıkan iki iyileştirme adayı var: CRY003'te değerin bir kriptografik API'ye gerçekten ulaştığının sınanması ve CRY002'de tek blok ilkel kullanımın ayırt edilmesi. Bu iyileştirmeler yapılırsa GD kümesi geliştirme kümesine dönüşür ve etkisi ancak yeni bir örneklemde ya da hold-out'ta ölçülebilir (K-15).

## Sınırlamalar
1. **Tek kişilik işaretleme.** Kararları tek işaretleyici verdi. Bu öznelliği ölçmek için %10'luk rastgele bir kontrol örneklemi (32 bulgu, tohum 20261206) ayrıldı. Yunus bu örneklemi kararları görmeden işaretleyecek (`docs/gd/kontrol_ornegi_kor.csv`), ardından iki işaretleyicinin uyumu raporlanacak. Örneklem tamamen rastgele seçildiği için CRY002 hiç gelmedi ve CRY003'ten yalnızca 4 bulgu var. Uyum oranı ağırlıkla CRY001/CRY005 için bilgi verecek.
2. **Duyarlılık yok.** Taranan kodda kaç gerçek sorun olduğu bilinmiyor.
3. **Seçim yanlılığı.** Depolar `System.Security.Cryptography` kullanan popüler projelerden seçildi. Kimlik doğrulama ve şifreleme odaklı projeler (bitwarden, openiddict, simpleidserver, duplicati) bulguların çoğunu üretiyor.
4. **Bağlam sınıflandırması yola dayanıyor.** `util/Seeder` ya da `ReleaseBuilder` gibi geliştirme araçları "üretim" sayıldı.
