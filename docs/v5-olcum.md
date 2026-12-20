# v5 hold-out: tek seferlik tam kör ölçüm

> K-40, 06.12.2026. Protokol ve ayarlar ölçümden önce K-39 ile donduruldu. Ölçülen kod `dev` @ `bef9be8`; bu commit `4848d5e` üzerine yalnızca `kararlar.md`'yi ekliyor, kod aynı. Çalışma ağacı temizdi. Koşu 05:14–05:19 UTC arasında yapıldı; ham çıktılar `results/20261206_v5_kor_olcum/` klasöründe (git dışı).

## Küme
Gemini, v4 brifinin aynısıyla (T-008 = T-006, yalnızca V4→V5 değişti) izole klasörde şartnameyi de kendisi yazarak üretti. Kullanılan araç `agy` 1.5.25 (`docs/v5-uretim-kaydi.md`). Ölçümden önce yalnızca sayılar, doğrulayıcı sonucu ve derleme okundu: 60 dosya (23 temiz, 37 hatalı) ve 50 etiket, doğrulayıcı GEÇTİ, derleme 0 uyarı, 0 hata. Yorumlarda ve dosya adlarında ipucu bulunmadı. `labels.csv` SHA-256 değeri `922b2c09…` ve `dogrulama.txt` ile aynı.

## 1. Yalnızca kurallar
| Kural | Beklenen | TP | FP | FN | Kesinlik | Duyarlılık | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| CRY001 | 12 | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CRY002 | 8 | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CRY003 | 9 | 6 | 1 | 3 | 0.857 | 0.667 | 0.750 |
| CRY004 | 10 | 3 | 0 | 7 | 1.000 | 0.300 | 0.462 |
| CRY005 | 11 | 11 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **Toplam** | 50 | 40 | 1 | 10 | **0.976** | **0.800** | **0.879** |

v4 kör ölçümünde kurallar 0.863 vermişti (kesinlik 0.911). Kümeler farklı olduğu için bu iki sayı eşleştirilmiş bir karşılaştırma değil. T-007'nin geliştirme kümelerindeki +0.03'lük kazancının bir kısmının yeni kümede de görüldüğünü düşündürüyor, ama kanıtlamıyor.

## 2. Hibrit (qwen3:4b, p2, CRY003 doğrulaması yalnızca gömülü sabitlerde)
24 aday soruldu: 23 CRY004, 1 CRY003 doğrulaması. Çözülemeyen yanıt olmadı, önbellekten de yanıt gelmedi.

| Kural | TP | FP | FN | F1 |
|---|---:|---:|---:|---:|
| CRY003 | 6 | 0 | 3 | 0.800 |
| CRY004 | 8 | 0 | 2 | 0.889 |
| **Toplam** | 45 | 0 | 5 | **0.947** (kesinlik 1.000, duyarlılık 0.900) |

- Model 5 CRY004 ekledi, beşi de doğru: oturum kimliği, cihaz kodu, davet/kurtarma kodu, SMS doğrulama kodu. 16 aday güvenlik dışı bırakıldı (geri çekilme, örnekleme, oyun, görüntü, yük testi); bunların hiçbiri etiketli değil.
- CRY003 doğrulaması kuralların tek FP'sini düşürdü: değeri `"nonce"` olan bir parametre adı sabiti.
- Eşleştirilmiş kesin McNemar testinde b = 6 (hibrit doğru, kurallar yanlış: 5 TP ve düşürülen 1 FP), c = 0, **p = 0.031**. Hibrit bir doğru kararı bozmadı.

v4'teki hibrit sonuç 0.941'di (kesinlik 0.923). v5'te kesinlik 1.000.

## 3. Düzeltme önerisi (qwen2.5-coder:3b, istem f8, FixVerifier + M5 IvFlowCheck)
Yalnızca doğru pozitif bulgulara öneri soruldu: 25 hedef. CRY005'in 11 bulgusu kapsam dışı (K-37).

| Kural | Sorulan | Fixed | NotAMember | CompileError | StillReported | IvMisuse |
|---|---:|---:|---:|---:|---:|---:|
| CRY001 | 8 | 8 | 0 | 0 | 0 | 0 |
| CRY002 | 8 | 0 | 3 | 4 | 1 | 0 |
| CRY003 | 5 | 2 | 0 | 0 | 2 | 1 |
| CRY004 | 2 | 0 | 0 | 2 | 0 | 0 |
| Birleşik (CRY001+CRY003, CRY004+CRY001) | 2 | 0 | 1 | 1 | 0 | 0 |
| **Toplam** | 25 | **10 (0.400)** | 4 | 7 | 3 | 1 |

Geliştirme kümelerinde bütün ölçütleri geçenlerin oranı 0.455'ti (K-38). v5'te oran 0.400.

**Elle anlamsal inceleme** (`docs/v5/inceleme.csv`). `Fixed` öneri 20'den az olduğu için 10'unun hepsi okundu. Ölçüt K-37'deki örneklemle aynı, kodlayıcı tek.
- 9 doğru: algoritma değişimleri (MD5/SHA1 → SHA256, HMACMD5/HMACSHA1 → HMACSHA256, DES/RC2/TripleDES → AES) ve gömülü sırrın ortam değişkenine taşınması.
- 1 yanlış (`CloudBackupArchiver`): TripleDES yerine AES'e geçilmiş, ama aynı üyedeki IV hâlâ 8 bayt üretiliyor. AES 16 baytlık IV istediği için bu kod çalışma anında hata verir. Ne derleyici ne kurallar bunu görüyor.
- Doğru sayılan iki öneride uyumluluk notu var: webhook imzasında karşı tarafın da güncellenmesi, parola katmanında eski doğrulayıcıların yeniden türetilmesi gerekiyor. Ayrıca algoritma değişiminde anahtarın ve IV'nin uzunluğu çağırana bağlı.

Tüm hedeflerin yaklaşık **9/25 = 0.36**'sı için hem otomatik ölçütü geçen hem anlamsal olarak doğru bir öneri üretildi. K-37'deki kaba tahmin (≈0.35) bununla uyumlu.

**M5'in örneklem dışı sonucu.** `IvFlowCheck` bu kümeye göre hiç ayarlanmadı. Diğer ölçütleri geçen 11 öneri vardı:
- 1 öneriyi reddetti ve ret doğru (`StreamCipherAdapter`): sıfır IV yerine rastgele IV üretiliyor ama dönüş değerine yazılmıyor, yani şifreli veri çözülemez.
- Hiçbir doğru öneriyi yanlışlıkla reddetmedi.
- 1 yanlışı kaçırdı (`CloudBackupArchiver`): IV uzunluğu ile algoritma uyumsuz. Bu desen M5'in üç kalıbından biri değil.

Sayılar küçük (1 doğru ret, 0 yanlış ret, 1 kaçırma). Bunlar yönü gösteriyor, bir başarı oranı değil.

**Başarısızlık desenleri** (kod okumadan, yalnızca doğrulayıcı mesajlarından):
- 5 derleme hatası `RandomNumberGenerator` API'sinin yanlış kullanımından: soyut sınıfı `new` ile örnekleme ya da statik olmayan `GetBytes(byte[])` çağrısı.
- 4 yanıt tek bir üye olarak ayrıştırılamadı (`NotAMember`). Üçü CRY002'de; bulgu bir alan, özellik ya da seçenek sınıfındaydı.
- CRY002'de hiç geçen öneri çıkmadı. Mod değişince IV yönetimi de değişmek zorunda; küçük model bunu tek üyede kuramıyor.

## Kaçırılanlar (hibrit sonrası 5 FN)
v5 artık geliştirme kümesi olduğu için ölçümden sonra kod okundu:
- `CRY003/CredentialDerivationCache.cs:8`: Base64 metin sabitinden gelen tuz, `Lazy<byte[]>` lambdasının içinde. Kural lambda gövdesindeki sabite inmiyor. Kural açığı.
- `CRY003/TenantKeyResolver.cs:14` ve `Realistic/SupplyChainManifestBroker.cs:61`: anahtar, makine adı ya da tarih ile parametreden gelen alanların özetinden kuruluyor. Tasarım parametre parçasını bilerek "bilinmeyen" sayıyor (K-38, ad tabanlı sezgiden kaçınma, K-06). Bu bir hata değil, tasarımın bilinen sınırı. Etiketleyici ise bu alanları gizli olmayan veri sayıyor.
- `CRY004/VerificationDispatcher.cs:17`: `Random` bir sarmalayıcı sınıfın içinde ve modele yalnızca sarmalayıcının gövdesi gidiyor. Kullanım yeri görünmediği için model "güvenlik dışı" dedi.
- `Realistic/PartnerApiGateway.cs:61`: cihaz yetkilendirmesindeki kullanıcı kodu. Model bunu gizli olmayan bir tanımlayıcı saydı. Benzer bir dosyada (`DevicePairingService`) doğru karar verdi; bu bir model hatası.

## Sonuç
1. Kurallar kör kümede **0.879**; kesinlik 0.976, yani tek FP var. Duyarlılığı düşüren CRY004 (0.300) ve CRY003'ün tahmin edilebilir anahtar kısmı.
2. Hibrit **0.947**, kesinlik 1.000. Kurallara göre fark anlamlı (p = 0.031). v4'teki sonuç (0.941, p = 0.016) ikinci bir bağımsız kümede tekrarlandı.
3. Düzeltme önerisi tam kör kümede: hedeflerin 0.40'ı otomatik ölçütü geçiyor, geçenlerin 9/10'u elle doğru. M5 örneklem dışında bir doğru ret yaptı ve hiçbir doğru öneriyi reddetmedi. IV uzunluğu kontrolü ve `RandomNumberGenerator` API'si için istem ya da son işlem en açık iki iyileştirme.
4. Küme ölçümden sonra `tests/CorpusV5` olarak depoya alındı (kilit yenilendi, CI kapısı `--min-f1 0.878`). Artık geliştirme kümesi; buradaki düzeltmelerin etkisi ancak yeni bir hold-out'ta kanıt sayılır (K-15).
