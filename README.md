# BT Denetim Paneli

Çok türlü (BT, ERP Check-up vb.) denetim, skorlama, aksiyon takibi ve Word/Excel/PowerPoint raporlama uygulaması.
Yerel ağda çalışır; veriler sunucudaki SQLite dosyasında kalır, dışarıya veri gönderilmez
(tek dış bağlantı: yönetici "Güncelleme" ekranını açtığında GitHub'da yeni sürüm sorgusu).

## Kurulum (son kullanıcı)
1. [Releases](../../releases/latest) sayfasından `BT-Denetim-Kurulum-X.Y.Z.exe` dosyasını indirin.
2. Sunucuda çift tıklayın, **İleri → İleri → Kur**. Port (varsayılan 8081), HTTPS ve yedek klasörü sorulur.
3. Kurulum bir Windows servisi (zamanlanmış görev, SYSTEM) ve güvenlik duvarı kuralı ekler; panel bilgisayar açılınca kendiliğinden başlar.
4. Tarayıcıdan `http://SUNUCU:8081` açın; ilk açılışta yönetici hesabı oluşturulur.

Python gerekmez. Veriler `C:\ProgramData\BT Denetim` altındadır (veritabanı, log, yedekler) ve kaldırma/güncellemede silinmez.

### Eski (betikli) kurulumdan geçiş
Kurulum sihirbazının "Eski sürümden geçiş" adımında eski `bt_denetim_v4.db` dosyasını seçin. Önce eski servisi kaldırın:
`powershell -ExecutionPolicy Bypass -File servis_kur.ps1 -Kaldir`.

### Güvenli bağlantı (HTTPS)
**Ayarlar → Güvenli bağlantı** sekmesinden açılır; adres ve port değişmez. Tarayıcı uyarısını kaldırmak için aynı ekrandan indirilen sertifika istemcilere yüklenir. Panelden yapılan seçim, kurulumdaki HTTPS seçiminden önceliklidir. Güvenli adresten girilemezse sunucuda `http://localhost:PORT` her zaman açılır.

### Güncelleme
Yönetici hesabıyla **Ayarlar → Güncelleme** ekranı yeni sürümü gösterir. **Güncelle ve yeniden başlat** düğmesi:
kurulum dosyasını GitHub'dan indirir, sha256 ile doğrular, veritabanı yedeğini alır, sessiz kurulumu başlatır ve panel yeniden açılınca sayfa yenilenir.
Sunucunun `api.github.com` ve `github.com` adreslerine HTTPS ile erişebilmesi gerekir. Erişim yoksa yeni `Setup.exe`'yi elle indirip üzerine kurun (ayarlar ve veriler korunur).

## Geliştirici: yeni sürüm yayınlama
1. `bt_denetim.py` içinde `VERSION` değerini artırın (ör. `1.1.0`), `CHANGELOG.md`'yi güncelleyin, commit/push edin.
2. `git tag v1.1.0 && git push origin v1.1.0`
3. GitHub Actions (`release.yml`) exe'yi derler, kurulum paketini üretir ve Release olarak yayınlar. Etiket ile `VERSION` aynı değilse derleme durur.
4. Müşteri sunucularında yönetici Güncelleme ekranından yeni sürümü görür.

Depo adı derleme sırasında koda otomatik işlenir (`__GITHUB_REPO__`); elle ayar gerekmez. Yerelde denemek için `BT_GITHUB_REPO=sahip/depo` ortam değişkeni kullanılabilir.

## Yerelde çalıştırma (geliştirme)
```
python bt_denetim.py --port 8081
```
Python 3.8+, ek paket gerekmez (HTTPS için isteğe bağlı `cryptography`). Testler: `python tests/smoke_test.py` ve `python tests/ozellik_test.py` (`cryptography` gerekir).

## Yerelde exe derleme (isteğe bağlı)
```
pip install pyinstaller cryptography
pyinstaller --noconfirm --onedir --console --name bt_denetim --collect-submodules cryptography bt_denetim.py
iscc /DSurum=1.0.0 installer\bt_denetim.iss
```

## Güvenlik notları
- Depo herkese açıksa kod görünür; **veritabanı, parola ve müşteri verisi asla depoya konmaz** (`.gitignore` `*.db` dosyalarını dışlar; Excel/Word/PowerPoint, sertifika ve anahtar dosyaları da dışlanır).
- Kurulum paketi imzasızdır; Windows SmartScreen/antivirüs ilk indirmede uyarı verebilir. Kurumsal dağıtımda kod imzalama sertifikası önerilir.
- Güncelleme yalnızca bu deponun Release dosyalarından, sha256 doğrulamasıyla yapılır.
