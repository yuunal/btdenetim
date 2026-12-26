#!/usr/bin/env python3
"""BT Denetim Paneli (Python 3.8+, ek paket gerekmez).
Elle çalıştırma:  python bt_denetim.py [--port 8081] [--host 0.0.0.0]
Servis olarak:    servis_kur.ps1 (Windows, yönetici olarak)
İlk açılışta tarayıcıdan yönetici hesabı oluşturulur."""
import xml.etree.ElementTree as ET
from collections.abc import Mapping
import base64, datetime, hashlib, hmac, io, json, os, re, secrets, shutil, socket, sqlite3, subprocess, sys, tempfile, threading, time, zipfile
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, quote
from xml.sax.saxutils import escape as xe
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
VERSION = "1.0.4"
GITHUB_REPO = "__GITHUB_REPO__"  # Sürüm derlemesinde (GitHub Actions) gerçek "sahip/depo" ile değiştirilir; geliştirmede BT_GITHUB_REPO ortam değişkeni kullanılabilir.
FROZEN = bool(getattr(sys, "frozen", False))
def _veri_klasoru():
    if "--veri" in sys.argv and sys.argv.index("--veri") + 1 < len(sys.argv): return sys.argv[sys.argv.index("--veri") + 1]
    if os.environ.get("BT_VERI"): return os.environ["BT_VERI"]
    if FROZEN: return os.path.join(os.environ.get("ProgramData", os.path.dirname(sys.executable)), "BT Denetim")
    return os.path.dirname(os.path.abspath(__file__))
os.makedirs(_veri_klasoru(), exist_ok=True)
DB = os.path.join(_veri_klasoru(), "bt_denetim_v4.db")
PORT = int(os.environ.get("BT_PORT", "8081"))
SORULAR = json.loads(r'''[{"kod": "A1.01", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Güncel, onaylı ve versiyon kontrollü L2/L3 ağ topoloji şeması mevcut mu? Son güncelleme tarihi nedir?", "onem": "Kritik", "kw": 5}, {"kod": "A1.02", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Ofis, sunucu, üretim (OT), kamera/VoIP, yönetim ve misafir ağları mantıksal olarak ayrılmış (VLAN/segment) ve firewall ile kontrol ediliyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "A1.03", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "IP adresleme planı ve VLAN envanteri dokümante edilmiş, merkezi IPAM aracı ile yönetiliyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A1.04", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Core/distribution/access katmanlarında yedeklilik (çift core, LACP, STP/RSTP/HA) tasarlanmış ve test edilmiş mi?", "onem": "Önemli", "kw": 5}, {"kod": "A1.05", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Switch, router ve kablosuz erişim noktası envanteri (model, firmware, EoL/EoS, garanti) güncel ve merkezi tutuluyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A1.06", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Ağ cihazı yönetim arayüzleri ayrı yönetim ağında (OOB) ve merkezi kimlik (TACACS+/RADIUS) + MFA ile korunuyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "A1.07", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Ağ cihazı konfigürasyon yedekleri otomatik alınıyor, değişiklikler izleniyor ve geri dönüş prosedürü tanımlı mı?", "onem": "Önemli", "kw": 5}, {"kod": "A1.08", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Kablolu altyapı (kablo kategorisi, patch panel etiketleme, dolap kilidi, topraklama) standartlara uygun ve düzenli mi?", "onem": "Önemli", "kw": 5}, {"kod": "A1.09", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Wi-Fi mimarisi (controller/AP sayısı, kanal planı, WPA3-Enterprise veya WPA2-Enterprise) tasarlanmış, test edilmiş ve misafir ağı ayrı mı?", "onem": "Önemli", "kw": 5}, {"kod": "A1.10", "g": "A", "konu": "A1 · Ağ Mimarisi ve Segmentasyon", "metin": "Ağ izleme (bant genişliği, port hatası, cihaz durumu, uplink doygunluğu) merkezi araçla yapılıyor ve alarm üretiliyor mu?", "onem": "Normal", "kw": 5}, {"kod": "A2.01", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Tüm fiziksel, sanal ve bulut sunucuların envanteri (rol, OS, sahip, kritiklik, IP, lokasyon) güncel ve merkezi mi?", "onem": "Kritik", "kw": 5}, {"kod": "A2.02", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Desteği bitmiş (EoL) işletim sistemi veya sunucu donanımı var mı? Varsa risk kabulü, telafi kontrolü ve geçiş planı mevcut mu?", "onem": "Kritik", "kw": 5}, {"kod": "A2.03", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Sunucu odası/veri merkezi: erişim kontrolü, klima, yangın söndürme, UPS/jeneratör, sıcaklık-nem izleme yeterli ve kayıtlı mı?", "onem": "Önemli", "kw": 5}, {"kod": "A2.04", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Sanallaştırma platformu (VMware/Hyper-V/Proxmox vb.) sürümü üretici desteğinde, küme HA/failover kapasitesi (N+1) test edilmiş mi?", "onem": "Kritik", "kw": 5}, {"kod": "A2.05", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Depolama mimarisi (SAN/NAS/HCI, RAID, replikasyon) yedekli, performansı izleniyor ve kapasite planı var mı?", "onem": "Önemli", "kw": 5}, {"kod": "A2.06", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Hypervisor ve kritik sunucu yönetim arayüzleri ayrı ağda, MFA ile korunuyor ve hardening standartları (CIS) uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A2.07", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "VM envanteri, sahiplik, yaşam döngüsü yönetimi ve kullanılmayan VM temizliği düzenli yapılıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A2.08", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Sunucu ve hypervisor yedekleri alınıyor, geri yükleme testleri düzenli yapılıyor ve sonuçlar kayıtlı mı?", "onem": "Kritik", "kw": 5}, {"kod": "A2.09", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Kapasite izleme (CPU, RAM, disk, IOPS) yapılıyor, aşırı taahhüt (overcommit) ve darboğazlar periyodik inceleniyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A2.10", "g": "A", "konu": "A2 · Sunucu, Sanallaştırma ve Depolama", "metin": "Bulut (Azure/AWS/M365) abonelik envanteri, sahip, maliyet takibi ve güvenlik yapılandırma kontrolü (CSPM) mevcut mu?", "onem": "Önemli", "kw": 5}, {"kod": "A3.01", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Tüm uç cihazların (PC, laptop, mobil, tablet, yazıcı, el terminali, kiosk) merkezi ve güncel envanteri var mı?", "onem": "Kritik", "kw": 4}, {"kod": "A3.02", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Envanter otomatik keşif araçlarıyla (Intune/SCCM/Lansweeper vb.) toplanıyor ve sapmalar alarm üretiyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A3.03", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Cihaz zimmet, iade, kayıp/çalıntı ve imha (disk wipe + tutanak) süreçleri yazılı ve uygulanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A3.04", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Cihaz yaş dağılımı ve yenileme planı var mı; Windows 11 uyumsuz cihaz oranı biliniyor ve yönetiliyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A3.05", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Standart imaj/kurulum (Autopilot, MDT, golden image) ile cihaz hazırlama ve hardening uygulanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A3.06", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Yazıcı ve çok fonksiyonlu cihazlar yönetiliyor mu (güvenli baskı, firmware, varsayılan parola değişikliği, ağ ayrımı)?", "onem": "Önemli", "kw": 4}, {"kod": "A3.07", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "El terminali ve kiosk cihazlarında işletim sistemi kilitleme (kiosk mode), güncelleme ve uzaktan yönetim var mı?", "onem": "Önemli", "kw": 4}, {"kod": "A3.08", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "BYOD (kişisel cihaz) politikası, kayıt süreci ve koşullu erişim kuralları tanımlı ve uygulanıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "A3.09", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Mobil cihaz yönetimi (MDM/UEM – Intune vb.) kurumsal cihazlar için aktif, şifreleme ve uzaktan silme çalışıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A3.10", "g": "A", "konu": "A3 · Uç Nokta ve Cihaz Yönetimi", "metin": "Cihaz imha ve veri silme süreci (NIST 800-88 veya eşdeğer) uygulanıyor, tutanak tutuluyor mu?", "onem": "Normal", "kw": 4}, {"kod": "A4.01", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "İnternet hatları (operatör, tür, hız, SLA, sabit IP) dokümante, yedekli (en az iki operatör) ve failover test edilmiş mi?", "onem": "Kritik", "kw": 5}, {"kod": "A4.02", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Bant genişliği kullanımı izleniyor, tepe kullanım ve kapasite yeterliliği değerlendiriliyor, QoS (VoIP/ERP) tanımlı mı?", "onem": "Önemli", "kw": 5}, {"kod": "A4.03", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Tüm uzak lokasyonların (fabrika, şube, depo) bağlantı şeması, site-to-site VPN/SD-WAN ve tünel listesi güncel mi?", "onem": "Kritik", "kw": 5}, {"kod": "A4.04", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Site-to-site bağlantılar güçlü şifreleme, yedekli hat ve izleme ile çalışıyor; kesinti alarmı üretiliyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "A4.05", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "OT/IoT varlıkları (PLC, SCADA, HMI, sensör, tartı, RFID) envanteri ve ağ haritası mevcut mu?", "onem": "Kritik", "kw": 5}, {"kod": "A4.06", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "IT ve OT ağları fiziksel/mantıksal olarak ayrılmış, kontrollü geçiş (DMZ/firewall) ile mi bağlanıyor?", "onem": "Kritik", "kw": 5}, {"kod": "A4.07", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Üretici/tedarikçi uzaktan bakım erişimleri kontrollü (onaylı, zaman kısıtlı, MFA, kayıtlı) mi?", "onem": "Kritik", "kw": 5}, {"kod": "A4.08", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Eski işletim sistemli endüstriyel bilgisayarlar için telafi edici kontrol (izolasyon, whitelist, network segmentation) var mı?", "onem": "Önemli", "kw": 5}, {"kod": "A4.09", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "PLC/HMI/SCADA program ve konfigürasyon yedekleri alınıyor, geri yükleme prosedürü biliniyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "A4.10", "g": "A", "konu": "A4 · İnternet, Uzak Bağlantı ve OT/IoT", "metin": "Kamera ve VoIP sistemleri ayrı VLAN’da, varsayılan parolasız, internete kapalı ve firmware güncelleme süreci var mı?", "onem": "Kritik", "kw": 5}, {"kod": "A5.01", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "İşletim sistemi sürümleri üretici desteğinde mi? Windows 10/Server 2012 vb. destek sonu takibi ve geçiş planı var mı?", "onem": "Kritik", "kw": 4}, {"kod": "A5.02", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Windows/Linux sürüm ve dağılım envanteri çıkarılmış, standartlaştırma hedefi ve uyumluluk testi süreci tanımlı mı?", "onem": "Önemli", "kw": 4}, {"kod": "A5.03", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Yazılım kurulum kontrolü (onaylı liste, yerel admin kısıtı, uygulama whitelist) uygulanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A5.04", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Veritabanı sistemleri (SQL Server, Oracle, PostgreSQL vb.) sürüm, destek durumu ve güvenlik yamaları ile envanterli mi?", "onem": "Kritik", "kw": 4}, {"kod": "A5.05", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Veritabanı yedekleme (full/diff/log) ve geri yükleme testleri düzenli yapılıyor, HA/DR kopyası tanımlı mı?", "onem": "Kritik", "kw": 4}, {"kod": "A5.06", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Veritabanı yönetici hesapları sınırlı, parolaları güçlü, ayrıcalıklı erişim kayıtlı ve şifreleme (TDE) uygulanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "A5.07", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Yazılım lisans envanteri (ürün, adet, tür, sözleşme, bitiş) merkezi, güncel ve kullanım-entitlement karşılaştırması yapılıyor mu?", "onem": "Kritik", "kw": 4}, {"kod": "A5.08", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Microsoft, ERP, CAD/CAM, EDR, yedekleme ve sanallaştırma lisansları belgeli, yenileme takvimi ve sorumlusu belli mi?", "onem": "Önemli", "kw": 4}, {"kod": "A5.09", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Kullanılmayan lisans/abonelik optimizasyonu ve üretici denetimi (audit) için hazırlık dosyası var mı?", "onem": "Önemli", "kw": 4}, {"kod": "A5.10", "g": "A", "konu": "A5 · Yazılım, Veritabanı ve Lisans Yönetimi", "metin": "Açık kaynak yazılımların kullanımı, lisans koşulları, güvenlik takibi ve eski bileşen (Java/.NET) bağımlılıkları yönetiliyor mu?", "onem": "Normal", "kw": 4}, {"kod": "B1.01", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Firewall cihazları üretici desteğinde, firmware güncel, yüksek erişilebilirlik (HA) yapılandırılmış ve yönetim ayrı arayüzde mi?", "onem": "Kritik", "kw": 5}, {"kod": "B1.02", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Kural seti en az yetki ilkesine uygun mu; any-any, kullanılmayan, süresi dolmuş ve açıklamasız kural yok mu?", "onem": "Kritik", "kw": 5}, {"kod": "B1.03", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Kural gözden geçirme periyodik (en az yılda iki) yapılıyor, değişiklikler onay sürecine bağlı ve loglanıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B1.04", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "IPS/IDS, anti-malware, URL filtreleme, uygulama kontrolü profilleri aktif, imzaları güncel ve tehdit beslemeleri kullanılıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B1.05", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Gelen (inbound) NAT/yayınlama kuralları envanterli, gerekçeli ve internete açık servisler düzenli taranıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B1.06", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "SSL/TLS inspection politikası tanımlı, hukuki/gizlilik sınırları gözetilerek uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B1.07", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Coğrafi engelleme, kötü IP listeleri ve tehdit istihbaratı beslemeleri aktif mi?", "onem": "Önemli", "kw": 5}, {"kod": "B1.08", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Firewall yönetimi MFA, rol bazlı yetki ve yönetici log kaydıyla yapılıyor; konfigürasyon yedeği ve rollback prosedürü var mı?", "onem": "Önemli", "kw": 5}, {"kod": "B1.09", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Firewall logları merkezi toplanıyor (SIEM), analiz ediliyor ve anormallikler alarm üretiyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B1.10", "g": "B", "konu": "B1 · Ağ Güvenliği ve Savunma", "metin": "Bölge (zone) bazlı politika (ofis, sunucu, OT, misafir, DMZ) tutarlı uygulanıyor mu?", "onem": "Normal", "kw": 5}, {"kod": "B2.01", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Active Directory mimarisi (forest/domain, DC sayısı, site, FSMO) dokümante, sağlıklı (dcdiag) ve en az 2 DC yedekli mi?", "onem": "Kritik", "kw": 5}, {"kod": "B2.02", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "DC’ler desteklenen OS’te, yamalı; eski protokoller (NTLMv1, SMBv1, imzasız LDAP) kapatılmış mı?", "onem": "Kritik", "kw": 5}, {"kod": "B2.03", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "MFA yöneticiler, uzaktan erişim, e-posta ve kritik uygulamalar için zorunlu ve kapsama oranı ölçülüyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B2.04", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Parola politikası (uzunluk, karmaşıklık, yasaklı listeler, kilitleme) güncel en iyi uygulamalara uygun mu?", "onem": "Kritik", "kw": 5}, {"kod": "B2.05", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Ayrıcalıklı hesaplar için ayrı yönetici hesapları, PIM/JIT veya eşdeğer PAM kontrolü var mı?", "onem": "Kritik", "kw": 5}, {"kod": "B2.06", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Dosya sunucusu/SharePoint/Teams paylaşım yetkileri en az yetki ilkesine göre; Everyone/Authenticated Users izni yok mu?", "onem": "Kritik", "kw": 5}, {"kod": "B2.07", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "İşten çıkan veya görev değiştiren kullanıcıların yetkileri zamanında (≤24-48 saat) kaldırılıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B2.08", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Periyodik erişim gözden geçirme (access review) ve rol bazlı yetki matrisleri (RBAC/SoD) ERP ve kritik uygulamalar için tanımlı mı?", "onem": "Önemli", "kw": 5}, {"kod": "B2.09", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "SSO kapsamı (M365, ERP, SaaS), federasyon (SAML/OIDC) ve Conditional Access politikaları uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B2.10", "g": "B", "konu": "B2 · Kimlik, Erişim ve Yetkilendirme", "metin": "Servis hesapları envanterli, parolaları güçlü/yönetilen (gMSA/vault) ve eski (legacy) kimlik doğrulama kapatılmış mı?", "onem": "Önemli", "kw": 5}, {"kod": "B3.01", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Tüm uç noktalarda EDR/antivirüs çözümü aktif, imzaları güncel, merkezi yönetiliyor ve kapsama oranı ≥95% mi?", "onem": "Kritik", "kw": 5}, {"kod": "B3.02", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "SPF, DKIM ve DMARC (en az quarantine, tercihen reject) yapılandırılmış ve politika yayınlanmış mı?", "onem": "Kritik", "kw": 5}, {"kod": "B3.03", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Gelişmiş e-posta güvenliği (anti-phishing, sandbox, link/ek tarama, URL rewrite) aktif mi?", "onem": "Kritik", "kw": 5}, {"kod": "B3.04", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Posta kutuları MFA ile korunuyor, eski kimlik doğrulama kapalı, şüpheli oturumlar izleniyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B3.05", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Harici e-posta uyarı etiketi, otomatik dış yönlendirme engeli ve oltalama bildirme düğmesi yaygın mı?", "onem": "Önemli", "kw": 5}, {"kod": "B3.06", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "DLP (veri sızıntısı önleme) politikaları tanımlı; hassas veri (KVKK, reçete, finans) sınıflandırılıyor ve dışarı çıkışı kontrol ediliyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B3.07", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Harici paylaşım (OneDrive/SharePoint) kısıtlı, izleniyor; yapay zekâ araçlarına kurumsal veri girişi için politika var mı?", "onem": "Önemli", "kw": 5}, {"kod": "B3.08", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Cihaz şifreleme (BitLocker/FileVault), ekran kilidi ve kayıp cihaz uzaktan silme prosedürü uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B3.09", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Oltalama simülasyonu düzenli yapılıyor, sonuçlar raporlanıyor ve eğitimle destekleniyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B3.10", "g": "B", "konu": "B3 · Uç Nokta, E-posta ve Veri Koruması", "metin": "Ayrılan personelin veri çıkışı (offboarding) ve cihaz iadesi kontrol ediliyor mu?", "onem": "Normal", "kw": 5}, {"kod": "B4.01", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Yama yönetimi süreci ve sorumluları yazılı; kritik yama SLA’sı (ör. 14 gün) tanımlı ve ölçülüyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B4.02", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "İşletim sistemi ve üçüncü taraf uygulama yama uyum oranı ölçülüyor, raporlanıyor ve kritik açıklar zamanında kapatılıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B4.03", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Zafiyet taraması (internal + external) periyodik yapılıyor, sonuçlar risk öncelikli kapatılıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B4.04", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Ağ cihazı, firewall, firmware (BIOS, switch, AP) güncellemeleri planlı ve bakım penceresinde uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B4.05", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Yama uygulanamayan sistemler için istisna kaydı, risk kabulü ve telafi edici kontrol var mı?", "onem": "Önemli", "kw": 5}, {"kod": "B4.06", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Merkezi log toplama (SIEM veya eşdeğer) ve 5651 sayılı kanun uyumlu log saklama (en az 1 yıl, tercihen 2 yıl) sağlanıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B4.07", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Güvenlik olayları için tanımlı olay müdahale planı (IRP), ekip, iletişim listesi ve tatbikat (son 12 ay) var mı?", "onem": "Kritik", "kw": 5}, {"kod": "B4.08", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Anormal davranış, başarısız oturum, yetkisiz erişim denemeleri izleniyor ve alarm üretiliyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B4.09", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "NAC (Network Access Control) veya eşdeğer cihaz uyumluluk kontrolü (güncel, EDR’li) uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "B4.10", "g": "B", "konu": "B4 · İzleme, Yama ve Olay Yönetimi", "metin": "Acil (zero-day) yama prosedürü ve kritik zafiyet için hızlı müdahale süreci tanımlı mı?", "onem": "Normal", "kw": 5}, {"kod": "B5.01", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Yedekleme politikası (ne, ne sıklıkla, ne kadar saklanır, RPO/RTO) yazılı ve kritik sistemlerin tamamını kapsıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "B5.02", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "3-2-1 kuralı uygulanıyor; en az bir kopya ofis dışı ve değiştirilemez (immutable) veya air-gap mı?", "onem": "Kritik", "kw": 5}, {"kod": "B5.03", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Yedek altyapısı domain’den bağımsız, ayrı kimlik bilgileri ve MFA ile korunuyor mu (fidye yazılımı dayanıklılığı)?", "onem": "Kritik", "kw": 5}, {"kod": "B5.04", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Geri yükleme testleri düzenli (en az yılda 2) yapılıyor, süre ve sonuçlar kayıtlı mı?", "onem": "Kritik", "kw": 5}, {"kod": "B5.05", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "ERP/veritabanı, AD, dosya, e-posta, SaaS, ağ konfigürasyonu ve OT yedekleri kapsamda mı?", "onem": "Önemli", "kw": 5}, {"kod": "B5.06", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "İş etki analizi (BIA) yapılmış, kritik süreç/sistem sırası ve RTO/RPO hedefleri belirlenmiş mi?", "onem": "Kritik", "kw": 5}, {"kod": "B5.07", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Felaket kurtarma (DR) planı yazılı, güncel, onaylı ve alternatif lokasyon/bulut DR ortamı veya replikasyon var mı?", "onem": "Kritik", "kw": 5}, {"kod": "B5.08", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "DR tatbikatı (tam veya masa başı) son 12 ayda yapıldı mı, bulgular kapatıldı mı?", "onem": "Kritik", "kw": 5}, {"kod": "B5.09", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Kriz yönetim ekibi, roller, iletişim listesi (iç/dış) ve fidye yazılımı senaryosuna özel kurtarma planı tanımlı mı?", "onem": "Önemli", "kw": 5}, {"kod": "B5.10", "g": "B", "konu": "B5 · Yedekleme, Felaket Kurtarma ve Süreklilik", "metin": "Sistem kesintisinde manuel/alternatif iş süreçleri (downtime prosedürü) ve kritik tedarikçi kesinti senaryoları planlanmış mı?", "onem": "Önemli", "kw": 5}, {"kod": "C1.01", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "ERP ürünü ve sürümü üretici/iş ortağı desteğinde mi; yükseltme yol haritası ve destek bitiş tarihi biliniyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "C1.02", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Kullanılan modüller (finans, satın alma, stok, üretim, satış, İK, kalite, bakım) ve kullanım derinliği belgeli mi?", "onem": "Kritik", "kw": 5}, {"kod": "C1.03", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Rol/yetki matrisi, görevler ayrılığı (SoD) ve onay akışları tanımlı, denetleniyor ve periyodik gözden geçiriliyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "C1.04", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Temel süreçler (sipariş-teslimat, satın alma-ödeme, üretim-maliyet, stok) uçtan uca ERP’de mi yürüyor?", "onem": "Kritik", "kw": 5}, {"kod": "C1.05", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Lisanslı ancak kullanılmayan modüller ve paralel (Excel/e-posta) süreçler tespit edilmiş, sadeleştirme planı var mı?", "onem": "Önemli", "kw": 5}, {"kod": "C1.06", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Özelleştirme/geliştirme listesi ve dokümantasyonu var mı; yükseltmeyi engelleyen geliştirmeler yönetiliyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "C1.07", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Teknik mimari (uygulama, web, veritabanı sunucuları, yedeklilik, performans) dokümante ve güncel mi?", "onem": "Önemli", "kw": 5}, {"kod": "C1.08", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Test / kalite / canlı ortam ayrımı ve değişiklik/yayın yönetimi (change management) uygulanıyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "C1.09", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "Denetim izi (audit trail) ve değişiklik logları açık, saklanıyor ve erişilebilir mi?", "onem": "Önemli", "kw": 5}, {"kod": "C1.10", "g": "C", "konu": "C1 · ERP Sistemi ve Teknik Altyapı", "metin": "ERP yedekleme ve DR (RTO/RPO) senaryosu test edilmiş; tedarikçi/danışman SLA ve güvenlik yükümlülükleri denetleniyor mu?", "onem": "Önemli", "kw": 5}, {"kod": "C2.01", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "ERP ve uygulama veritabanlarının mimarisi (sunucu, HA, depolama) dokümante, yedekleme/geri yükleme test edilmiş mi?", "onem": "Kritik", "kw": 5}, {"kod": "C2.02", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Ana veri (müşteri, tedarikçi, malzeme, BOM) kalitesi ve tekilliği ölçülüyor, veri sözlüğü ve sahibi atanmış mı?", "onem": "Kritik", "kw": 5}, {"kod": "C2.03", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Sistemler arası entegrasyon haritası (kaynak-hedef, yöntem, sıklık, sahip) güncel mi?", "onem": "Kritik", "kw": 5}, {"kod": "C2.04", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "API anahtarları, servis hesapları ve bağlantı bilgileri güvenli saklanıyor, rotasyon yapılıyor mu?", "onem": "Kritik", "kw": 5}, {"kod": "C2.05", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Entegrasyon hata izleme, kuyruk/yeniden deneme ve alarm mekanizması var mı; aktarım şifreli ve yetkilendirmeli mi?", "onem": "Önemli", "kw": 5}, {"kod": "C2.06", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "e-Fatura, e-Arşiv, e-İrsaliye, e-Defter uygulamaları çalışıyor ve ERP ile entegre mi?", "onem": "Kritik", "kw": 5}, {"kod": "C2.07", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Mali mühür / e-imza yönetimi, süre takibi, yetkili kişi yedeği ve entegratör sözleşmesi/SLA tanımlı mı?", "onem": "Kritik", "kw": 5}, {"kod": "C2.08", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "e-Fatura/e-Defter hata ve red durumları izleniyor, ERP ile mutabakat otomatik veya düzenli mi?", "onem": "Önemli", "kw": 5}, {"kod": "C2.09", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Dokümante edilmemiş betik/RPA/tek kişiye bağlı entegrasyon yönetiliyor ve azaltma planı var mı?", "onem": "Önemli", "kw": 5}, {"kod": "C2.10", "g": "C", "konu": "C2 · Veri Yönetimi, Entegrasyonlar ve e-Devlet", "metin": "Manuel veri aktarım adımları ölçülmüş, azaltma planı ve entegrasyon değişiklik/test süreci tanımlı mı?", "onem": "Normal", "kw": 5}, {"kod": "C3.01", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "ERP dışı tüm uygulamaların (CRM, MES, WMS, LIMS, bakım, EBYS, İK/bordro, e-ticaret, bayi portalı) envanteri var mı?", "onem": "Kritik", "kw": 3}, {"kod": "C3.02", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Her uygulama için iş sahibi, teknik sahip, kritiklik, kullanıcı sayısı, barındırma ve sözleşme bilgisi tutuluyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C3.03", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Yazılım tedarikçilerinin destek/sürüm/SLA durumları takip ediliyor, güvenlik/gizlilik yükümlülükleri denetleniyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C3.04", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Çakışan, az kullanılan veya gereksiz uygulamalar için sadeleştirme (rationalization) planı var mı?", "onem": "Önemli", "kw": 3}, {"kod": "C3.05", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "SaaS ve gölge BT (shadow IT) uygulamaları tespit edilmiş, onay süreci ve risk değerlendirmesi yapılıyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C3.06", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Uygulamaların yedekleme, erişim yönetimi ve veri sınıflandırması kurumsal standartlara uygun mu?", "onem": "Önemli", "kw": 3}, {"kod": "C3.07", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Yeni yazılım seçimi için kriter/süreç (güvenlik, entegrasyon, TCO, KVKK) tanımlı ve uygulanıyor mu?", "onem": "Normal", "kw": 3}, {"kod": "C3.08", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Bulut/SaaS yönetici hesapları MFA ve en az yetki ile korunuyor, güvenlik yapılandırması düzenli kontrol ediliyor mu?", "onem": "Kritik", "kw": 3}, {"kod": "C3.09", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Üçüncü taraf erişimleri (tedarikçi, danışman) zaman sınırlı, kayıtlı ve en az yetki ile yönetiliyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C3.10", "g": "C", "konu": "C3 · Diğer İş Uygulamaları ve SaaS", "metin": "Uygulama performans/yanıt süresi sorunları ölçülüyor ve iyileştirme aksiyonları takip ediliyor mu?", "onem": "Normal", "kw": 3}, {"kod": "C4.01", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Yönetim ve operasyon raporlarının envanteri (rapor, sahip, kaynak, sıklık, kullanıcı) var mı?", "onem": "Önemli", "kw": 3}, {"kod": "C4.02", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Standart raporlar ERP/BI içinde mi; Excel’e dışa aktarıp elle işlenen kritik raporlar azaltılmış mı?", "onem": "Önemli", "kw": 3}, {"kod": "C4.03", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "KPI tanımları (formül, kaynak, sahip) tek ve tutarlı mı; farklı raporlarda aynı rakam farklı çıkıyor mu?", "onem": "Kritik", "kw": 3}, {"kod": "C4.04", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Rapor erişim yetkileri (finans, İK, üretim) kontrol altında ve en az yetki ilkesine uygun mu?", "onem": "Önemli", "kw": 3}, {"kod": "C4.05", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "BI platformu (Power BI, Qlik, Tableau vb.) kurumsal olarak yönetiliyor, lisans ve çalışma alanı güvenliği var mı?", "onem": "Önemli", "kw": 3}, {"kod": "C4.06", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Veri ambarı / veri gölü veya merkezi veri katmanı ve ETL süreçleri tanımlı, izleniyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C4.07", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Yönetim panoları (satış, üretim, stok, finans, OEE) günlük veya gerçek zamanlı güncelleniyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C4.08", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "BI veri kalitesi, kaynak doğrulama ve veri sahipliği yönetişimi uygulanıyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "C4.09", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Self-servis BI ve gelişmiş analitik/AI kullanımı yaygınlaşmış, fayda ölçümü yapılıyor mu?", "onem": "Normal", "kw": 3}, {"kod": "C4.10", "g": "C", "konu": "C4 · Raporlama, BI ve Analitik", "metin": "Yasal/denetim raporları (mali tablolar, stok, maliyet) zamanında ve sistemden üretilebiliyor mu?", "onem": "Normal", "kw": 3}, {"kod": "C5.01", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "ERP ve kritik uygulamalarda değişiklik talebi, onay, test ve yayın süreci (change management) yazılı ve uygulanıyor mu?", "onem": "Kritik", "kw": 4}, {"kod": "C5.02", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Test / UAT ortamı canlı veriyle maskelenmeden kullanılmıyor; test verisi yönetimi var mı?", "onem": "Önemli", "kw": 4}, {"kod": "C5.03", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Regresyon testi ve kritik süreç test senaryoları güncel, değişiklik sonrası çalıştırılıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "C5.04", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "ERP tedarikçisi, iş ortağı ve dış geliştiricilerin erişim yetkileri, SLA ve güvenlik yükümlülükleri düzenli denetleniyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "C5.05", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Destek süreci (ticket, öncelik, SLA, bilgilendirme) tanımlı, ölçülüyor ve kullanıcı memnuniyeti takip ediliyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "C5.06", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Kritik kişi bağımlılığı (tek kişi bilgisi) tespit edilmiş, dokümantasyon ve yedekleme planı var mı?", "onem": "Önemli", "kw": 4}, {"kod": "C5.07", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Kullanıcı eğitim planı, rol bazlı eğitim materyali ve yeni kullanıcı oryantasyonu uygulanıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "C5.08", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Sürüm yükseltme / büyük değişiklik öncesi iş etki analizi ve geri dönüş planı hazırlanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "C5.09", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Performans sorunları (yanıt süresi, kilitlenme) ölçülüyor, kök neden analizi yapılıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "C5.10", "g": "C", "konu": "C5 · Değişiklik Yönetimi, Test ve Destek", "metin": "Sürekli iyileştirme (sürekli kaizen) için kullanıcı geri bildirimi toplanıyor ve aksiyon planına bağlanıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D1.01", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Yazılı bir dijital dönüşüm vizyonu ve stratejisi var mı; iş stratejisiyle net ilişkili mi?", "onem": "Kritik", "kw": 4}, {"kod": "D1.02", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Üst yönetim sahipliği (sponsor) ve dijital dönüşümün düzenli yönetim gündeminde ele alınması var mı?", "onem": "Kritik", "kw": 4}, {"kod": "D1.03", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dijital hedefler ölçülebilir (KPI) ve yıllık iş planı / bütçe ile bağlantılı mı?", "onem": "Önemli", "kw": 4}, {"kod": "D1.04", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dijital girişimler için ayrılmış bütçe, önceliklendirme kriterleri ve yatırım karar süreci tanımlı mı?", "onem": "Önemli", "kw": 4}, {"kod": "D1.05", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dijital kurul / komite ve net karar mekanizması tanımlı, toplantı tutanakları tutuluyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D1.06", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Pilot / inovasyon denemeleri için süreç, alan ve başarısızlık toleransı (fail-fast) var mı?", "onem": "Önemli", "kw": 4}, {"kod": "D1.07", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Pazar, rekabet ve teknoloji izleme (dijital eğilimler, rakip uygulamaları) düzenli yapılıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D1.08", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dijital dönüşüm riskleri (siber, operasyonel, insan) risk yönetim sürecine entegre edilmiş mi?", "onem": "Önemli", "kw": 4}, {"kod": "D1.09", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dış danışman / iş ortağı seçiminde güvenlik, referans ve TCO kriterleri uygulanıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D1.10", "g": "D", "konu": "D1 · Strateji, Liderlik ve Yönetişim", "metin": "Dijital dönüşüm sonuçları (değer yaratımı) periyodik ölçülüyor ve yönetimle paylaşılıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D2.01", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Kritik iş süreçleri haritalanmış, sahipli, standart ve güncel mi?", "onem": "Kritik", "kw": 4}, {"kod": "D2.02", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Süreçlerin otomasyon düzeyi (iş akışı, RPA, entegrasyon) ölçülüyor ve hedefleniyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D2.03", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Uçtan uca süreçler (sipariş-teslimat, satın alma-ödeme, üretim) sistemde kesintisiz ve görünür mü?", "onem": "Önemli", "kw": 4}, {"kod": "D2.04", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Kâğıtsız çalışma (EBYS, e-imza, dijital onay) yaygınlığı yüksek ve ölçülüyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D2.05", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Süreç performansı (çevrim süresi, hata oranı, yeniden iş) KPI’larla izleniyor ve iyileştirme yapılıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D2.06", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Müşteri / tedarikçi dijital kanalları (portal, e-ticaret, EDI, API) mevcut ve kullanılıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D2.07", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Akıllı üretim / OT veri entegrasyonu (MES, OEE, izlenebilirlik, kalite 4.0) hangi düzeyde?", "onem": "Normal", "kw": 4}, {"kod": "D2.08", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "RPA / düşük kodlu otomasyon için yönetim modeli, güvenlik ve bakım süreci tanımlı mı?", "onem": "Önemli", "kw": 4}, {"kod": "D2.09", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Süreç istisnaları ve manuel müdahaleler ölçülüyor, kök neden analizi yapılıyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D2.10", "g": "D", "konu": "D2 · Süreç Mükemmelliği ve Otomasyon", "metin": "Süreç iyileştirme (Lean / Six Sigma / sürekli iyileştirme) kültürü ve araçları yaygın mı?", "onem": "Normal", "kw": 4}, {"kod": "D3.01", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Çalışanların dijital yetkinlikleri ölçülüyor, rol bazlı eğitim planı ve bütçe var mı?", "onem": "Önemli", "kw": 3}, {"kod": "D3.02", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Değişim yönetimi (iletişim, eğitim, benimseme takibi, direnç yönetimi) projelerde sistematik uygulanıyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D3.03", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Dijital dönüşüm sahibi ve iş birimi şampiyonları (change champion) atanmış ve aktif mi?", "onem": "Önemli", "kw": 3}, {"kod": "D3.04", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "BT ekibi yetkinlik matrisi, kritik kişi bağımlılığı ve yedekleme / çapraz eğitim planı var mı?", "onem": "Önemli", "kw": 3}, {"kod": "D3.05", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "İş birliği araçları (Teams, SharePoint vb.) ve uzaktan / hibrit çalışma yetkinliği yaygın mı?", "onem": "Normal", "kw": 3}, {"kod": "D3.06", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Dijital araç benimseme (aktif kullanıcı oranı, feature adoption) ölçülüyor mu?", "onem": "Normal", "kw": 3}, {"kod": "D3.07", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Kurum kültürü veriyle karar vermeyi teşvik ediyor mu; sezgiye dayalı karar oranı azalıyor mu?", "onem": "Normal", "kw": 3}, {"kod": "D3.08", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Siber güvenlik farkındalık eğitimi düzenli, ölçülebilir ve oltalama simülasyonu ile destekleniyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D3.09", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Yeni nesil yetenek (dijital native) çekme / tutma stratejisi ve kariyer yolu tanımlı mı?", "onem": "Normal", "kw": 3}, {"kod": "D3.10", "g": "D", "konu": "D3 · İnsan, Kültür ve Yetkinlik", "metin": "Çalışan geri bildirimi (dijital araçlar, süreçler) düzenli toplanıyor ve aksiyona dönüştürülüyor mu?", "onem": "Normal", "kw": 3}, {"kod": "D4.01", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Veri sahibi / sorumlusu atanmış, veri politikası, sınıflandırma ve sözlüğü mevcut mu?", "onem": "Kritik", "kw": 4}, {"kod": "D4.02", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Ana veri (müşteri, tedarikçi, malzeme) kalitesi ölçülüyor, yönetiliyor ve tek doğru kaynak (SSOT) var mı?", "onem": "Kritik", "kw": 4}, {"kod": "D4.03", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Ortak KPI tanımları ve veri sözlüğü tutarlı; farklı sistemlerde aynı metrik farklı sonuç üretmiyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D4.04", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Veri mimarisi (ambar / göl, ETL / ELT) ve veri entegrasyonu olgun, dokümante mi?", "onem": "Önemli", "kw": 4}, {"kod": "D4.05", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Self-servis BI ve gelişmiş analitik / AI kullanımı yaygınlaşmış, yönetişim altında mı?", "onem": "Önemli", "kw": 4}, {"kod": "D4.06", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Veri güvenliği, KVKK uyumu, sınıflandırma ve erişim kontrolü uygulanıyor mu?", "onem": "Kritik", "kw": 4}, {"kod": "D4.07", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Yapay zekâ politikası, kullanım senaryoları ve harici LLM araçlarına kritik veri girişini engelleyen kontroller var mı?", "onem": "Önemli", "kw": 4}, {"kod": "D4.08", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Verinin iş kararlarındaki etkisi (fayda, karar kalitesi) ölçülüyor mu?", "onem": "Normal", "kw": 4}, {"kod": "D4.09", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Veri kalitesi metrikleri (tamlık, doğruluk, tutarlılık, zamanlılık) düzenli raporlanıyor mu?", "onem": "Önemli", "kw": 4}, {"kod": "D4.10", "g": "D", "konu": "D4 · Veri Yönetişimi ve Analitik Olgunluk", "metin": "Veri yaşam döngüsü (oluşturma, saklama, arşiv, imha) politikası ve uygulaması var mı?", "onem": "Normal", "kw": 4}, {"kod": "D5.01", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Dijital inovasyon için ayrılmış zaman, bütçe veya inovasyon laboratuvarı / pilot alanı var mı?", "onem": "Önemli", "kw": 3}, {"kod": "D5.02", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Yeni teknoloji (AI, IoT, RPA, low-code) denemeleri sistematik değerlendiriliyor ve ölçekleniyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D5.03", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Dijital dönüşüm riskleri (siber, operasyonel, uyum, insan) düzenli değerlendiriliyor ve aksiyon planına bağlanıyor mu?", "onem": "Kritik", "kw": 3}, {"kod": "D5.04", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Siber olay, kesinti veya proje başarısızlığı sonrası ders çıkarma (lessons learned) süreci uygulanıyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D5.05", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Sürekli iyileştirme döngüsü (PDCA / DMAIC) dijital projelerde ve operasyonlarda kullanılıyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D5.06", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Dış benchmarking (sektör, rakip, en iyi uygulamalar) yapılıyor ve iç hedeflere yansıtılıyor mu?", "onem": "Normal", "kw": 3}, {"kod": "D5.07", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Dijital dönüşüm başarı metrikleri (değer yaratımı, verimlilik, müşteri deneyimi) tanımlı ve takip ediliyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D5.08", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Regülasyon ve standart değişiklikleri (KVKK, siber güvenlik, e-dönüşüm) proaktif takip ediliyor mu?", "onem": "Önemli", "kw": 3}, {"kod": "D5.09", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Tedarikçi / ekosistem inovasyonu (ortak geliştirme, API ekonomisi) değerlendiriliyor mu?", "onem": "Normal", "kw": 3}, {"kod": "D5.10", "g": "D", "konu": "D5 · İnovasyon, Risk ve Sürekli İyileştirme", "metin": "Olgunluk seviyesi (bu check-up sonucu) periyodik ölçülüyor ve iyileştirme yol haritasına dönüştürülüyor mu?", "onem": "Normal", "kw": 3}]''')


def calistir(sql, p=()):
    c = sqlite3.connect(DB, timeout=10); c.row_factory = sqlite3.Row
    try:
        with c:
            cur = c.execute(sql, p)
            return [dict(r) for r in cur.fetchall()], cur.lastrowid, cur.rowcount
    finally:
        c.close()

def kur():
    calistir("CREATE TABLE IF NOT EXISTS denetim(id INTEGER PRIMARY KEY, veri TEXT, surum INT DEFAULT 1, guncelleme TEXT)")
    calistir("CREATE TABLE IF NOT EXISTS soru(id INTEGER PRIMARY KEY, veri TEXT)")
    calistir("CREATE TABLE IF NOT EXISTS kullanici(id INTEGER PRIMARY KEY, ad TEXT UNIQUE COLLATE NOCASE, tam_ad TEXT, rol TEXT, tuz TEXT, hash TEXT, aktif INT DEFAULT 1)")
    calistir("CREATE TABLE IF NOT EXISTS kanit(id INTEGER PRIMARY KEY, denetim INT, soru INT, ad TEXT, tip TEXT, boyut INT, veri BLOB, yukleyen TEXT, tarih TEXT)")
    calistir("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    calistir("CREATE TABLE IF NOT EXISTS iz(id INTEGER PRIMARY KEY, zaman TEXT, kullanici TEXT, denetim INT, islem TEXT, ayrinti TEXT)")
    calistir("CREATE INDEX IF NOT EXISTS iz_den ON iz(denetim, id)")
    if not any(r_["name"] == "degistir" for r_ in calistir("PRAGMA table_info(kullanici)")[0]): calistir("ALTER TABLE kullanici ADD COLUMN degistir INT DEFAULT 0")
    calistir("CREATE TABLE IF NOT EXISTS oturum(h TEXT PRIMARY KEY, kullanici INT, bitis REAL)")
    calistir("CREATE TABLE IF NOT EXISTS baslik(kod TEXT PRIMARY KEY, ad TEXT, agirlik INT)")
    calistir("CREATE TABLE IF NOT EXISTS tur(id INTEGER PRIMARY KEY, ad TEXT, kisa TEXT, aciklama TEXT, yontem TEXT, sira INT DEFAULT 0)")
    try: calistir("ALTER TABLE tur ADD COLUMN olcek TEXT")
    except sqlite3.OperationalError: pass
    calistir("CREATE TABLE IF NOT EXISTS yetki(kullanici INT, tur INT, rol TEXT, PRIMARY KEY(kullanici, tur))")
    calistir("CREATE TABLE IF NOT EXISTS baslik2(tur INT, kod TEXT, ad TEXT, agirlik REAL, radar INT DEFAULT 0, PRIMARY KEY(tur, kod))")
    if not calistir("SELECT 1 FROM baslik LIMIT 1")[0] and not calistir("SELECT 1 FROM baslik2 LIMIT 1")[0]:
        for k, a, w in (("A", "BT Altyapı Yönetimi", 25), ("B", "Bilgi Güvenliği Yönetimi", 35), ("C", "ERP ve Dijital Dönüşüm", 25), ("D", "Dijital Olgunluk Durumu", 15)):
            calistir("INSERT INTO baslik VALUES(?,?,?)", (k, a, w))
    if not calistir("SELECT 1 FROM tur LIMIT 1")[0]:
        calistir("INSERT INTO tur(id, ad, kisa, aciklama, yontem, sira) VALUES(1, ?, ?, ?, ?, 1)", ("BT Yönetimi ve Dijitalleşme Check-up", "BT Check-up", "Durum Tespiti / Check-up Raporu", YONTEM))
    if not calistir("SELECT 1 FROM meta WHERE k='baslik2_v1'")[0]:
        for b in calistir("SELECT * FROM baslik")[0]: calistir("INSERT OR IGNORE INTO baslik2 VALUES(1,?,?,?,?)", (b["kod"], b["ad"], b["agirlik"], 1 if b["kod"] == "D" else 0))
        meta_yaz("baslik2_v1", "1")
    if not calistir("SELECT 1 FROM soru LIMIT 1")[0]:
        for s in SORULAR:
            calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(dict(s, ref=s["kod"], tur=1)),))
    if not calistir("SELECT 1 FROM meta WHERE k='yetki_v1'")[0]:
        for k in calistir("SELECT id FROM kullanici WHERE rol<>'Yönetici'")[0]: calistir("INSERT OR IGNORE INTO yetki VALUES(?,1,'Denetçi')", (k["id"],))
        meta_yaz("yetki_v1", "1")
    tur_ayar()
    birlestirme()
    kritik_ayar()
    esleme_ayar()
    cd_ayar()
    soru_v2()
    erp_checkup()
    duzenle()

def gruplar(tur=1): return calistir("SELECT * FROM baslik2 WHERE tur=? ORDER BY kod", (tur,))[0]

def tur_ayar():
    for i, v in tum_sorular():
        if "tur" not in v: v["tur"] = 1; calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))

def yontem_genel(): return YONTEM.replace("Kontrol seti NIST CSF 2.0, ISO 27001:2022, CIS Controls v8.1, COBIT 2019, KVKK ve e-Devlet gereklilikleri esas alınarak hazırlanmıştır. ", "")

def tur_al(tid):
    r = calistir("SELECT * FROM tur WHERE id=?", (tid,))[0]
    return r[0] if r else {"id": tid, "ad": "Denetim", "kisa": "Denetim", "aciklama": "Denetim Raporu", "yontem": ""}

def olcek_tur(tid):
    r = calistir("SELECT olcek FROM tur WHERE id=?", (tid,))[0]
    return json.loads(r[0]["olcek"]) if r and r[0]["olcek"] else DEFAULT_OLCEK

def olcek_al(d):
    if d.get("durum") == "Onaylı" and d.get("snap") and d["snap"].get("olcek"): return d["snap"]["olcek"]
    return olcek_tur(int(d.get("tur", 1)))

def olcek_cumle(ol):
    p = [f'{o["ad"]} ({o["puan"]})' for o in ol if o.get("puan") is not None]; n = [o["ad"] for o in ol if o.get("puan") is None]
    return "Her kontrol " + ", ".join(p) + " ölçeğiyle değerlendirilmiştir" + ("; " + ", ".join(n) + " cevapları puanlamaya dahil edilmez" if n else "") + ". "

def yontem_olcek(metin, ol):
    metin = metin.replace("Bilinmiyor (0), risk olarak puanlanır)", "Bilinmiyor (0, risk olarak puanlanır)")
    return metin if ol == DEFAULT_OLCEK else re.sub(r"Her kontrol .*?dahil edilmez\. ", lambda m: olcek_cumle(ol), metin, flags=re.S)

def liste(u=None):
    d = [dict(json.loads(r["veri"]), id=r["id"], surum=r["surum"], guncelleme=r["guncelleme"]) for r in calistir("SELECT * FROM denetim ORDER BY id DESC")[0]]
    s = sorted([dict(json.loads(r["veri"]), id=r["id"]) for r in calistir("SELECT * FROM soru")[0]], key=lambda x: x.get("sira", 0))
    g = calistir("SELECT * FROM baslik2 ORDER BY tur, kod")[0]; t = calistir("SELECT * FROM tur ORDER BY sira, id")[0]
    for x in t: x["olcek"] = json.loads(x["olcek"]) if x.get("olcek") else DEFAULT_OLCEK
    yetki = {x["id"]: "Admin" for x in t}
    if u and u["rol"] != "Yönetici":
        yetki = {r["tur"]: r["rol"] for r in calistir("SELECT tur, rol FROM yetki WHERE kullanici=?", (u["id"],))[0]}
        t = [x for x in t if x["id"] in yetki]; g = [x for x in g if x["tur"] in yetki]
        s = [x for x in s if x.get("tur", 1) in yetki]; d = [x for x in d if int(x.get("tur", 1)) in yetki]
    return {"denetimler": d, "sorular": s, "gruplar": g, "turler": t, "yetki": yetki,
            "vars": {"yontem": yontem_genel(), "sinirlama": SINIR, "ayar": {"denetimSirketi": meta_al("firma"), "logo": bool(meta_al("logo"))}, "standartlar": STANDARTLAR, "standartNot": STANDART_NOT,
                     "olcek": DEFAULT_OLCEK, "olcekOnAyar": OLCEK_ONAYAR}, "kisiler": ak_kisi_listesi()}


SEV = {"Okuma": 1, "Denetçi": 2, "Yönetici": 3}
ADMIN_ISLEM = {"https_ayar", "guncelle_baslat", "kullanici", "kullanici_sil", "birlestirme_geri", "ayar_logo", "ayar_logo_sil", "ayar_kaydet", "tur_sil", "tur_kopya", "tur_olcek", "yetki"}

def tur_rol(u, tur):
    if u["rol"] == "Yönetici": return "Admin"
    r = calistir("SELECT rol FROM yetki WHERE kullanici=? AND tur=?", (u["id"], tur))[0]
    return r[0]["rol"] if r else None

def erisim_iste(u, tur, gerek="Okuma"):
    r = tur_rol(u, tur)
    if r == "Admin": return
    if r is None: raise PermissionError("Bu denetim türü için yetkiniz yok.")
    if SEV[r] < SEV[gerek]: raise PermissionError("Bu işlem için yeterli yetkiniz yok.")

def _tur_veri(sql, p):
    r = calistir(sql, p)[0]
    return int(json.loads(r[0]["veri"]).get("tur", 1)) if r else None

def yetki_kontrol(ad, d, u):
    """Genel yönetici her şeyi yapar; diğerleri yalnız yetkili oldukları denetim türünde, yetki düzeylerine göre işlem yapar."""
    if u["rol"] == "Yönetici": return
    if ad in ADMIN_ISLEM or (ad == "tur" and not d.get("id")) or (ad == "tur_ice_aktar" and d.get("mod") == "yeni"):
        raise PermissionError("Bu işlem için yönetici yetkisi gerekir.")
    if ad == "denetim": erisim_iste(u, _tur_veri("SELECT veri FROM denetim WHERE id=?", (d["id"],)) if d.get("id") else int(d.get("tur", 1)), "Denetçi")
    elif ad == "iz_liste": erisim_iste(u, _tur_veri("SELECT veri FROM denetim WHERE id=?", (d["id"],)) or 1, "Okuma")
    elif ad == "denetim_sil": erisim_iste(u, _tur_veri("SELECT veri FROM denetim WHERE id=?", (d["id"],)), "Yönetici")
    elif ad == "kanit_yukle": erisim_iste(u, _tur_veri("SELECT veri FROM denetim WHERE id=?", (d["denetim"],)), "Denetçi")
    elif ad == "kanit_sil":
        t = _tur_veri("SELECT e.veri FROM kanit k JOIN denetim e ON e.id=k.denetim WHERE k.id=?", (d["id"],))
        if t is not None: erisim_iste(u, t, "Denetçi")
    elif ad in ("soru", "soru_sil"): erisim_iste(u, _tur_veri("SELECT veri FROM soru WHERE id=?", (d["id"],)) if d.get("id") else int(d.get("tur", 1)), "Yönetici")
    elif ad in ("aksiyon_onizle", "aksiyon_uygula", "aksiyon_geri"): erisim_iste(u, _tur_veri("SELECT veri FROM denetim WHERE id=?", (int(d["denetim"]),)) or 1, "Denetçi")
    elif ad == "onem_toplu": erisim_iste(u, int(d.get("tur", 1)), "Yönetici")
    elif ad == "tur": erisim_iste(u, int(d["id"]), "Yönetici")
    elif ad == "tur_ice_aktar": erisim_iste(u, int(d["tur"]), "Yönetici")
    elif ad.startswith(("konu", "baslik")): erisim_iste(u, int(d.get("tur", 1)), "Yönetici")
    else: raise PermissionError("Bu işlem için yetkiniz yok.")

def olcek_dogrula(ol):
    if not isinstance(ol, list) or not 2 <= len(ol) <= 10: raise ValueError("Ölçekte 2 ile 10 arasında cevap olmalı.")
    gor = set(); out = []
    for o in ol:
        ad = str(o.get("ad", "")).strip()
        if not ad or len(ad) > 40 or not re.search(r"\D", ad): raise ValueError(f"Cevap adı geçersiz: “{ad}”. Ad boş olamaz, en çok 40 karakter olmalı ve yalnız rakamlardan oluşmamalı.")
        if ad.casefold() in gor: raise ValueError(f"“{ad}” adı birden fazla kez kullanılmış.")
        gor.add(ad.casefold()); p = o.get("puan")
        if p in (None, ""): p = None
        else:
            try: p = float(p)
            except (TypeError, ValueError): raise ValueError(f"“{ad}” için puan sayı olmalı.")
            if not 0 <= p <= 100: raise ValueError(f"“{ad}” için puan 0-100 arasında olmalı.")
            p = int(p) if p == int(p) else p
        renk = str(o.get("renk", "")).strip()
        if not re.fullmatch(r"#[0-9a-fA-F]{6}", renk): raise ValueError(f"“{ad}” için renk geçersiz.")
        out.append({"ad": ad, "puan": p, "renk": renk.lower()})
    if sum(1 for o in out if o["puan"] is not None) < 2: raise ValueError("En az iki cevabın puanı olmalı.")
    return out

def tur_olcek_kaydet(d):
    tur = int(d["tur"]); yeni = olcek_dogrula(d.get("olcek")); eski = olcek_tur(tur); adlar = {o["ad"] for o in yeni}; kullanilan = {}
    for r in calistir("SELECT veri FROM denetim")[0]:
        v = json.loads(r["veri"])
        if int(v.get("tur", 1)) != tur or (v.get("durum") == "Onaylı" and v.get("snap")): continue
        for a in v.get("c", {}).values():
            if a.get("cevap") and a["cevap"] not in adlar: kullanilan[a["cevap"]] = kullanilan.get(a["cevap"], 0) + 1
    if kullanilan:
        raise ValueError("Bu türdeki denetimlerde kullanılan cevaplar ölçekten çıkarılamaz veya yeniden adlandırılamaz: " + ", ".join(f"{k} ({n} cevap)" for k, n in kullanilan.items()) + ". Puan ve renk her zaman değiştirilebilir.")
    for r in calistir("SELECT id, veri FROM denetim")[0]:
        v = json.loads(r["veri"])
        if int(v.get("tur", 1)) == tur and v.get("durum") == "Onaylı" and v.get("snap") and not v["snap"].get("olcek"):
            v["snap"]["olcek"] = eski; calistir("UPDATE denetim SET veri=? WHERE id=?", (json.dumps(v), r["id"]))
    calistir("UPDATE tur SET olcek=? WHERE id=?", (json.dumps(yeni), tur)); return {"ok": True}

def temel(k): return re.sub(r"^[A-Z]\d+\s*·\s*", "", k).strip()

def tum_sorular(): return [(r["id"], json.loads(r["veri"])) for r in calistir("SELECT id, veri FROM soru")[0]]

def yerles(v, rows):
    """Soruyu kendi konusunun sonuna, konu yoksa başlığın sonuna koyar."""
    ayni = [x for i, x in rows if x.get("tur", 1) == v.get("tur", 1) and x["g"] == v["g"] and temel(x["konu"]) == temel(v["konu"])]
    if ayni:
        v["sira"] = max(x["sira"] for x in ayni) + .5; v["konu"] = ayni[0]["konu"]; v["kw"] = ayni[0].get("kw", 3)
    else:
        grup = [x["sira"] for i, x in rows if x.get("tur", 1) == v.get("tur", 1) and x["g"] == v["g"]]
        v["sira"] = (max(grup) if grup else 10**6) + .5

def duzenle():
    """Sıra ve numaraları (tür ve başlık bazında) yeniden verir: yalnız aktif sorular numaralanır."""
    rows = tum_sorular()
    for i, v in rows: v.setdefault("g", v["kod"][0]); v.setdefault("tur", 1)
    ilk = sorted([r for r in rows if "sira" not in r[1]], key=lambda r: (r[1]["g"], [int(x) for x in re.findall(r"\d+", r[1]["kod"])], r[0]))
    for n, (i, v) in enumerate(ilk): v["sira"] = n
    rows.sort(key=lambda r: (r[1]["sira"], r[0]))
    konular = {}
    for n, (i, v) in enumerate(rows):
        v["sira"] = n + 1
        konular.setdefault((v["tur"], v["g"], temel(v["konu"])), []).append(v)
    sayac = {}
    for (tur_, g, ad), l in konular.items():
        akt = any(v.get("aktif", True) for v in l)
        if akt: sayac[(tur_, g)] = sayac.get((tur_, g), 0) + 1
        kno = f"{g}{sayac[(tur_, g)]}" if akt else f"{g}0"; m = 0
        for v in l:
            v["konu"] = f"{kno} · {ad}" if akt else ad
            if v.get("aktif", True): m += 1; v["kod"] = f"{kno}.{m:02d}"
            else: v["kod"] = f"{kno}.pasif"
    for i, v in rows: calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))

IZ_ALAN = ("firma", "tarih", "saati", "denetci", "denetimSirketi", "kapsam", "gorusulen", "kullanici", "durum", "profil", "esleme", "gorus", "oneriler", "plan90", "kararlar")
IZ_CEVAP = ("cevap", "kaynak", "etki", "olas", "aciklama", "kanit", "oneri")


def iz_yaz(u, did, islem_, ayr=None):
    try:
        calistir("INSERT INTO iz(zaman,kullanici,denetim,islem,ayrinti) VALUES(datetime('now','localtime'),?,?,?,?)",
                 ((u or {}).get("tam_ad", ""), did, islem_, json.dumps(ayr, ensure_ascii=False)[:8000] if ayr else ""))
    except Exception as e: log(f"İz kaydı yazılamadı: {e}")


def iz_fark(e, y):
    ayr = {}; ec, yc = e.get("c", {}) or {}, y.get("c", {}) or {}; cl = []
    for qid in sorted(set(ec) | set(yc), key=lambda x: (len(str(x)), str(x))):
        a, b = ec.get(qid, {}) or {}, yc.get(qid, {}) or {}
        for k in IZ_CEVAP:
            if (a.get(k) or "") != (b.get(k) or ""): cl.append([int(qid) if str(qid).isdigit() else qid, k, str(a.get(k) or "")[:80], str(b.get(k) or "")[:80]])
    if cl: ayr["c"] = cl[:60]; ayr["cn"] = len(cl)
    al = [[k, str(e.get(k) or "")[:80], str(y.get(k) or "")[:80]] for k in IZ_ALAN if (e.get(k) or "") != (y.get(k) or "")]
    if al: ayr["al"] = al
    if json.dumps(e.get("dg", {}), sort_keys=True) != json.dumps(y.get("dg", {}), sort_keys=True): ayr["dg"] = 1
    if json.dumps(e.get("agirlik", {}), sort_keys=True) != json.dumps(y.get("agirlik", {}), sort_keys=True): ayr["ag"] = 1
    eb, yb = e.get("bulgu", []) or [], y.get("bulgu", []) or []
    if json.dumps(eb, sort_keys=True) != json.dumps(yb, sort_keys=True): ayr["bulgu"] = [len(eb), len(yb), sum(1 for i, b in enumerate(yb) if i >= len(eb) or b != eb[i])]
    return ayr


def islem(ad, d, u=None):
    kimlik = d.pop("id", None)
    if ad == "yetki":
        k = int(d["kullanici"]); t = int(d["tur"]); r = d.get("rol")
        if not calistir("SELECT 1 FROM kullanici WHERE id=?", (k,))[0] or not calistir("SELECT 1 FROM tur WHERE id=?", (t,))[0]: raise ValueError("Kullanıcı veya tür bulunamadı.")
        if r:
            if r not in SEV: raise ValueError("Geçersiz yetki düzeyi.")
            calistir("INSERT OR REPLACE INTO yetki VALUES(?,?,?)", (k, t, r))
        else: calistir("DELETE FROM yetki WHERE kullanici=? AND tur=?", (k, t))
        return {"ok": True}
    if ad == "iz_liste":
        return [dict(r_, ayrinti=json.loads(r_["ayrinti"]) if r_["ayrinti"] else None) for r_ in calistir("SELECT * FROM iz WHERE denetim=? ORDER BY id DESC LIMIT 500", (kimlik,))[0]]
    if ad == "onem_toplu":
        t = int(d.get("tur", 1)); mp = {int(x["id"]): x["onem"] for x in d.get("liste", []) if x.get("onem") in AG}; n = 0
        for i, v in tum_sorular():
            if i in mp and int(v.get("tur", 1)) == t and v.get("onem") != mp[i]:
                v = dict(v); v["onem"] = mp[i]; calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i)); n += 1
        log(f"Önem dereceleri güncellendi: {n} soru ({(u or {}).get('ad', '')})"); return {"degisen": n}
    if ad == "tur_olcek": return tur_olcek_kaydet(d)
    if ad == "kullanici":
        if kimlik: kullanici_guncelle(kimlik, d)
        else: kimlik = kullanici_ekle(d.get("ad"), d.get("tam_ad"), d.get("rol"), d.get("parola"))
        return {"id": kimlik}
    if ad == "kullanici_sil": kullanici_sil(kimlik, u); return {"ok": True}
    if ad == "birlestirme_geri": birlestirme_geri(); return {"ok": True}
    if ad == "ayar_kaydet": meta_yaz("firma", str(d.get("denetimSirketi", ""))[:120]); return {"ok": True}
    if ad == "ayar_logo_sil": calistir("DELETE FROM meta WHERE k IN ('logo','logo_tip')"); return {"ok": True}
    if ad == "ayar_logo":
        b = base64.b64decode(d["veri"], validate=True)
        if len(b) > 1024 * 1024: raise ValueError("Logo en fazla 1 MB olabilir.")
        if b[:8] == b"\x89PNG\r\n\x1a\n": tip = "png"
        elif b[:3] == b"\xff\xd8\xff": tip = "jpeg"
        else: raise ValueError("Logo PNG veya JPEG olmalı.")
        meta_yaz("logo", d["veri"]); meta_yaz("logo_tip", tip); return {"ok": True}
    if ad in ("kanit_yukle", "kanit_sil"):
        if ad == "kanit_yukle":
            e = calistir("SELECT veri FROM denetim WHERE id=?", (d["denetim"],))[0]
            if not e: raise ValueError("Denetim bulunamadı.")
            if json.loads(e[0]["veri"]).get("durum") == "Onaylı": raise ValueError("Onaylı denetime dosya eklenemez.")
            ad_ = os.path.basename(str(d.get("ad", "dosya")))[:120]
            if ad_.rsplit(".", 1)[-1].lower() not in ("pdf", "png", "jpg", "jpeg", "gif", "webp", "txt", "csv", "log", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "msg", "eml"):
                raise ValueError("Bu dosya türü eklenemez (izinli: pdf, resim, ofis dosyaları, txt, csv, log, zip, eml).")
            b = base64.b64decode(d["veri"], validate=True)
            if len(b) > 8 * 2**20: raise ValueError("Dosya en fazla 8 MB olabilir.")
            kid = calistir("INSERT INTO kanit(denetim, soru, ad, tip, boyut, veri, yukleyen, tarih) VALUES(?,?,?,?,?,?,?,datetime('now','localtime'))",
                           (d["denetim"], d["soru"], ad_, str(d.get("tip", ""))[:80], len(b), b, u["tam_ad"]))[1]
            iz_yaz(u, d["denetim"], "Kanıt eklendi", {"dosya": f'{ad_} (soru {d["soru"]})'})
            return {"id": kid}
        r = calistir("SELECT k.yukleyen, k.denetim, k.ad, e.veri FROM kanit k JOIN denetim e ON e.id=k.denetim WHERE k.id=?", (kimlik,))[0]
        if not r: return {"ok": True}
        if json.loads(r[0]["veri"]).get("durum") == "Onaylı": raise ValueError("Onaylı denetimden dosya silinemez.")
        if r[0]["yukleyen"] != u["tam_ad"] and u["rol"] != "Yönetici": raise ValueError("Dosyayı yalnız ekleyen kişi veya yönetici silebilir.")
        calistir("DELETE FROM kanit WHERE id=?", (kimlik,)); iz_yaz(u, r[0]["denetim"], "Kanıt silindi", {"dosya": r[0]["ad"]}); return {"ok": True}
    if ad == "denetim":
        surum = d.pop("surum", 0); d.pop("guncelleme", None); d["guncelleyen"] = u["tam_ad"] if u else ""
        d["tur"] = (_tur_veri("SELECT veri FROM denetim WHERE id=?", (kimlik,)) or 1) if kimlik else int(d.get("tur", 1))
        now = "datetime('now','localtime')"
        if not kimlik:
            yid = calistir(f"INSERT INTO denetim(veri,guncelleme) VALUES(?,{now})", (json.dumps(d),))[1]; iz_yaz(u, yid, "Oluşturuldu", {"firma": d.get("firma", "")})
            return {"id": yid, "surum": 1}
        eski = calistir("SELECT veri FROM denetim WHERE id=?", (kimlik,))[0]
        if eski and json.loads(eski[0]["veri"]).get("durum") == "Onaylı" and d.get("durum") == "Onaylı": return {"kilitli": True}
        n = calistir(f"UPDATE denetim SET veri=?,surum=surum+1,guncelleme={now} WHERE id=? AND surum=?",
                     (json.dumps(d), kimlik, surum))[2]
        if n and eski:
            fk = iz_fark(json.loads(eski[0]["veri"]), d)
            if fk: iz_yaz(u, kimlik, "Güncelleme", fk)
        return {"id": kimlik, "surum": surum + 1} if n else {"cakisma": True}
    if ad == "denetim_sil":
        e_ = calistir("SELECT veri FROM denetim WHERE id=?", (kimlik,))[0]
        calistir("DELETE FROM denetim WHERE id=?", (kimlik,)); iz_yaz(u, kimlik, "Silindi", {"firma": json.loads(e_[0]["veri"]).get("firma", "") if e_ else ""})
    if ad == "soru":
        rows = tum_sorular()
        if kimlik:
            v = dict(next(x for i, x in rows if i == kimlik)); eski = v["konu"]
            v.update({k: d[k] for k in ("konu", "onem", "metin", "aktif", "hizli", "nist", "iso", "cis", "eslemeDog", "refm", "ipucu") if k in d})
            if temel(v["konu"]) == temel(eski): v["konu"] = eski
            else: yerles(v, [r for r in rows if r[0] != kimlik])
            calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), kimlik))
        else:
            v = {"tur": int(d.get("tur", 1)), "refm": str(d.get("refm", "")), "g": d["g"], "konu": d["konu"], "onem": d["onem"], "metin": d["metin"], "aktif": d.get("aktif", True), "hizli": bool(d.get("hizli")), "kod": d["g"] + "0.0", "kw": max(1, min(5, int(d.get("kw", 3))))}
            yerles(v, rows)
            kimlik = calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),))[1]
    if ad == "soru_sil":
        calistir("DELETE FROM soru WHERE id=?", (kimlik,))
    if ad in ("konu", "konu_sil", "konu_aktif", "konu_agirlik"):
        for i, v in tum_sorular():
            if v["konu"] != d.get("eski", d.get("konu")) or v.get("tur", 1) != int(d.get("tur", 1)): continue
            if ad == "konu_sil": calistir("DELETE FROM soru WHERE id=?", (i,)); continue
            if ad == "konu": v["konu"] = d["yeni"]
            elif ad == "konu_agirlik": v["kw"] = max(1, min(5, int(d["kw"])))
            else: v["aktif"] = bool(d["aktif"])
            calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    if ad in ("soru", "soru_sil", "konu", "konu_sil", "konu_aktif"): duzenle()
    if ad == "baslik":
        tur = int(d.get("tur", 1))
        if d.get("kod"):
            calistir("UPDATE baslik2 SET ad=?, agirlik=?, radar=COALESCE(?, radar) WHERE tur=? AND kod=?", (str(d["ad"])[:120], d["agirlik"], (1 if d["radar"] else 0) if "radar" in d else None, tur, d["kod"]))
        else:
            kul = {b["kod"] for b in gruplar(tur)}
            kod = next((x for x in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if x not in kul), None)
            if not kod: raise ValueError("Bir türde en çok 26 başlık olabilir.")
            calistir("INSERT INTO baslik2 VALUES(?,?,?,?,?)", (tur, kod, str(d["ad"])[:120], d["agirlik"], 1 if d.get("radar") else 0))
            d["kod"] = kod
        return {"id": d["kod"]}
    if ad == "baslik_sil":
        g = d["kod"]; tur = int(d.get("tur", 1))
        calistir("DELETE FROM baslik2 WHERE tur=? AND kod=?", (tur, g))
        for i, v in tum_sorular():
            if v["g"] == g and v.get("tur", 1) == tur: calistir("DELETE FROM soru WHERE id=?", (i,))
        for r in calistir("SELECT id, veri FROM denetim")[0]:
            v = json.loads(r["veri"])
            if v.get("tur", 1) != tur: continue
            v.get("dg", {}).pop(g, None); v.get("agirlik", {}).pop(g, None)
            calistir("UPDATE denetim SET veri=? WHERE id=?", (json.dumps(v), r["id"]))
        duzenle()
    if ad == "tur":
        f = (str(d.get("ad", "")).strip()[:120], str(d.get("kisa", "")).strip()[:60], str(d.get("aciklama", "")).strip()[:200])
        if not f[0]: raise ValueError("Tür adı gerekli.")
        if kimlik:
            calistir("UPDATE tur SET ad=?, kisa=?, aciklama=? WHERE id=?", (*f, kimlik))
            if "yontem" in d: calistir("UPDATE tur SET yontem=? WHERE id=?", (str(d["yontem"])[:4000], kimlik))
        else:
            kimlik = calistir("INSERT INTO tur(ad, kisa, aciklama, yontem, sira) VALUES(?,?,?,?, (SELECT COALESCE(MAX(sira),0)+1 FROM tur))", (f[0], f[1] or f[0][:40], f[2] or "Denetim Raporu", ""))[1]
        return {"id": kimlik}
    if ad == "tur_sil":
        if calistir("SELECT COUNT(*) n FROM tur")[0][0]["n"] <= 1: raise ValueError("Son denetim türü silinemez.")
        if any(json.loads(r["veri"]).get("tur", 1) == kimlik for r in calistir("SELECT veri FROM denetim")[0]): raise ValueError("Bu türde denetim var. Önce denetimleri silin.")
        calistir("DELETE FROM baslik2 WHERE tur=?", (kimlik,)); calistir("DELETE FROM yetki WHERE tur=?", (kimlik,)); calistir("DELETE FROM tur WHERE id=?", (kimlik,))
        for i, v in tum_sorular():
            if v.get("tur", 1) == kimlik: calistir("DELETE FROM soru WHERE id=?", (i,))
        return {"ok": True}
    if ad == "tur_kopya":
        k = calistir("SELECT * FROM tur WHERE id=?", (kimlik,))[0]
        if not k: raise ValueError("Tür bulunamadı.")
        yeni = calistir("INSERT INTO tur(ad, kisa, aciklama, yontem, sira) VALUES(?,?,?,?, (SELECT COALESCE(MAX(sira),0)+1 FROM tur))", (str(d.get("ad") or k[0]["ad"] + " (kopya)")[:120], k[0]["kisa"], k[0]["aciklama"], k[0]["yontem"]))[1]
        for b in gruplar(kimlik): calistir("INSERT INTO baslik2 VALUES(?,?,?,?,?)", (yeni, b["kod"], b["ad"], b["agirlik"], b["radar"]))
        for i, v in tum_sorular():
            if v.get("tur", 1) == kimlik:
                v = dict(v); v.pop("ref", None); v["tur"] = yeni; calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),))
        duzenle(); return {"id": yeni}
    if ad == "guncelle_baslat": return guncelleme_uygula(u)
    if ad == "aksiyon_onizle": return ak_onizle(d, u)
    if ad == "aksiyon_uygula": return ak_uygula(d, u)
    if ad == "aksiyon_geri": return ak_geri(d, u)
    if ad == "tur_ice_aktar": return tur_ice_aktar(d)
    return {"id": kimlik}

HTML = r"""<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BT · Check-up ve Denetim Paneli</title><link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 64 64%22 width=%2264%22 height=%2264%22 role=%22img%22 aria-label=%22BT%22%3E%3Crect width=%2264%22 height=%2264%22 rx=%2214%22 fill=%22%2335b9b0%22/%3E%3Cpath fill=%22%2306222a%22 fill-rule=%22evenodd%22 d=%22M11 14H23.5C29 14 32.5 17.2 32.5 22C32.5 25 31 27.4 28.6 28.8C32 30.2 34 33.2 34 37.2C34 43.8 29.4 50 22.5 50H11ZM17.5 20V26.3H22.5C24.8 26.3 26.2 25.1 26.2 23.1C26.2 21.1 24.8 20 22.5 20ZM34.5 14H55V20.6H48.3V50H41.2V20.6H34.5Z%22/%3E%3Cpath fill=%22none%22 stroke=%22%2335b9b0%22 stroke-width=%223.6%22 stroke-linecap=%22round%22 stroke-linejoin=%22round%22 d=%22M16.6 38.4L20.9 42.7L28.2 34.6%22/%3E%3C/svg%3E"><style>
:root{color-scheme:dark;--z:#121418;--k:#1a1d22;--c:#2c3139;--m:#e8ebef;--s:#8e98a4;--v:#35b9b0}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--z);color:var(--m);display:flex;min-height:100vh}
aside{width:250px;flex:none;background:#0e1013;border-right:1px solid var(--c);padding:14px;position:sticky;top:0;height:100vh;overflow:auto}
aside button{display:block;width:100%;text-align:left;background:none;border:0;padding:8px}aside button.on{background:var(--k);box-shadow:inset 3px 0 var(--v)}
main{flex:1;padding:18px;min-width:0}input,select,textarea,button{font:inherit;color:var(--m);background:#13161b;border:1px solid var(--c);border-radius:5px;padding:7px 9px;max-width:100%}
button{cursor:pointer}button.p{background:var(--v);color:#06222a;border-color:var(--v);font-weight:600}textarea,.f input,.f select,aside select{width:100%}
.b{background:var(--k);border:1px solid var(--c);border-radius:8px;padding:14px;margin-bottom:12px}.g{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}
label{color:var(--s);display:block}.n{font-size:32px;font-weight:700;color:var(--m)}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid var(--c);padding:6px;text-align:left;vertical-align:top}
.kp{display:grid;gap:10px;grid-template-columns:repeat(6,minmax(0,1fr));margin-bottom:12px}.kp .b{margin:0;border-top:3px solid var(--c)}.kp .n{font-size:30px;line-height:1.1}.kp label{font-size:12px;text-transform:uppercase;letter-spacing:.04em}.kp small{color:var(--s);display:block;margin-top:4px}@media(max-width:1100px){.kp{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:560px){.kp{grid-template-columns:repeat(2,minmax(0,1fr))}.kp .n{font-size:24px}}.hm{display:grid;gap:6px;grid-template-columns:repeat(auto-fill,minmax(170px,1fr))}.hm>div{border-radius:6px;padding:8px 10px;color:#0b1116;font-size:12px;line-height:1.25}.hm b{display:block;font-size:22px}.b .ip{margin:-4px 0 8px;color:var(--s)}.hm b small{font-size:11px;font-weight:400;opacity:.75}.hmg span{font-weight:400}.hmg span b{color:var(--t)}.hmg{color:var(--s);font-size:12px;font-weight:600;margin:10px 0 6px}.sv{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;color:#0b1116;font-weight:600}.t{overflow-x:auto}.cub{height:9px;background:var(--c);min-width:90px}.cub i{display:block;height:100%}#saat{color:var(--s);text-align:right;margin-bottom:8px}
.mb{margin:16px 0 4px;color:var(--s);font-size:12px;font-weight:600}aside{width:280px}
aside nav button{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:15px;padding:10px 12px;border-left:3px solid transparent;border-radius:0 6px 6px 0}
aside nav button.on{background:var(--k);border-left-color:var(--v);font-weight:600}aside nav button:hover{background:#1c2026}aside nav button.sub{padding:6px 12px 6px 40px;font-size:14px;color:var(--s)}
aside nav small{color:var(--s)}.ch{font-style:normal;display:inline-block;width:22px;text-align:center;border-radius:4px;background:var(--v);color:#06222a;font-weight:700;margin-right:8px}
.bant{position:sticky;top:var(--ht,0px);z-index:5;background:var(--k);border:1px solid var(--c);border-radius:8px;padding:10px 14px;margin-bottom:14px}
.bant .r1,.bant .gr{display:flex;flex-wrap:wrap;gap:6px 20px;align-items:center}.bant .r1 b{font-size:16px;margin-right:auto}.bant .r1 span:last-child{color:var(--v);font-weight:600}
.pist{height:10px;background:#262b33;border-radius:5px;overflow:hidden;margin:6px 0}.pist i{display:block;height:100%;background:var(--v)}.pist.k{display:inline-block;width:70px;height:6px;vertical-align:middle;margin:0 4px}
#kayit{position:fixed;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:40;background:#0e1013;border:1px solid var(--c);border-radius:20px;padding:6px 12px;font-size:12px;color:var(--s)}#kayit:empty{display:none}#kayit.hata{background:#5a1d1d;color:#fff;border-color:#e5484d;cursor:pointer;font-size:14px}
#giris{display:none;position:fixed;inset:0;z-index:100;background:var(--z);align-items:center;justify-content:center;padding:16px;overflow:auto}#giris.ac{display:flex}#giris .b{width:min(420px,100%)}.hata-yazi{color:#ff8a8a;min-height:1.4em}
.std{font-size:12px;color:var(--s);margin:-4px 0 10px}.std b{color:var(--m);font-weight:600}.ek{margin-top:8px;padding:8px;border:1px dashed var(--c);border-radius:6px}.ek a{color:var(--v)}.ek>div{margin-bottom:4px}
#ust,#ort{display:none}
@media(max-width:820px){body{display:block}
#ust{display:flex;align-items:center;gap:10px;position:sticky;top:0;z-index:15;background:#0e1013;border-bottom:1px solid var(--c);padding:8px 12px;padding-top:max(8px,env(safe-area-inset-top))}#ust button{width:44px;padding:0;font-size:22px}
aside{position:fixed;top:0;left:0;bottom:0;width:min(86vw,320px);height:100dvh;z-index:30;transform:translateX(-102%);transition:transform .2s}body.menuac aside{transform:none}body.menuac #ort{display:block;position:fixed;inset:0;background:#0009;z-index:25}
main{padding:12px max(12px,env(safe-area-inset-right)) 24px max(12px,env(safe-area-inset-left))}input,select,textarea,button{font-size:16px;min-height:44px}
.bant{top:64px;padding:8px 10px}.bant .gr{gap:4px 12px;font-size:12px}.pist.k{width:44px}.bant .r1 b{flex-basis:100%}
.cz{grid-template-columns:1fr 44px;grid-template-areas:"a c" "b b"}.cz span{grid-area:a}.cz .cub{grid-area:b}.cz b{grid-area:c;text-align:right}
.soru p{font-size:16px}.n{font-size:26px}h2{font-size:20px}h1{font-size:22px}#saat{text-align:left;font-size:12px}.b{padding:10px}table{font-size:13px}
.g{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.g.f,.f .g{grid-template-columns:1fr}}
.soru{max-width:900px}.soru p{font-size:18px;line-height:1.55;margin:6px 0 12px}.soru label{margin-bottom:10px;color:var(--m)}textarea{font-size:15px}
.et{display:inline-block;margin-right:14px}.et i{display:inline-block;width:12px;height:12px;margin-right:5px}
.cz{display:grid;grid-template-columns:minmax(110px,2fr) 3fr 36px;gap:8px;align-items:center;margin:5px 0}
aside{display:flex;flex-direction:column;padding:0;overflow:hidden}.ah{padding:14px 14px 10px;flex:none;border-bottom:1px solid var(--c)}aside nav{flex:1;overflow:auto;padding:6px 8px 12px}.mg{margin:6px 0 2px}.mg>summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:8px;padding:9px 8px;color:var(--s);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;border-radius:6px;user-select:none}.mg>summary::-webkit-details-marker{display:none}.mg>summary::before{content:'▸';font-size:11px;margin-right:6px;transition:transform .15s}.mg[open]>summary::before{transform:rotate(90deg)}.mg>summary span{flex:1}.mg>summary:hover{background:#1c2026}.mg .rz{background:#e8893a;color:#1b1206;border-radius:9px;padding:1px 7px;font-size:11px}aside nav button.it{font-size:14px;padding:8px 10px 8px 20px;margin:1px 0}.mf{flex:none;border-top:1px solid var(--c);padding:10px 12px;background:#0e1013}.mf label{font-size:12px;color:var(--s)}.mf select{margin:2px 0 8px}.mr{display:flex;gap:6px;margin-bottom:8px}.mr button{flex:1;text-align:center;padding:7px 4px;font-size:13px;border:1px solid var(--c);border-radius:6px}.mu{display:flex;gap:6px;align-items:stretch}.mu button:first-child{flex:1;display:flex;flex-direction:column;border-radius:6px;padding:6px 8px}.mu button:first-child small{color:var(--s)}.mu button:last-child{width:auto;padding:6px 12px;border:1px solid var(--c);border-radius:6px}
@media(max-height:780px){.ah label.mb{display:none}.ah{padding:10px 14px 8px}.mf label{display:none}.mf select{margin:0 0 6px}.mg>summary{padding:6px 8px}aside nav button.it{padding:6px 10px 6px 20px}}@page{size:A4;margin:12mm}@media print{body{font-size:11px}h1{font-size:20px;border-bottom:3px solid #1f6f8b;padding-bottom:6px}h2,h3{break-after:avoid}.hm{grid-template-columns:repeat(5,minmax(0,1fr))}.hm div{font-size:10px}.hm b{font-size:18px}.kp{grid-template-columns:repeat(3,minmax(0,1fr))}.b{break-inside:auto}.b:not(.t){break-inside:avoid}.cz{break-inside:avoid}aside,#ust,#ort,#kayit,#saat,.bant,.yok{display:none}:root{color-scheme:light;--z:#fff;--k:#fff;--c:#ccc;--m:#000;--s:#444}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}

/* --- AI DLP tarzı kabuk --- */
body{display:grid;grid-template-columns:clamp(310px,23vw,350px) minmax(0,1fr);grid-template-rows:auto 1fr;align-items:start}
#top{grid-column:1/-1;position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding:10px 18px;background:var(--z);border-bottom:1px solid var(--c)}
.mk{display:flex;align-items:center;gap:16px;margin:0 0 24px}.mk .lg{width:48px;height:48px}.mk b{display:block;font-size:15px}.mk small{color:var(--s);font-size:13px}
#giris .gk{width:min(380px,100%);padding:28px 26px 20px}.gk h2{font-size:17px;margin:0 0 4px;padding:0;border:0}.gk p{color:var(--s);margin:0 0 18px;font-size:13px}.gk label{text-transform:uppercase;letter-spacing:.06em;font-size:11px;margin:0 0 5px}.gk input{display:block;width:100%;padding:10px 11px;margin-bottom:16px}.gk button.p{width:100%;padding:10px;margin-top:2px;background:#0f7072;border-color:#0f7072;color:#fff}.gk .hata-yazi{margin-top:10px}.gk input:autofill{box-shadow:0 0 0 99px #13161b inset;-webkit-text-fill-color:var(--m)}
.lg{width:36px;height:36px;flex:none;display:block}#top .br{display:flex;align-items:center;gap:12px;margin-right:auto}#top .br b{font-size:18px;font-weight:600}#top .br span{color:var(--s);font-size:13px}
#top .hp{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.pl{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--c);border-radius:6px;padding:4px 10px;font-size:13px;background:var(--z);white-space:nowrap;color:var(--m)}
.pl>label,.pl>span.t{color:var(--s);font-size:12px;margin:0}.pl select{border:0;background:transparent;padding:0 2px;min-height:0;height:24px;min-width:0;max-width:230px;width:auto}.pl select option{background:#1a1d22}
#top button,#top .mf button{border-radius:6px;padding:5px 12px;font-size:13px;background:var(--z)}#top button.p{background:var(--v);color:#06222a}
#top .mf{display:contents}#top .un{display:inline-flex;gap:6px;align-items:baseline}#top .un small{color:var(--s)}
aside{position:sticky;top:var(--ht,56px);height:calc(100vh - var(--ht,56px));width:auto;background:var(--z);padding:0}
aside nav{padding:6px 12px 24px;overflow:auto;height:100%}
.mh{display:flex;justify-content:space-between;align-items:center;margin:20px 0 6px;padding:0 6px 7px;font-weight:700;font-size:13px;color:var(--m);border-bottom:1px solid var(--c)}.mh:first-child{margin-top:12px}.mh small{color:var(--s);font-weight:500}
aside nav button.it{display:flex;align-items:center;gap:9px;font-size:13px;white-space:nowrap;color:var(--s);padding:7px 10px;margin:1px 0;border-left:0;border-radius:6px}
aside nav button.it:hover{background:#1c2026;color:var(--m)}aside nav button.it.on{background:var(--k);color:var(--m);font-weight:600;box-shadow:inset 3px 0 #e8893a}
aside nav button.it span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}.ik{flex:none;opacity:.85}.bd{background:#262b33;color:var(--s);border-radius:9px;padding:0 8px;font-size:11px;line-height:18px}.bd.u{background:#3a2216;color:#f0a35e}.bd.r{background:#3a1c1c;color:#ff8f8f}
aside nav button.it .ch{margin-right:2px;flex:none}
main h2{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin:6px 0 16px;padding-bottom:10px;border-bottom:1px solid var(--c);font-size:24px}.hs{font-size:13px;font-weight:400;color:var(--s)}
.kp .b{border:1px solid var(--cc,var(--c));border-top:3px solid var(--cc,var(--c))}
.g2{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));margin-bottom:12px}.g2 .b{margin:0}.g2 .b h3{margin-top:0}
.kv{display:grid;grid-template-columns:1fr 1fr;gap:10px 24px;margin-top:8px}.kv>div{color:var(--m)}.kv>div::before{content:'';display:inline-block;width:9px;height:9px;background:var(--v);border-radius:2px;margin-right:8px}.kv small{display:block;color:var(--s);margin-left:17px}
.lr{display:flex;gap:12px;align-items:center;padding:11px 4px;border-top:1px solid var(--c);cursor:pointer}.lr:hover{background:#1c2026}.lr>div{flex:1;min-width:0}.lr small{color:var(--s)}.lr .rt{color:var(--s);font-size:13px;white-space:nowrap}
.tg{flex:none;border-radius:5px;padding:2px 9px;font-size:12px;background:#33271a;color:#e8a45c}.tg.tKritik{background:#3a1c1c;color:#ff8f8f}.tg.tNormal{background:#1d2a35;color:#7fb4d6}

/* --- ayarlar sekmeleri --- */
body.grp #ic>h2,body.grp #ic>fieldset>h2,body.genel #bant{display:none}.sk{display:flex;flex-wrap:wrap;gap:2px;border-bottom:1px solid var(--c);margin:0 0 16px}
.sk button{flex:none;background:none;border:0;border-bottom:2px solid transparent;border-radius:0;padding:10px 14px;color:var(--s);font-size:14px;white-space:nowrap}.sk button:hover{color:var(--m)}.sk button.on{color:var(--m);font-weight:600;border-bottom-color:#e8893a}.sk button:focus-visible{outline:2px solid var(--v);outline-offset:-2px}
.sk .bd{margin-left:7px;font-weight:500}.bd.ok{background:#16302a;color:#5fd0a0}@media(max-width:820px){.sk{flex-wrap:nowrap;overflow-x:auto}}@media print{#sekme{display:none}body.grp #ic>h2,body.grp #ic>fieldset>h2{display:block}}
code{background:#13161b;border:1px solid var(--c);border-radius:4px;padding:2px 6px;overflow-wrap:anywhere}
/* --- iç ekranlar: kart ve form düzeni --- */
#ic>p{color:var(--s);margin:-4px 0 14px}
.b>h3:first-child{margin:0 0 14px;padding-bottom:10px;border-bottom:1px solid var(--c);font-size:15px;font-weight:700}
.b{border-radius:8px;padding:16px 18px}
label{font-size:12px;letter-spacing:.02em;margin-bottom:2px}
input,select,textarea{background:#13161b;border-color:var(--c);transition:border-color .12s}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--v);box-shadow:0 0 0 2px #35b9b022}
button{font-size:13px;transition:background .12s,border-color .12s}button:hover{border-color:var(--v)}button.p:hover{filter:brightness(1.08)}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--s);font-weight:600;white-space:nowrap}
.b.t tr:hover td{background:#1c2026}
.b.f .g{gap:12px 14px}.b.f>button,.b.f>p+button{margin-top:6px}
details>summary{cursor:pointer;color:var(--s)}details[open]>summary{margin-bottom:8px}
@media(max-width:820px){body{display:block}#top{position:static;padding:8px 12px}#top .br span{display:none}aside{position:fixed;top:0;height:100dvh;width:min(86vw,320px)}.bant{top:64px}.kv{grid-template-columns:1fr}}
@media print{body{display:block}#top{display:none}}
</style><header id="ust"><button onclick="document.body.classList.toggle('menuac')" aria-label="Menüyü aç veya kapat">☰</button><b>Menü</b></header><div id="ort" onclick="document.body.classList.remove('menuac')"></div><header id="top"><div class="br" id="marka"><svg viewBox="0 0 64 64" class="lg" aria-hidden="true"><rect width="64" height="64" rx="14" fill="#35b9b0"/><path fill="#06222a" fill-rule="evenodd" d="M11 14H23.5C29 14 32.5 17.2 32.5 22C32.5 25 31 27.4 28.6 28.8C32 30.2 34 33.2 34 37.2C34 43.8 29.4 50 22.5 50H11ZM17.5 20V26.3H22.5C24.8 26.3 26.2 25.1 26.2 23.1C26.2 21.1 24.8 20 22.5 20ZM34.5 14H55V20.6H48.3V50H41.2V20.6H34.5Z"/><path fill="none" stroke="#35b9b0" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round" d="M16.6 38.4L20.9 42.7L28.2 34.6"/></svg><b>Check-up ve Denetim Paneli</b></div><div class="hp"><span class="pl"><span class="t">Tür</span><select id="turSec" aria-label="Denetim türü"></select></span><span class="pl"><span class="t">Denetim</span><select id="sec" aria-label="Denetim seç"></select></span><button id="yeniB" onclick="yeni()">+ Yeni denetim</button><span id="mfoot" class="mf"></span><span id="kul" class="mf"></span></div></header><aside><nav id="menu"></nav></aside>
<main><div id="saat"></div><div id="bant"></div><div id="sekme"></div><div id="ic"></div></main><div id="kayit" role="status"></div><div id="giris"></div><script>
let ES=25,YK=75,OR=50,V={denetimler:[],sorular:[],tum:[],hepsi:[],turler:[],grAll:[],gruplar:[],yetki:{}},U=null,A=null,S='panel',TUR=+(()=>{try{return localStorage.getItem('tur')}catch{return 1}})()||1,kuyruk=Promise.resolve();
const $=id=>document.getElementById(id),esc=s=>String(s??'').replace(/[&<>"']/g,x=>'&#'+x.charCodeAt(0)+';');
let GR={};
let RENK={},PU={};const AG={Kritik:3,'Önemli':2,Normal:1};
async function api(y,d,s){if(d&&typeof d=='object'&&d.tur===undefined&&['soru','konu','konu_sil','konu_aktif','konu_agirlik','baslik','baslik_sil','birlestirme_geri','onem_toplu'].includes(y))d.tur=TUR;const r=await fetch('/api/'+y,d&&{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});if(r.status==401){girisAc('giris');throw 0}if(!r.ok){if(!s){let m='Sunucu hatası, değişiklik kaydedilmedi.';try{m=(await r.json()).hata||m}catch{}alert(m)}throw 0}return r.json()}
let kirli=0,kayitsiz=false;
const kayitYaz=(m,h)=>{const e=$('kayit');e.textContent=m;e.className=h?'hata':'';e.onclick=h?()=>kaydet():null};
addEventListener('beforeunload',e=>{if(kirli||kayitsiz){e.preventDefault();e.returnValue=''}});
function kaydet(){const a=A;aidAta(a);kirli++;kayitYaz('Kaydediliyor…');kuyruk=kuyruk.then(async()=>{const r=await api('denetim',a,1);
 if(r.cakisma){kirli=kayitsiz=false;alert('Bu denetim başka bir pencerede değişti. Sayfa yenilenecek.');location.reload()}
 else if(r.kilitli){kirli=kayitsiz=false;alert('Onaylı denetim değiştirilemez. Önce rapor durumunu değiştirin.');location.reload()}
 else{a.id=r.id;a.surum=r.surum;kayitsiz=false;kayitYaz('Kaydedildi '+new Date().toLocaleTimeString('tr-TR'))}}).catch(()=>{kayitsiz=true;kayitYaz('Kaydedilemedi, dokunup tekrar deneyin',1)}).finally(()=>kirli--);return kuyruk}
function uygula(){const sn=A?.durum=='Onaylı'&&A.snap;V.tum=V.hepsi.filter(q=>(q.tur||1)==TUR);V.gruplar=V.grAll.filter(x=>x.tur==TUR);
 V.sorular=sn?A.snap.sorular:V.tum.filter(q=>q.aktif!==false);if(A?.profil=='Hızlı')V.sorular=V.sorular.filter(q=>q.hizli);GR={};(sn?A.snap.gruplar:V.gruplar).forEach(x=>GR[x.kod]=[x.ad,x.agirlik,x.radar]);const ol=(sn&&A.snap.olcek)||turOf().olcek||V.vars.olcek;RENK={};PU={};ol.forEach(o=>{RENK[o.ad]=o.renk;if(o.puan!=null)PU[o.ad]=+o.puan});{const v=[...new Set(Object.values(PU))].sort((a,b)=>a-b);ES=v.length>=4?v[1]:0;const d=[...v].reverse();YK=d.length>=4?d[1]:75;OR=d.length>=4?d[2]:50}}
function durumDegis(v){if(v=='Onaylı'&&!confirm('Onaylandığında soru seti ve ağırlıklar bu tarihte sabitlenir ve denetim kilitlenir. Devam edilsin mi?'))return ciz();
 if(A.durum=='Onaylı'&&v!='Onaylı'&&!confirm('Onay kaldırılırsa denetim güncel soru setine döner. Devam edilsin mi?'))return ciz();
 if(v=='Onaylı')A.snap={tarih:new Date().toLocaleString('tr-TR'),olcek:turOf().olcek||V.vars.olcek,sorular:V.sorular.map(q=>({id:q.id,kod:q.kod,g:q.g,konu:q.konu,metin:q.metin,onem:q.onem,kw:q.kw,hizli:q.hizli,nist:q.nist,iso:q.iso,cis:q.cis,eslemeDog:q.eslemeDog,sira:q.sira})),gruplar:V.gruplar.map(x=>({kod:x.kod,ad:x.ad,agirlik:x.agirlik,radar:x.radar}))};else delete A.snap;
 A.durum=v;kaydet();uygula();ciz()}
const kilit=()=>(A.durum=='Onaylı'||!canEdit())?'disabled':'';
function girisAc(d){const e=$('giris'),k=d=='kurulum';e.className='ac';
 e.innerHTML=`<form class="b gk" onsubmit="return girisGonder(event,'${d}')"><div class="mk">${$('marka').querySelector('svg').outerHTML}<div><b>Check-up ve Denetim Paneli</b><small>BT denetimi, skorlama ve raporlama</small></div></div><h2>${k?'İlk kurulum':'Giriş yap'}</h2><p>${k?'Yönetici hesabını oluşturun.':'Devam etmek için hesabınızla oturum açın.'}</p><label for="ga">Kullanıcı adı</label><input id="ga" autocomplete="username" autocapitalize="none" spellcheck="false" required>${k?'<label for="gt">Ad soyad</label><input id="gt" autocomplete="name">':''}<label for="gp">Parola${k?' (en az 8 karakter)':''}</label><input id="gp" type="password" autocomplete="${k?'new-password':'current-password'}" required><button class="p">${k?'Hesabı oluştur':'Giriş yap'}</button><div id="gh" class="hata-yazi" role="alert"></div></form>`;setTimeout(()=>$('ga')?.focus(),50)}
async function girisGonder(ev,d){ev.preventDefault();const g={ad:$('ga').value.trim(),parola:$('gp').value};if(d=='kurulum')g.tam_ad=$('gt').value.trim();
 const r=await fetch('/api/'+(d=='kurulum'?'kurulum':'giris'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(g)});
 if(!r.ok){let m='Giriş yapılamadı.';try{m=(await r.json()).hata||m}catch{}$('gh').textContent=m;return false}
 $('giris').className='';$('giris').innerHTML='';await basla();return false}
async function basla(){const o=await (await fetch('/api/oturum')).json();if(o.durum!='ok')return girisAc(o.durum);U=o.kullanici;if(U.degistir)return zorunluParola();if(A){menu();if(kayitsiz)kaydet()}else await yukle()}
async function cikis(){await fetch('/api/cikis',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});location.reload()}
function hesap(h){h.innerHTML=`<h2>Hesabım</h2><div class="b"><b>${esc(U.tam_ad)}</b> (${esc(U.ad)}), rol: ${esc(U.rol)}</div><div class="b f"><h3>Parola değiştir</h3><label>Mevcut parola<input id="p0" type="password" autocomplete="current-password"></label><p></p><label>Yeni parola (en az 8 karakter)<input id="p1" type="password" autocomplete="new-password"></label><p></p><label>Yeni parola (tekrar)<input id="p2" type="password" autocomplete="new-password"></label><p></p><button class="p" onclick="parolaDegis()">Parolayı değiştir</button></div>`}
async function parolaDegis(){if($('p1').value!=$('p2').value)return alert('Yeni parolalar aynı değil.');await api('parola',{eski:$('p0').value,yeni:$('p1').value});alert('Parola değiştirildi.');ciz()}
async function kullanicilar(h){const L=await api('kullanicilar'),rl=['Denetçi','Yönetici'];if(S!='kullanicilar')return;
 h.innerHTML=`<h2>Kullanıcılar</h2><p>Denetçi: denetimleri düzenler ve rapor alır. Yönetici: ayrıca soru, konu, kullanıcı yönetimi, denetim silme ve yedek.</p><div class="b f"><h3>Yeni kullanıcı</h3><div class="g"><label>Kullanıcı adı<input id="ua"></label><label>Ad soyad<input id="ut"></label><label>Rol<select id="ur">${sec(rl,'Denetçi')}</select></label><label>Parola (en az 8)<input id="up" type="password" autocomplete="new-password"></label></div><button class="p" onclick="kullaniciKaydet(0)">Kullanıcı ekle</button></div>`+
 L.map(k=>`<div class="b f"><div class="g"><label>Kullanıcı adı<input value="${esc(k.ad)}" readonly></label><label>Ad soyad<input id="t${k.id}" value="${esc(k.tam_ad)}"></label><label>Rol<select id="r${k.id}">${sec(rl,k.rol)}</select></label><label>Durum<select id="a${k.id}"><option value="1" ${k.aktif?'selected':''}>Aktif</option><option value="0" ${k.aktif?'':'selected'}>Pasif</option></select></label><label>Yeni parola (boşsa değişmez)<input id="w${k.id}" type="password" autocomplete="new-password"></label></div><button onclick="kullaniciKaydet(${k.id})">Kaydet</button> <button onclick="kullaniciSil(${k.id})">Sil</button></div>`).join('')}
async function kullaniciKaydet(i){const d=i?{id:i,tam_ad:$('t'+i).value,rol:$('r'+i).value,aktif:$('a'+i).value=='1',parola:$('w'+i).value}:{ad:$('ua').value.trim(),tam_ad:$('ut').value.trim(),rol:$('ur').value,parola:$('up').value};await api('kullanici',d);ciz()}
async function kullaniciSil(i){if(confirm('Kullanıcı silinsin mi?')){await api('kullanici_sil',{id:i});ciz()}}
const NF={GV:'Yönetişim (Govern)',ID:'Tanımla (Identify)',PR:'Koru (Protect)',DE:'Tespit Et (Detect)',RS:'Müdahale Et (Respond)',RC:'Kurtar (Recover)'},IT={5:'Organizasyonel kontroller (A.5)',6:'İnsan kontrolleri (A.6)',7:'Fiziksel kontroller (A.7)',8:'Teknolojik kontroller (A.8)'},CISN={1:'Varlık envanteri',2:'Yazılım envanteri',3:'Veri koruma',4:'Güvenli yapılandırma',5:'Hesap yönetimi',6:'Erişim kontrolü yönetimi',7:'Zafiyet yönetimi',8:'Denetim kaydı yönetimi',9:'E-posta ve web koruması',10:'Kötü amaçlı yazılımdan korunma',11:'Veri kurtarma',12:'Ağ altyapısı yönetimi',13:'Ağ izleme ve savunma',14:'Güvenlik farkındalığı ve eğitim',15:'Hizmet sağlayıcı yönetimi',16:'Uygulama yazılımı güvenliği',17:'Olay müdahale yönetimi',18:'Sızma testi'};
function sade(l){let t=0,w=0,n=0;l.forEach(q=>{const c=A.c[q.id]?.cevap;if(!c)return;n++;if(c in PU){t+=PU[c]*AG[q.onem];w+=AG[q.onem]}});return{s:w?Math.round(t/w):null,n,N:l.length}}
const anah=q=>{const nf=(q.nist||'').slice(0,2),it=((q.iso||'').match(/A\.(\d)/)||[])[1],cn=+((q.cis||'').match(/^\s*(\d+)/)||[])[1];return[NF[nf]?nf:null,it||null,cn>=1&&cn<=18?cn:null]};
const CBD={EDM:'Değerlendir, yönlendir ve izle (EDM)',APO:'Hizala, planla ve organize et (APO)',BAI:'Oluştur, edin ve uygula (BAI)',DSS:'Hizmet ver, işlet ve destekle (DSS)',MEA:'İzle, değerlendir ve ölç (MEA)'},MVD={KVKK:'KVKK (6698 sayılı Kanun)','5651':'5651 sayılı Kanun (internet kayıtları)',VUK:'VUK, TTK ve e-belge düzenlemeleri','5070':'5070 sayılı E-İmza Kanunu',7545:'7545 sayılı Siber Güvenlik Kanunu',DIG:'Diğer mevzuat'};
const refParca=q=>String(q.refm||'').split(/\s*·\s*/);
const cobitAnah=q=>{const r=new Set();refParca(q).filter(x=>/^COBIT/i.test(x)).forEach(x=>(x.match(/\b(EDM|APO|BAI|DSS|MEA)\d/g)||[]).forEach(m=>r.add(m.slice(0,3))));return[...r]};
const mevAnah=q=>{const r=new Set();refParca(q).filter(x=>/^Mevzuat/i.test(x)).forEach(x=>{let b=0;[['KVKK',/KVKK|6698/i],['5651',/5651/],['VUK',/VUK|TTK|e-?Fatura|e-?Defter|e-?Arşiv|e-?İrsaliye|Türk Ticaret|Vergi Usul/i],['5070',/5070|e-?imza|mali mühür/i],['7545',/7545|Siber Güvenlik Kanunu/i]].forEach(([k,re])=>{if(re.test(x)){r.add(k);b=1}});if(!b)r.add('DIG')});return[...r]};
function uyum(h){const L=V.sorular,B=[['NIST CSF 2.0 fonksiyonları',0,NF],['ISO 27001:2022 Ek A grupları',1,IT],['CIS Controls v8.1 kontrolleri',2,CISN]],es=L.filter(q=>q.nist||q.iso||q.cis),dg=es.filter(q=>q.eslemeDog).length,CB=[['COBIT 2019 alanları',cobitAnah,CBD],['Türk mevzuatı',mevAnah,MVD]];
 h.innerHTML=`<h2>Standart uyum görünümü</h2><div class="b">Skorlar, kontrollerin standart maddelerine eşlenmesiyle ve soru önem ağırlıklarıyla hesaplanır. Eşlenen ${es.length} kontrolün ${dg} tanesi doğrulanmıştır${dg<es.length?'; doğrulanmamış eşlemeler taslaktır ve bilgi amaçlıdır':''}.</div>`+B.map(([ad,ix,adlar])=>{const g={};L.forEach(q=>{const k=anah(q)[ix];if(k!=null)(g[k]??=[]).push(q)});const ks=ix==0?Object.keys(NF).filter(k=>g[k]):Object.keys(g).sort((a,b)=>a-b);
  return `<div class="b"><h3>${ad}</h3>${ks.map(k=>{const r=sade(g[k]);return cizgi((ix==1?'A.'+k:k)+' '+adlar[k]+' ('+r.n+'/'+r.N+')',r.s,seviye(r.s)[1])}).join('')||'<p>Eşlenmiş kontrol yok.</p>'}</div>`}).join('')+CB.map(([ad,fn,adlar])=>{const g={};L.forEach(q=>fn(q).forEach(k=>(g[k]??=[]).push(q)));const ks=(adlar===MVD?['KVKK','5651','VUK','5070','7545','DIG']:Object.keys(adlar)).filter(k=>g[k]);return ks.length?`<div class="b"><h3>${ad}</h3>${ks.map(k=>{const r=sade(g[k]);return cizgi((adlar===CBD?k+' ':'')+adlar[k]+' ('+r.n+'/'+r.N+')',r.s,seviye(r.s)[1])}).join('')}<small>Referanslar soruların “COBIT / mevzuat” alanından okunur; bir soru birden fazla gruba girebilir. Mevzuat gruplaması bilgi amaçlıdır, hukuk müşavirliğiyle teyit edin.</small></div>`:''}).join('')}
let EF='';
function esleme(h){const T=V.tum.filter(q=>q.aktif!==false),es=T.filter(q=>q.nist||q.iso||q.cis||q.refm),dg=es.filter(q=>q.eslemeDog).length,l=T.filter(q=>EF=='dog'?(q.nist||q.iso||q.cis||q.refm)&&!q.eslemeDog:EF=='bos'?!(q.nist||q.iso||q.cis||q.refm):true);
 const inp=(q,f,w)=>`<input style="min-width:${w}px" value="${esc(q[f])}" onchange="esKaydet(${q.id},'${f}',this.value)">`;
 h.innerHTML=`<h2>Standart eşleme (kontrol)</h2><div class="b">Eşlemeler taslaktır. Her satırı kontrol edip düzeltin ve “Doğrulandı” işaretleyin. Eşlenen ${es.length} kontrolün ${dg} tanesi doğrulandı; ${T.length-es.length} kontrol standartlarla eşlenmedi. “COBIT 2019 / mevzuat” sütunu C ve D bölümlerindeki ISO 27001, COBIT ve Türk mevzuatı referanslarını içerir; buradan düzenleyebilirsiniz.</div><div class="b f"><select onchange="EF=this.value;ciz()"><option value="">Tüm aktif sorular</option><option value="dog" ${EF=='dog'?'selected':''}>Doğrulanmamış eşlemeler</option><option value="bos" ${EF=='bos'?'selected':''}>Eşlemesi boş olanlar</option></select></div><div class="b t"><table><tr><th>No</th><th>Kontrol</th><th>NIST CSF 2.0</th><th>ISO 27001:2022</th><th>CIS</th><th>COBIT 2019 / mevzuat (referans)</th><th>Doğrulandı</th></tr>${l.map(q=>`<tr><td>${esc(q.kod)}</td><td style="min-width:260px">${esc(q.metin)}</td><td>${inp(q,'nist',100)}</td><td>${inp(q,'iso',120)}</td><td>${inp(q,'cis',50)}</td><td>${inp(q,'refm',260)}</td><td><input type="checkbox" style="min-height:0" ${q.eslemeDog?'checked':''} onchange="esKaydet(${q.id},'eslemeDog',this.checked)"></td></tr>`).join('')}</table></div>`}
async function esKaydet(id,f,v){await api('soru',{id,[f]:v});V.tum.find(x=>x.id==id)[f]=v}
function ayarlar(h){const a=V.vars?.ayar||{};h.innerHTML=`<h2>Rapor ayarları</h2><div class="b f"><h3>Denetim şirketi</h3><label>Varsayılan denetim şirketi adı (yeni denetimlerde otomatik dolar)<input id="afirma" value="${esc(a.denetimSirketi)}"></label><p></p><button class="p" onclick="ayarKaydet()">Kaydet</button></div>
 <div class="b f"><h3>Rapor logosu</h3>${a.logo?`<p><img src="/api/logo?t=${Date.now()}" alt="Logo" style="max-height:80px;max-width:100%;background:#fff;padding:6px;border-radius:4px"></p>`:'<p>Logo yüklenmedi.</p>'}<label>PNG veya JPEG, en çok 1 MB (Word raporunun kapağında görünür)<input type="file" accept="image/png,image/jpeg" onchange="logoYukle(this)"></label>${a.logo?'<p></p><button onclick="logoSil()">Logoyu kaldır</button>':''}</div>`}
async function ayarKaydet(){await api('ayar_kaydet',{denetimSirketi:$('afirma').value.trim()});await yukle(A?.id);alert('Kaydedildi.')}
async function logoYukle(el){const f=el.files[0];if(!f)return;if(f.size>1048576){el.value='';return alert('Logo en fazla 1 MB olabilir.')}const v=await new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result.split(',')[1]);r.onerror=no;r.readAsDataURL(f)});try{await api('ayar_logo',{veri:v})}catch{el.value='';return}await yukle(A?.id)}
async function logoSil(){if(confirm('Logo kaldırılsın mı?')){await api('ayar_logo_sil',{});await yukle(A?.id)}}
function turler(h){const say=t=>`${V.grAll.filter(x=>x.tur==t.id).length} başlık, ${V.hepsi.filter(q=>(q.tur||1)==t.id&&q.aktif!==false).length} aktif soru, ${V.denetimler.filter(d=>(d.tur||1)==t.id).length} denetim`;
 h.innerHTML=`<h2>Denetim türleri</h2><p>Her tür kendi başlık, konu ve sorularına sahiptir (ör. BT, iç denetim, finansal denetim, ISO 9001). Denetimler oluşturuldukları türe bağlıdır; soldaki “Denetim türü” seçimi hangi türle çalıştığınızı belirler.</p>
 <div class="b f"><h3>Yeni tür</h3><div class="g"><label>Tür adı<input id="tn0"></label><label>Kısa ad (rapor altbilgisi)<input id="tk0"></label><label>Alt başlık (rapor kapağı)<input id="ta0"></label></div><p></p><button class="p" onclick="turKaydet(0)">Boş tür oluştur</button></div>
 <div class="b f"><h3>Excel şablonundan yeni tür</h3><p>Şablonu indirip başlık, konu ve soruları doldurun, sonra yükleyin.</p><button onclick="location='/api/tur_sablon'">Excel şablonunu indir</button><p></p><div class="g"><label>Yeni türün adı<input id="ti"></label><label>Doldurulmuş şablon (.xlsx)<input type="file" accept=".xlsx" id="tif"></label></div><p></p><button class="p" onclick="turIce('yeni',0)">Yeni tür olarak içe aktar</button></div>`+
 V.turler.map(t=>`<div class="b f"><h3>${esc(t.ad)}${t.id==TUR?' (seçili)':''}</h3><p><small>${say(t)}</small></p><div class="g"><label>Tür adı<input id="tn${t.id}" value="${esc(t.ad)}"></label><label>Kısa ad<input id="tk${t.id}" value="${esc(t.kisa)}"></label><label>Alt başlık<input id="ta${t.id}" value="${esc(t.aciklama)}"></label></div><label>Yöntem metni (boşsa genel metin kullanılır)<textarea id="ty${t.id}" rows="3">${esc(t.yontem)}</textarea></label><p></p><button class="p" onclick="turKaydet(${t.id})">Kaydet</button> <button onclick="turKopya(${t.id})">Kopyala</button> <button onclick="location='/api/tur_disari?tur=${t.id}'">Excel'e aktar</button> <button onclick="turSil(${t.id})">Sil</button>
  <p></p><div class="g"><label>Bu türe Excel ile ekle veya değiştir (.xlsx)<input type="file" accept=".xlsx" id="tf${t.id}"></label></div><p></p><button onclick="turIce('ekle',${t.id})">Ekle (mevcut sorulara dokunmaz)</button> <button onclick="turIce('degistir',${t.id})">Tümünü değiştir (denetim yoksa)</button></div>`).join('')}
async function turKaydet(i){const d={id:i,ad:$('tn'+i).value.trim(),kisa:$('tk'+i).value.trim(),aciklama:$('ta'+i).value.trim()};if(i)d.yontem=$('ty'+i).value;const r=await api('tur',d);if(!i){TUR=r.id;try{localStorage.setItem('tur',TUR)}catch{}await yukle()}else await yukle(A?.id)}
async function turKopya(i){const ad=prompt('Yeni türün adı','');if(!ad)return;const r=await api('tur_kopya',{id:i,ad});TUR=r.id;await yukle()}
async function turSil(i){if(!confirm('Bu tür; başlıkları, konuları ve soruları ile birlikte silinsin mi? Türde denetim varsa silinmez.'))return;await api('tur_sil',{id:i});await yukle(A?.id)}
function dosyaB64(el){return new Promise((ok,no)=>{const f=el.files[0];if(!f)return no('Önce bir .xlsx dosyası seçin.');if(f.size>5*1048576)return no('Dosya en fazla 5 MB olabilir.');const r=new FileReader();r.onload=()=>ok(r.result.split(',')[1]);r.onerror=()=>no('Dosya okunamadı.');r.readAsDataURL(f)})}
async function turIce(mod,i){let v;try{v=await dosyaB64($(mod=='yeni'?'tif':'tf'+i))}catch(m){return alert(m)}
 if(mod=='degistir'&&!confirm('Bu türün tüm başlık, konu ve soruları silinip dosyadakilerle değiştirilecek. Devam edilsin mi?'))return;
 const d={mod,veri:v};if(mod=='yeni')d.ad=$('ti').value.trim();else d.tur=i;
 const r=await api('tur_ice_aktar',d);if(mod=='yeni'){TUR=r.tur;try{localStorage.setItem('tur',TUR)}catch{}}
 alert(`Aktarıldı: ${r.baslik} başlık, ${r.soru} soru${r.atlanan?`, ${r.atlanan} yinelenen soru atlandı`:''}.`);await yukle(mod=='yeni'?undefined:A?.id)}
const olcekCumle=ol=>{const p=ol.filter(o=>o.puan!=null).map(o=>`${o.ad} (${o.puan})`),n=ol.filter(o=>o.puan==null).map(o=>o.ad);return 'Her kontrol '+p.join(', ')+' ölçeğiyle değerlendirilmiştir'+(n.length?'; '+n.join(', ')+' cevapları puanlamaya dahil edilmez':'')+'. '};
const yontemMetin=()=>{const m=A.yontem??(turOf().yontem||V.vars.yontem),ol=(A.durum=='Onaylı'&&A.snap?.olcek)||turOf().olcek||V.vars.olcek;return A.yontem!==undefined||JSON.stringify(ol)==JSON.stringify(V.vars.olcek)?m:m.replace(/Her kontrol [\s\S]*?dahil edilmez\. /,olcekCumle(ol))};
let OLC={};
async function erisim(h){const [K,Y]=await Promise.all([api('kullanicilar'),api('yetkiler')]),dn=K.filter(k=>k.rol!='Yönetici'&&k.aktif),rol=(k,t)=>Y.find(y=>y.kullanici==k&&y.tur==t)?.rol||'',sv=[['','Yok'],['Okuma','Okuma'],['Denetçi','Denetçi'],['Yönetici','Tür yöneticisi']];if(S!='erisim')return;
 h.innerHTML=`<h2>Erişim yetkileri</h2><div class="b"><h3>Tür bazında kullanıcı yetkileri</h3><p>Her kullanıcı yalnız yetkili olduğu denetim türünü görür ve kullanır. <b>Okuma</b>: denetimleri ve raporları görür. <b>Denetçi</b>: denetim oluşturur ve doldurur, kanıt ekler. <b>Tür yöneticisi</b>: ayrıca o türün başlık, konu ve sorularını yönetir, denetim siler. Yönetici rolündeki kullanıcılar tüm türlere erişir ve bu bölümü yönetir.</p><div class="t"><table><tr><th>Kullanıcı</th>${V.turler.map(t=>`<th>${esc(t.ad)}</th>`).join('')}</tr>${dn.map(k=>`<tr><td>${esc(k.tam_ad)} <small>(${esc(k.ad)})</small></td>${V.turler.map(t=>`<td><select aria-label="${esc(k.ad)} - ${esc(t.ad)}" onchange="yetkiKaydet(${k.id},${t.id},this.value)">${sv.map(([v,a])=>`<option value="${v}" ${rol(k.id,t.id)==v?'selected':''}>${a}</option>`).join('')}</select></td>`).join('')}</tr>`).join('')||'<tr><td>Henüz denetçi kullanıcı yok. Kullanıcılar ekranından ekleyin.</td></tr>'}</table></div></div>
 <h3>Cevap ölçekleri</h3><p>Her denetim türü kendi cevap ölçeğini kullanır: cevap adı, puan (boş bırakılırsa hesaba katılmaz) ve renk. Kullanılmış bir cevabın adı değiştirilemez veya silinemez; puan ve renk her zaman değiştirilebilir. Onaylı denetimler onay anındaki ölçekle sabit kalır.</p>`+V.turler.map(t=>olcekKutu(t)).join('')}
async function yetkiKaydet(k,t,v){await api('yetki',{kullanici:k,tur:t,rol:v})}
function olcekKutu(t){const o=OLC[t.id]??=JSON.parse(JSON.stringify(t.olcek||V.vars.olcek));return `<div class="b f"><h3>${esc(t.ad)}</h3><label>Ön ayar yükle<select onchange="olcekOnAyar(${t.id},this.value)"><option value="">Seçin…</option>${(V.vars.olcekOnAyar||[]).map((p,i)=>`<option value="${i}">${esc(p.ad)}</option>`).join('')}</select></label><div class="t"><table><tr><th>Cevap adı</th><th>Puan (0-100, boş = hesaba katılmaz)</th><th>Renk</th><th></th></tr>${o.map((x,i)=>`<tr><td><input value="${esc(x.ad)}" onchange="olcekSatir(${t.id},${i},'ad',this.value)"></td><td><input type="number" min="0" max="100" value="${x.puan??''}" onchange="olcekSatir(${t.id},${i},'puan',this.value)"></td><td><input type="color" value="${esc(x.renk)}" style="min-width:60px" onchange="olcekSatir(${t.id},${i},'renk',this.value)"></td><td><button onclick="olcekTasi(${t.id},${i},-1)">↑</button> <button onclick="olcekTasi(${t.id},${i},1)">↓</button> <button onclick="olcekSil(${t.id},${i})">Sil</button></td></tr>`).join('')}</table></div><p></p><button onclick="olcekEkle(${t.id})">Cevap ekle</button> <button class="p" onclick="olcekKaydet(${t.id})">Ölçeği kaydet</button> <button onclick="delete OLC[${t.id}];ciz()">Değişiklikleri geri al</button></div>`}
const olcekSatir=(t,i,k,v)=>{OLC[t][i][k]=k=='puan'?(v===''?null:+v):v};
function olcekTasi(t,i,y){const o=OLC[t],j=i+y;if(j<0||j>=o.length)return;[o[i],o[j]]=[o[j],o[i]];ciz()}
function olcekSil(t,i){OLC[t].splice(i,1);ciz()}
function olcekEkle(t){OLC[t].push({ad:'Yeni cevap',puan:50,renk:'#9aa7b0'});ciz()}
function olcekOnAyar(t,i){if(i==='')return;OLC[t]=JSON.parse(JSON.stringify(V.vars.olcekOnAyar[i].olcek));ciz()}
async function olcekKaydet(t){await api('tur_olcek',{tur:t,olcek:OLC[t]});delete OLC[t];await yukle(A?.id);alert('Ölçek kaydedildi.')}
async function excel(){await kuyruk;location='/api/excel?id='+A.id}
const kAd=k=>k.replace(/^[A-Z]\d+\s*·\s*/,'');
let K=[],KARSI=0;
async function kanitlar(){K=A?.id?await api('kanitlar?denetim='+A.id,undefined,1).catch(()=>[]):[]}
const kanitHtml=q=>`<div class="ek">${K.filter(k=>k.soru==q).map(k=>`<div><a href="/api/kanit?id=${k.id}">${esc(k.ad)}</a> <small>${Math.max(1,Math.round(k.boyut/1024))} KB · ${esc(k.yukleyen)}</small> <button onclick="kanitSil(${k.id},${q})">Sil</button></div>`).join('')}<label>Dosya ekle (en çok 8 MB)<input type="file" onchange="dosyaYukle(${q},this)"></label></div>`;
async function dosyaYukle(q,el){const f=el.files[0];if(!f)return;if(f.size>8*1048576){el.value='';return alert('Dosya en fazla 8 MB olabilir.')}await kuyruk;if(!A.id)return;
 const v=await new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(r.result.split(',')[1]);r.onerror=no;r.readAsDataURL(f)});
 try{await api('kanit_yukle',{denetim:A.id,soru:q,ad:f.name,tip:f.type,veri:v})}catch{el.value='';return}await kanitlar();if($('kd'+q))$('kd'+q).innerHTML=kanitHtml(q)}
async function kanitSil(id,q){if(!confirm('Dosya silinsin mi?'))return;await api('kanit_sil',{id});await kanitlar();if($('kd'+q))$('kd'+q).innerHTML=kanitHtml(q)}
function anlik(aud){const t=A;A=aud;uygula();try{const o={gen:genel(),g:{},k:{},ad:{}};Object.entries(GR).forEach(([g,x])=>{o.ad[g]=x[0];o.g[g]=skor(V.sorular.filter(q=>q.kod[0]==g))});konular().forEach(k=>o.k[kAd(k)]=skor(V.sorular.filter(q=>q.konu==k)).s);return o}finally{A=t;uygula()}}
function karsilastir(h){const dig=denTur().filter(d=>d!==A);
 if(!dig.length){h.innerHTML='<h2>Önceki denetimle karşılaştırma</h2><div class="b">Karşılaştırmak için ikinci bir denetim gerekir. Aynı şirketin önceki denetimini oluşturup doldurun.</div>';return}
 if(!dig.some(d=>d.id==KARSI))KARSI=(dig.filter(d=>d.firma==A.firma).sort((x,y)=>String(y.tarih).localeCompare(String(x.tarih)))[0]||dig[0]).id;
 const B=dig.find(d=>d.id==KARSI),o0=anlik(B),o1=anlik(A);
 const fark=(a,b)=>a==null||b==null?'–':(b-a>0?'▲ +':b-a<0?'▼ ':'= ')+(b-a),renk=(a,b)=>a==null||b==null?'':b-a>0?'#3fb977':b-a<0?'#e05252':'';
 const satir=(ad,a,b)=>`<tr><td>${esc(ad)}</td><td>${a??'–'}</td><td>${b??'–'}</td><td style="color:${renk(a,b)}">${fark(a,b)}</td></tr>`;
 const gk=[...new Set([...Object.keys(o0.g),...Object.keys(o1.g)])],kk=[...new Set([...Object.keys(o0.k),...Object.keys(o1.k)])].map(k=>({k,a:o0.k[k]??null,b:o1.k[k]??null})).filter(x=>x.a!=null||x.b!=null).sort((x,y)=>((x.b??0)-(x.a??0))-((y.b??0)-(y.a??0)));
 const ak=B.bulgu||[],kapali=ak.filter(x=>x.durum=='Tamamlandı').length,acik=ak.filter(x=>!['Tamamlandı','İptal','Ertelendi'].includes(x.durum)).length;
 h.innerHTML=`<h2>Önceki denetimle karşılaştırma</h2><div class="b f"><label>Karşılaştırılacak denetim<select onchange="KARSI=+this.value;ciz()">${dig.map(d=>`<option value="${d.id}" ${d.id==KARSI?'selected':''}>${esc(d.firma)} (${esc(d.tarih)})</option>`).join('')}</select></label></div>
 <div class="b t"><table><tr><th>Başlık</th><th>${esc(B.tarih)}</th><th>${esc(A.tarih)}</th><th>Değişim</th></tr>${satir('Genel skor',o0.gen,o1.gen)}${gk.map(g=>satir(g+'. '+(o1.ad[g]||o0.ad[g]),o0.g[g]?.s,o1.g[g]?.s)).join('')}</table></div>
 <div class="b t"><h3>Konu değişimleri (en çok gerileyenden en çok iyileşene)</h3><table><tr><th>Konu</th><th>Önceki</th><th>Şimdi</th><th>Değişim</th></tr>${kk.map(x=>satir(x.k,x.a,x.b)).join('')}</table></div>
 <div class="b">Önceki denetimdeki aksiyonlar: ${ak.length}, tamamlanan: ${kapali}${ak.length?` (%${Math.round(100*kapali/ak.length)})`:''}, açık veya devam eden: ${acik}.</div><p><small>Skorlar her denetimin kendi soru setine ve profiline göre hesaplanır.</small></p>`}
const denTur=()=>V.denetimler.filter(d=>(d.tur||1)==TUR),turOf=()=>V.turler.find(t=>t.id==TUR)||{};
const RL=()=>V.yetki?.[TUR],canEdit=()=>['Denetçi','Yönetici','Admin'].includes(RL()),canManage=()=>['Yönetici','Admin'].includes(RL()),isAdmin=()=>U?.rol=='Yönetici';
let GUNC=null;
function guncelleme(h){h.innerHTML=`<h2>Güncelleme</h2><div class="b">${GUNC?gunHtml():'Denetleniyor…'}</div>`;if(!GUNC||GUNC.zorunlu)gunDenetle(true)}
const gunHtml=()=>{const g=GUNC;return `<p>Kurulu sürüm: <b>${esc(g.surum)}</b>${g.son?` · GitHub’daki son sürüm: <b>${esc(g.son)}</b> ${g.tarih?'('+esc(g.tarih)+')':''}`:''}</p>${g.hata?`<p style="color:#ff9a9a">${esc(g.hata)}</p>`:g.yeni?`<p><b>Yeni sürüm var.</b></p><pre style="white-space:pre-wrap">${esc(g.notlar||'')}</pre><p>${g.otomatik?`<button class="p" onclick="gunUygula()">Güncelle ve yeniden başlat</button> <small>Güncellemeden önce veritabanı yedeği otomatik alınır; 1–2 dakika panel kapalı kalır.</small>`:'<small>Otomatik güncelleme yalnızca kurulum paketiyle kurulan sürümde çalışır.</small>'} <a href="${esc(g.sayfa)}" target="_blank" rel="noopener">Sürüm sayfası</a></p>`:g.hazirlaniyor?`<p><b>Sürüm ${esc(g.son)} hazırlanıyor.</b> Kurulum dosyası henüz eklenmedi. Birkaç dakika sonra “Şimdi denetle”ye basın.</p><p><small>Bir saatten uzun sürerse yayın derlemesi başarısız olmuş olabilir: <a href="${esc(g.sayfa)}" target="_blank" rel="noopener">sürüm sayfası</a></small></p>`:'<p>En son sürümü kullanıyorsunuz.</p>'}<p><button onclick="gunDenetle(true,1)">Şimdi denetle</button></p>`};
async function gunDenetle(sessiz,zorla){try{GUNC=await api('guncelleme'+(zorla?'?zorla=1':''),null,1)}catch(e){GUNC={surum:'?',hata:'Denetlenemedi.'}}menu();if(S=='guncelleme'&&sessiz)$('ic').innerHTML=`<h2>Güncelleme</h2><div class="b">${gunHtml()}</div>`}
async function gunUygula(){if(!confirm('Sürüm '+GUNC.son+' indirilip kurulacak. Panel kısa süre kapanacak ve kendiliğinden yeniden açılacak. Devam edilsin mi?'))return;$('ic').innerHTML='<h2>Güncelleme</h2><div class="b">İndiriliyor ve doğrulanıyor… (1 dakikaya kadar sürebilir)</div>';try{await api('guncelle_baslat',{});$('ic').innerHTML='<h2>Güncelleme</h2><div class="b">Kurulum başladı. Panel yeniden açılınca sayfa kendiliğinden yenilenecek…</div>';let kapandi=false,n=0;const t=setInterval(async()=>{n++;try{const r=await fetch('/api/oturum');if(r.ok&&kapandi){clearInterval(t);location.reload()}}catch{kapandi=true}if(n>120){clearInterval(t);$('ic').innerHTML='<h2>Güncelleme</h2><div class="b">Beklenenden uzun sürdü. Sayfayı yenileyin; açılmazsa sunucudaki log klasörüne (kurulum_guncelleme.log) bakın.</div>'}},3000)}catch(e){ciz()}}
async function yukle(id){const ad=kAd(KONU);V=await api('data');V.hepsi=V.sorular;V.grAll=V.gruplar;
 const hedef=V.denetimler.find(d=>d.id==id);if(hedef)TUR=hedef.tur||1;else if(!V.turler.some(t=>t.id==TUR))TUR=V.turler[0]?.id||1;
 try{localStorage.setItem('tur',TUR)}catch{}
 A=denTur().find(d=>d.id==id)||denTur()[0]||null;uygula();const f=V.tum.map(q=>q.konu).find(k=>kAd(k)==ad);if(f)KONU=f;await kanitlar();ciz();if(isAdmin()&&!GUNC)gunDenetle(false)}
async function yeni(){if(!canEdit())return alert('Bu denetim türünde denetim oluşturma yetkiniz yok.');const firma=prompt('Denetlenen şirketin adı');if(!firma)return;A={firma,denetci:U?.tam_ad||'',denetimSirketi:V.vars?.ayar?.denetimSirketi||'',tur:TUR,profil:'Tam',esleme:'Hayır',tarih:new Date().toLocaleDateString('sv'),c:{},bulgu:[],dg:{},durum:'Taslak',agirlik:Object.fromEntries(V.gruplar.map(x=>[x.kod,x.agirlik]))};await kaydet();S='bilgi';yukle(A.id)}
async function sil(){if(confirm('Bu denetim kalıcı olarak silinsin mi?')){await api('denetim_sil',{id:A.id});yukle()}}
$('turSec').onchange=e=>{document.body.classList.remove('menuac');TUR=+e.target.value;try{localStorage.setItem('tur',TUR)}catch{}A=denTur()[0]||null;KONU='';S='panel';uygula();kanitlar().then(ciz)};
$('sec').onchange=e=>{document.body.classList.remove('menuac');A=V.denetimler.find(d=>d.id==e.target.value);uygula();kanitlar().then(ciz)};
const HS={baglanti:'HTTPS ve sertifika',yedek:'Veritabanı yedeği',panel:'Denetim özeti',bilgi:'Şirket, kapsam ve yöntem',soru:'Soru ve konu yönetimi',onem:'Skor ağırlıkları',kalite:'Cevap tutarlılık kontrolü',bulgu:'Bulgular ve aksiyon planı',aktakip:'Atama, termin ve Excel ile takip',guncelleme:'Sürüm denetimi ve güncelleme',kritik:'Kritik kontroller',karsi:'Önceki denetimle kıyas',uyum:'Standart eşleme sonuçları',esleme:'Kontrol–standart eşleme',turler:'Denetim türleri',erisim:'Tür bazlı yetkiler',kullanicilar:'Hesap ve roller',ayarlar:'Rapor ayarları',iz:'Değişiklik geçmişi',hesap:'Hesap ayarları'};
new MutationObserver((_,o)=>{const h=document.querySelector('#ic>h2');if(!h||h.querySelector('.hs'))return;o.disconnect();const sp=document.createElement('span');sp.className='hs';sp.textContent=HS[S]||(GR[S[0]]?'Soru değerlendirme':'');h.appendChild(sp);o.observe($('ic'),{childList:true})}).observe($('ic'),{childList:true});
new ResizeObserver(()=>document.documentElement.style.setProperty('--ht',$('top').offsetHeight+'px')).observe($('top'));
setInterval(()=>$('saat').textContent=new Date().toLocaleString('tr-TR',{dateStyle:'full',timeStyle:'medium'}),1000);
const git=s=>{document.body.classList.remove('menuac');S=s;ciz();scrollTo(0,0)};
function skor(l){const T={};l.forEach(q=>(T[q.konu]??=[]).push(q));let t=0,w=0,n=0,k=0;
 for(const qs of Object.values(T)){let a=0,b=0;qs.forEach(q=>{const c=A.c[q.id]?.cevap;if(!c)return;n++;if(c in PU){a+=PU[c]*AG[q.onem];b+=AG[q.onem];if(q.onem=='Kritik'&&PU[c]<=ES)k++}});if(b){const kw=qs[0].kw??3;t+=a/b*kw;w+=kw}}
 return{s:w?Math.round(t/w):null,n,k}}
const seviye=(s,k=0)=>s==null?['–','#566']:s>=80&&k<2?['Yeşil (İyi)','#3fb977']:s>=60?['Sarı (Geliştirilmeli)','#e0bd3a']:s>=40?['Turuncu (Zayıf)','#e8893a']:['Kırmızı (Kritik)','#e05252'];
const cubuk=s=>`<div class="cub"><i style="width:${s??0}%;background:${seviye(s)[1]}"></i></div>`;
function genel(){let t=0,w=0;for(const g in GR){const s=skor(V.sorular.filter(q=>q.kod[0]==g)).s;if(s!=null){const a=+(A.agirlik?.[g]??GR[g][1]);t+=s*a;w+=a}}return w?Math.round(t/w):null}
const konular=(g,T=V.sorular)=>[...new Set(T.filter(q=>!g||q.kod[0]==g).map(q=>q.konu))];
const sec=(l,v)=>l.map(o=>`<option ${o==v?'selected':''}>${o}</option>`).join('');
let MG=(()=>{try{return JSON.parse(localStorage.getItem('mg')||'{}')}catch{return{}}})();
function mgT(k,v){MG[k]=v;try{localStorage.setItem('mg',JSON.stringify(MG))}catch{}}
const IC={panel2:'<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',guncelleme:'<path d="M21 12a9 9 0 1 1-3-6.7M21 4v5h-5"/>',aktakip:'<path d="m9 11 3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>',panel:'<path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"/>',bilgi:'<path d="M4 21V5a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v16M14 9h5a1 1 0 0 1 1 1v11M3 21h18M8 8h2M8 12h2M8 16h2"/>',kritik:'<path d="M12 3 2 20h20zM12 10v5M12 18h.01"/>',karsi:'<path d="M7 4v16M7 4 3 8M7 4l4 4M17 20V4M17 20l-4-4M17 20l4-4"/>',uyum:'<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>',kalite:'<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',bulgu:'<path d="M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01"/>',ozet:'<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5M9 13h6M9 17h6"/>',iz:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',soru:'<path d="M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4"/>',onem:'<path d="M5 21V4M5 4h11l-2 4 2 4H5"/>',esleme:'<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',turler:'<path d="m12 3 9 5-9 5-9-5zM3 13l9 5 9-5"/>',erisim:'<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/>',kullanicilar:'<circle cx="9" cy="8" r="3.5"/><path d="M2 20c0-4 3-6 7-6s7 2 7 6M16 4.5a3.5 3.5 0 0 1 0 7M22 20c0-3-2-5-4.5-5.7"/>',ayarlar:'<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',yedek:'<path d="M12 4v11M7 11l5 5 5-5M4 20h16"/>'};
const ikon=k=>`<svg class="ik" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" width="17" height="17">${IC[k]||'<circle cx="12" cy="12" r="3"/>'}</svg>`;
const guncVar=()=>!(GUNC&&/tanımlı değil/.test(GUNC.hata||''));
// Sol menüde tek satır olan ekran grupları. Sekme: [durum, ad, rozet, rozet sınıfı]
const GRUP={
 sonuc:{ad:'Sonuçlar',izin:()=>true,sk:()=>[...Object.entries(GR).map(([g,x])=>[g+':deg',g+'. '+x[0],A?skor(V.sorular.filter(q=>q.kod[0]==g)).s??'–':'']),['kritik','Kritik kontroller',A?skor(V.sorular).k||'':'','u'],['karsi','Karşılaştırma'],...(esOn()?[['uyum','Standart uyumu']]:[])]},
 takip:{ad:'Takip ve kontrol',izin:()=>true,sk:()=>[['bulgu','Aksiyon planı',A?A.bulgu.length||'':''],['aktakip','Aksiyon takip',gecSay(),'u'],['kalite','Cevap kalite kontrolü',A?kaliteBul().length||'':'','u'],['iz','Değişiklik geçmişi']]},
 soru:{ad:'Soru yönetimi',genel:1,izin:()=>canManage(),sk:()=>[['soru','Sorular ve konular'],['onem','Önem dereceleri'],...(ESV()?[['esleme','Standart eşleme']]:[])]},
 ayar:{ad:'Ayarlar',genel:1,izin:()=>isAdmin(),sk:()=>[['kullanicilar','Kullanıcılar'],['erisim','Erişim yetkileri'],['turler','Denetim türleri'],['ayarlar','Rapor ayarları'],['baglanti','Güvenli bağlantı'],['yedek','Yedek'],...(guncVar()?[['guncelleme','Güncelleme',GUNC&&GUNC.yeni?'Yeni':'','u']]:[])]}},SONSK={};
const gecSay=()=>A?(A.bulgu||[]).filter(akGec).length||'':'';
const EKRAN={sonuc:'kritik karsi uyum',takip:'bulgu aktakip kalite iz',soru:'soru onem esleme',ayar:'kullanicilar erisim turler ayarlar baglanti yedek guncelleme'};
const grupBul=k=>k.endsWith(':deg')?'sonuc':Object.keys(EKRAN).find(g=>EKRAN[g].split(' ').includes(k));
const grupAc=g=>{const l=GRUP[g].sk();git(l.some(x=>x[0]==SONSK[g])?SONSK[g]:l[0][0])};
const rozet=(v,c='')=>v===''||v==null?'':`<small class="bd ${c}">${v}</small>`;
function sekmeler(){const k=grupBul(S),g=GRUP[k],b=document.body.classList;b.toggle('grp',!!g);b.toggle('genel',!!g?.genel);if(g)SONSK[k]=S;
 $('sekme').innerHTML=g?`<h2>${g.ad} <span class="hs">${HS[S]||'Skor ve değerlendirme'}</span></h2><nav class="sk" aria-label="${g.ad} sekmeleri">${g.sk().map(([d,ad,r,c])=>`<button ${S==d?'class="on" aria-current="page"':''} onclick="git('${d}')">${esc(ad)}${rozet(r,c)}</button>`).join('')}</nav>`:'';
 const n=$('sekme').querySelector('.sk'),o=n?.querySelector('.on');if(o)n.scrollLeft=o.offsetLeft-n.offsetLeft-20}
let SIS=null;async function sistem(h,k,f){h.innerHTML='<div class="b">Yükleniyor…</div>';try{SIS=await api('sistem',null,1)}catch{SIS=null}if(S!=k)return;h.innerHTML=SIS?f(SIS):'<div class="b">Bilgi alınamadı. Sayfayı yenileyin.</div>'}
const yedekEkran=h=>sistem(h,'yedek',x=>`<div class="b"><h3>Veritabanı yedeği</h3><p>Yedek; denetimleri, kanıt dosyalarını, kullanıcıları ve ayarları içerir. Müşteri verisi taşıdığı için güvenli bir yerde saklayın.</p><button class="p" onclick="location='/api/yedek'">Yedeği indir</button></div><div class="b"><h3>Otomatik yedek</h3><p>Her gün bir yedek alınır, son 14 yedek tutulur.</p><p>Sunucudaki klasör: <b>${esc(x.yedek)}</b></p><p>${x.kopya?`Ek kopya klasörü: <b>${esc(x.kopya)}</b>`:'Ek kopya klasörü tanımlı değil. Disk arızasına karşı arada bir yedeği indirip başka bir yerde saklayın.'}</p></div>`);
const baglanti=h=>sistem(h,'baglanti',x=>`<div class="b"><h3>Güvenli bağlantı (HTTPS)</h3><p>Durum: <b style="color:${x.https?'#3fb977':'#e8893a'}">${x.https?'Açık':'Kapalı'}</b></p>${x.https?`<p>Tarayıcı ile sunucu arasındaki veriler şifreleniyor. Eski http:// adresi kendiliğinden güvenli adrese yönlenir.</p>`:`<p>Kapalıyken parolalar ve denetim verileri yerel ağda şifrelenmeden gider.</p><ul><li>Adres ve port aynı kalır, yalnızca başına https:// gelir.</li><li>Tüm oturumlar kapanır, herkes yeniden giriş yapar.</li><li>Sertifikayı bilgisayarlara yükleyene kadar tarayıcı uyarı gösterir.</li></ul>`}<button class="${x.https?'':'p'}" onclick="httpsAyar(${x.https?0:1})">${x.https?'HTTPS’i kapat':'HTTPS’i aç'}</button></div>${x.https?`<div class="b"><h3>Tarayıcı uyarısını kaldırma</h3><p>Sertifikayı paneli kullanan her bilgisayara bir kez yükleyin.</p><p><button class="p" onclick="location='/api/sertifika'">Sertifikayı indir</button></p><p><b>Tek bilgisayar:</b> yönetici komut satırında, dosyanın bulunduğu klasörde: <code>certutil -addstore -f Root bt_denetim_sertifika.crt</code></p><p><b>Tüm bilgisayarlar (Active Directory):</b> Grup İlkesi → Bilgisayar Yapılandırması → İlkeler → Windows Ayarları → Güvenlik Ayarları → Ortak Anahtar İlkeleri → Güvenilen Kök Sertifika Yetkilileri → İçeri Aktar.</p>${x.bitis?`<p><small>Geçerli adresler: ${x.adlar.map(esc).join(', ')} · Son geçerlilik: ${esc(x.bitis)}</small></p>`:''}${x.ozel?'':`<p><button onclick="httpsAyar(1,1)">Sertifikayı yenile</button> <small>Sunucu adresi değiştiğinde veya süre dolarken kullanın.</small></p>`}</div>`:''}<p><small>Panele güvenli adresten girilemezse sunucunun kendisinde <b>http://localhost:${esc(x.port)}</b> adresi her zaman açılır; HTTPS buradan kapatılabilir.</small></p>`);
async function httpsAyar(ac,yenile){if(!confirm(yenile?'Yeni sertifika üretilecek. Sertifikayı yüklediğiniz bilgisayarlara yenisini de yüklemeniz gerekir. Devam edilsin mi?':ac?'HTTPS açılacak, tüm oturumlar kapanacak ve panel güvenli adreste yeniden açılacak. Tarayıcı ilk girişte uyarı gösterebilir. Devam edilsin mi?':'HTTPS kapatılacak, veriler ağda şifrelenmeden gidecek ve tüm oturumlar kapanacak. Devam edilsin mi?'))return;try{await api('https_ayar',{ac:!!ac,yenile:!!yenile})}catch{return}const yerel=['localhost','127.0.0.1','[::1]'].includes(location.hostname);location.href=(ac&&!(yerel&&location.protocol=='http:')?'https://':'http://')+location.host+'/'}
function menu(){const it=(k,ad,sag='',c='',ik=k)=>`<button class="it ${S==k?'on':''}" ${S==k?'aria-current="page"':''} onclick="git('${k}')" title="${esc(ad.replace(/<[^>]+>/g,''))}">${ad.includes('class="ch"')?'':ikon(ik)}<span>${ad}</span>${rozet(sag,c)}</button>`,
 gr=(g,ik,sag='',c='')=>{const on=grupBul(S)==g;return `<button class="it ${on?'on':''}" ${on?'aria-current="page"':''} onclick="grupAc('${g}')">${ikon(ik)}<span>${GRUP[g].ad}</span>${rozet(sag,c)}</button>`},
 mh=(ad,sag='')=>`<div class="mh">${ad}<small>${sag}</small></div>`,
 tm=A?skor(V.sorular):{n:0},T=V.sorular.length,yz=T?Math.round(100*tm.n/T):0,gec=gecSay();
 let h=mh('Denetim')+it('panel','Panel')+it('bilgi','Şirket bilgileri');
 h+=mh('Değerlendirme',A?'%'+yz:'')+Object.entries(GR).map(([g,x])=>{const l=V.sorular.filter(q=>q.kod[0]==g),n=A?skor(l).n:0,t=l.length&&n==l.length;return it(g,`<i class="ch">${g}</i>${esc(x[0])}`,t?`<span title="${n}/${l.length} cevaplandı">✓ ${n}</span>`:n+'/'+l.length,t?'ok':'')}).join('');
 h+=mh('Sonuç ve takip')+gr('sonuc','panel2',A?genel()??'':'')+gr('takip','aktakip',gec?gec+' geciken':'','u');
 h+=mh('Yönetici özeti')+it('ozet','Özet raporu',A?esc(A.durum||'Taslak'):'',A?.durum=='Onaylı'?'ok':'');
 if(canManage()||isAdmin())h+=mh('Yönetim')+(canManage()?gr('soru','soru'):'')+(isAdmin()?gr('ayar','ayarlar',GUNC&&GUNC.yeni?'Yeni sürüm':'','u'):'');
 $('menu').innerHTML=h;sekmeler();
 $('mfoot').innerHTML=A?`<span class="pl"><span class="t">Rapor</span><select ${canEdit()?'':'disabled'} onchange="durumDegis(this.value)" aria-label="Rapor durumu">${sec(['Taslak','İncelemede','Onaylı'],A.durum||'Taslak')}</select></span><button class="p" onclick="word()">Word</button><button onclick="excel()">Excel</button><button onclick="sunum()">Sunum</button>`:'';
 $('kul').innerHTML=`<button class="pl un ${S=='hesap'?'on':''}" onclick="git('hesap')" title="Hesabım"><b>${esc(U?.tam_ad||'Hesabım')}</b><small>${esc(U?.rol||'')}</small></button><button onclick="cikis()" title="Çıkış yap">Çıkış</button>`}
function bant(){const b=$('bant');if(!A){b.innerHTML='';return}const t=skor(V.sorular),T=V.sorular.length,y=T?Math.round(100*t.n/T):0;
 b.innerHTML=`<div class="bant"><div class="r1"><b>${esc(A.firma)}</b><span>${esc(A.tarih)}</span><span>${esc(A.durum||'Taslak')}${A.durum=='Onaylı'&&A.snap?' (soru seti '+esc(A.snap.tarih)+' itibarıyla sabit)':''}</span>${A.profil=='Hızlı'?'<span>Hızlı check-up</span>':''}<span>%${y} tamamlandı (${t.n}/${T})</span></div><div class="pist"><i style="width:${y}%"></i></div><div class="gr">${Object.entries(GR).map(([g])=>{const l=V.sorular.filter(q=>q.kod[0]==g),n=skor(l).n,p=l.length?Math.round(100*n/l.length):0;return `<span>${g}<span class="pist k"><i style="width:${p}%"></i></span>%${p}</span>`}).join('')}</div></div>`}
function ciz(){if(!['panel','bilgi','bulgu','kalite','ozet','aktakip','guncelleme','baglanti','yedek','soru','kritik','karsi','uyum','esleme','ayarlar','hesap','kullanicilar','turler','erisim','iz','onem'].includes(S)&&!GR[S[0]])S='panel';{const g=GRUP[grupBul(S)];if(g&&!g.izin())S='panel'}if(S=='uyum'&&!esOn())S='panel';$('turSec').innerHTML=V.turler.map(t=>`<option value="${t.id}" ${t.id==TUR?'selected':''}>${esc(t.ad)}</option>`).join('');$('sec').innerHTML=denTur().map(d=>`<option value="${d.id}" ${d===A?'selected':''}>${esc(d.firma)} (${esc(d.tarih)})</option>`).join('');
 menu();bant();const h=$('ic');$('yeniB').style.display=canEdit()?'':'none';if(!V.turler.length&&S!='hesap'){h.innerHTML='<div class="b">Henüz hiçbir denetim türüne yetkiniz yok. Lütfen yöneticinizle iletişime geçin.</div>';return}if(S=='soru')return sorular(h);if(S=='onem')return onemEkran(h);if(S=='erisim')return erisim(h);if(S=='turler')return turler(h);if(S=='hesap')return hesap(h);if(S=='esleme'){if(ESV())return esleme(h);S='soru';return ciz()}if(S=='ayarlar')return ayarlar(h);if(S=='guncelleme')return guncelleme(h);if(S=='baglanti')return baglanti(h);if(S=='yedek')return yedekEkran(h);if(S=='kullanicilar')return kullanicilar(h);if(!A){h.innerHTML='<div class="b">Başlamak için üstteki “+ Yeni denetim” düğmesine basın.</div>';return}
 (S.endsWith(':deg')?deg:{panel:panel,bilgi:bilgi,bulgu:bulgular,aktakip:aktakip,kalite:kalite,ozet:ozet,iz:izEkran,kritik:kritik,karsi:karsilastir,uyum:uyum}[S]||grup)(h);if((A.durum=='Onaylı'||!canEdit())&&S!='ozet')h.innerHTML=`<fieldset disabled style="border:0;padding:0;margin:0;min-width:0">${h.innerHTML}</fieldset>`}
const dogrulama=()=>{let n=0,d=0;V.sorular.forEach(q=>{const c=A.c[q.id];if(c&&c.cevap in PU){n++;if(c.kaynak=='Belge incelendi'||c.kaynak=='Teknik doğrulama')d++}});return n?Math.round(100*d/n):0};
const ESV=()=>V.tum.some(q=>q.nist||q.iso||q.cis),esOn=()=>(A?.esleme??'Evet')=='Evet'&&ESV(),refOn=()=>esOn()||V.sorular.some(q=>q.refm);
const stdText=q=>[...(esOn()?[q.nist,q.iso,q.cis&&'CIS '+q.cis]:[]),q.refm].filter(Boolean).join(' · ')||'–';
const stdHtml=q=>{const t=stdText(q);return t=='–'?'':`<div class="std">${esOn()?'Standart':'Referans'}: <b>${esc(t)}</b></div>`};
const stdBilgi=()=>(V.vars?.standartlar||[]).map(s=>`<div class="b"><b>${esc(s.ad)}</b><br><small>${esc(s.acilim)}</small><p>${esc(s.ozet)}</p><ul>${s.parcalar.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><p><small>${esc(s.okuma)}</small></p></div>`).join('')+`<p><small>${esc(V.vars?.standartNot||'')}</small></p>`;
const uyumKisa=()=>{const g={};V.sorular.forEach(q=>{const k=(q.nist||'').slice(0,2);if(NF[k])(g[k]??=[]).push(q)});return `<div class="b"><h3>Standart uyum (NIST CSF 2.0 fonksiyonları)</h3>${Object.keys(NF).filter(k=>g[k]).map(k=>{const r=sade(g[k]);return cizgi(NF[k]+' ('+r.n+'/'+r.N+')',r.s,seviye(r.s)[1])}).join('')||'<p>Eşlenmiş kontrol yok.</p>'}</div>`};
const olg=s=>s==null?'–':s<=20?1:s<=40?2:s<=60?3:s<=80?4:5;
function kartlar(){const g=genel(),t=skor(V.sorular),sv=seviye(g,t.k),T=V.sorular.length,ct=[['Genel skor',g??'–','/ 100',sv[1]],['Olgunluk',olg(g)+' / 5','1 (başlangıç) – 5 (optimize)',sv[1]],['Seviye',sv[0].split(' (')[0],(sv[0].split(' (')[1]||'').replace(')',''),sv[1]],['Kritik açık',t.k,'kritik kontrolde açık var',t.k?'#e05252':'#3fb977'],['Cevaplanan',t.n+' / '+T,'%'+(T?Math.round(100*t.n/T):0)+' tamamlandı','var(--v)'],['Doğrulanan cevap','%'+dogrulama(),'belge, ekran veya teknik kanıt',dogrulama()<50?'#e8893a':'#3fb977']];return `<div class="kp">${ct.map(([a,v,k,r])=>`<div class="b" style="--cc:${r}"><label>${a}</label><div class="n" style="color:${r}">${v}</div><small>${k}</small></div>`).join('')}</div>`}
const basliklar=()=>`<div class="b t"><table><tr><th>Başlık</th><th>Cevaplanan</th><th>Skor</th><th></th><th>Ağırlık</th><th>Seviye</th><th>Kritik açık</th></tr>${Object.entries(GR).map(([g,x])=>{const l=V.sorular.filter(q=>q.kod[0]==g),r=skor(l);return `<tr><td>${g}. ${x[0]}</td><td>${r.n}/${l.length}</td><td>${r.s??'–'}</td><td>${cubuk(r.s)}</td><td>%${A.agirlik?.[g]??x[1]}</td><td>${seviye(r.s,r.k)[0]}</td><td>${r.k}</td></tr>`}).join('')}</table></div>`;
const konuSkor=()=>konular().map(k=>({ad:k,kw:V.sorular.find(q=>q.konu==k)?.kw??3,...skor(V.sorular.filter(q=>q.konu==k))}));
function acikGit(id){const q=V.sorular.find(x=>x.id==id);if(!q)return;KONU=q.konu;git(q.kod[0])}
function panel(h){const t=skor(V.sorular),T=V.sorular.length,y=T?Math.round(100*t.n/T):0,tk=turOf(),
 ac=V.sorular.map(q=>({q,c:A.c[q.id]||{}})).filter(x=>x.c.cevap in PU&&PU[x.c.cevap]<100).map(x=>({...x,r:AG[x.q.onem]*(100-PU[x.c.cevap])})).sort((a,b)=>b.r-a.r).slice(0,8),
 kv=(a,b)=>`<div>${a}<small>${b}</small></div>`;
 h.innerHTML=`<h2>${esc(A.firma)}</h2><div class="g2"><div class="b"><h3>Denetim durumu</h3><small style="color:var(--s)">Son kayıt: ${esc(A.guncelleme||'–')}${A.guncelleyen?' · '+esc(A.guncelleyen):''}</small><div class="kv">${kv('Denetim türü',esc(tk.ad||''))}${kv('Rapor durumu',esc(A.durum||'Taslak'))}${kv('Tarih',esc(A.tarih||'–'))}${kv('Denetçi / ekip',esc(A.denetci||'–'))}${kv('Profil',esc(A.profil||'Tam'))}${kv('Soru / başlık',T+' soru · '+Object.keys(GR).length+' başlık')}</div></div>
 <div class="b"><h3>İlerleme</h3><small style="color:var(--s)">%${y} tamamlandı (${t.n}/${T})</small><p></p>${Object.entries(GR).map(([g,x])=>{const l=V.sorular.filter(q=>q.kod[0]==g),n=skor(l).n,p=l.length?Math.round(100*n/l.length):0;return cizgi(g+'. '+x[0],p,'var(--v)','%'+p)}).join('')}</div></div>
 ${kartlar()}${basliklar()}
 <div class="b"><h3>Öncelikli açıklar</h3>${ac.length?ac.map(({q,c})=>`<div class="lr" onclick="acikGit(${q.id})"><span class="tg t${q.onem}">${q.onem}</span><div><b>${esc(q.metin)}</b><br><small>${esc(q.kod)} · ${esc(String(q.konu).replace(/^[A-Z]\d+ · /,''))} · ${esc(c.cevap)}</small></div><span class="rt">puan ${PU[c.cevap]}</span></div>`).join(''):'<p style="color:var(--s)">Henüz puanı düşük bir cevap yok.</p>'}</div>
 <div class="b t"><h3>Konu skorları</h3><table><tr><th>Konu</th><th>Ağırlık</th><th>Skor</th><th></th><th>Seviye</th><th>Kritik açık</th></tr>${konuSkor().map(x=>`<tr><td>${esc(x.ad)}</td><td>${x.kw}</td><td>${x.s??'–'}</td><td style="min-width:90px">${cubuk(x.s)}</td><td>${seviye(x.s,x.k)[0]}</td><td>${x.k}</td></tr>`).join('')}</table></div>`}
const alan=(k,ad,tip='text')=>`<label>${ad}<input type="${tip}" value="${esc(A[k])}" onchange="A['${k}']=this.value;kaydet()"></label>`;
function bilgi(h){h.innerHTML=`<h2>Şirket ve denetim bilgileri</h2><div class="b g f">${alan('firma','Denetlenen şirket')}${alan('denetimSirketi','Denetim şirketi')}${alan('tarih','Denetim tarihi','date')}${alan('saati','Denetim saati','time')}${alan('denetci','Denetçi / ekip')}${alan('kapsam','Kapsam (lokasyon, sistem)')}${alan('kullanici','Çalışan / kullanıcı sayısı')}${alan('gorusulen','Görüşülen kişiler')}</div>
<div class="b g f">${Object.keys(GR).map(g=>`<label>${g} başlık ağırlığı (%)<input type="number" min="0" max="100" value="${A.agirlik?.[g]??GR[g][1]}" onchange="(A.agirlik??={})['${g}']=+this.value;kaydet()"></label>`).join('')}</div>${V.tum.some(q=>q.hizli)?`<div class="b f"><label>Denetim profili<select onchange="A.profil=this.value;kaydet();uygula();ciz()">${sec(['Tam','Hızlı'],A.profil||'Tam')}</select></label><p>Tam: tüm aktif sorular. Hızlı: yalnız hızlı check-up kapsamındaki sorular (kritik kontroller ve her konudan seçilmiş birkaç soru).</p></div>`:''}${ESV()?`<div class="b f"><label>Standartlara eşleme<select onchange="A.esleme=this.value;kaydet();ciz()"><option value="Hayır" ${esOn()?'':'selected'}>Yapılmasın</option><option value="Evet" ${esOn()?'selected':''}>Yapılsın</option></select></label><p>Yapılsın seçilirse sorular NIST CSF 2.0, ISO 27001:2022 ve CIS Controls v8.1 maddeleriyle eşlenir. Eşleme soru kartlarında, kritik kontroller özetinde, yönetici özetinde, “Standart uyum görünümü” ekranında, Word raporunda (Ek A ve Ek B) ve Excel çıktısında görünür.</p><details ${esOn()?'open':''}><summary>Standartlar kısaca: açılım ve sade özet</summary>${stdBilgi()}</details></div>`:''}<div class="b f"><label>Yöntem ve puanlama (rapora girer)<textarea rows="8" onchange="A.yontem=this.value;kaydet()">${esc(yontemMetin())}</textarea></label><label>Sınırlamalar ve gizlilik<textarea rows="4" onchange="A.sinirlama=this.value;kaydet()">${esc(A.sinirlama??V.vars.sinirlama)}</textarea></label></div>${canManage()?'<button onclick="sil()">Denetimi sil</button>':''}`}
let KONU='',FIL='';
const stil=c=>c?`border-left:6px solid ${RENK[c]};background:${RENK[c]}26`:'';
function yaz(id,k,v){(A.c[id]??={})[k]=v;kaydet();if(k=='cevap'){$('q'+id).style.cssText=stil(v);bant();menu();const r=skor(V.sorular.filter(q=>q.konu==KONU));$('durum').textContent=`${r.n} cevaplandı, skor ${r.s??'–'}`}}
const aciklama=()=>`<p>${Object.entries(RENK).map(([k,r])=>`<span class="et"><i style="background:${r}"></i>${k}</span>`).join('')}</p>`;
function grup(h){const ks=konular(S);if(!ks.includes(KONU))KONU=ks[0];const tum=V.sorular.filter(q=>q.konu==KONU),r=skor(tum),i=ks.indexOf(KONU);
 const l=tum.filter(q=>{const c=A.c[q.id]?.cevap;return FIL=='bos'?!c:FIL=='acik'?PU[c]<=50:true});
 h.innerHTML=`<h2>${S}. ${GR[S][0]}</h2><div class="b f"><label>Konu<select onchange="KONU=konular(S)[this.value];ciz()">${ks.map((k,n)=>{const l=V.sorular.filter(q=>q.konu==k);return `<option value="${n}" ${n==i?'selected':''}>${esc(k)} (${skor(l).n}/${l.length})</option>`}).join('')}</select></label>
 <p id="durum">${r.n} cevaplandı, skor ${r.s??'–'}</p><select style="width:auto" aria-label="Filtre" onchange="FIL=this.value;ciz()"><option value="">Tüm sorular</option><option value="bos" ${FIL=='bos'?'selected':''}>Cevaplanmamış</option><option value="acik" ${FIL=='acik'?'selected':''}>Açık olanlar (Kısmen ve altı)</option></select></div>${aciklama()}`+
 l.map(q=>{const c=A.c[q.id]||{},not=(f,ad,n)=>`<label>${ad}<textarea rows="${n}" onchange="yaz(${q.id},'${f}',this.value)">${esc(c[f])}</textarea></label>`;
 return `<div class="b soru" id="q${q.id}" style="${stil(c.cevap)}"><small>${esc(q.kod)} <b style="color:${q.onem=='Kritik'?'#ff9a9a':'inherit'}">${q.onem}</b></small><p>${esc(q.metin)}</p>${q.ipucu?`<p class="ip"><small>Kontrol ipucu: ${esc(q.ipucu)}</small></p>`:''}${stdHtml(q)}<label>Durum<select onchange="yaz(${q.id},'cevap',this.value)"><option value="">Seçin</option>${sec(Object.keys(RENK),c.cevap)}</select></label><label>Kanıt düzeyi<select onchange="yaz(${q.id},'kaynak',this.value)">${sec(['Müşteri beyanı','Belge incelendi','Teknik doğrulama'],c.kaynak||'Müşteri beyanı')}</select></label>${not('aciklama','Cevap / mevcut durum',4)}<div class="g">${not('kanit','Kanıt / doküman referansı',2)}${not('oneri','Bulgu / öneri',2)}</div><details><summary>Risk: etki × olasılık${(r=>r?` <span class="sv" style="background:${RRENK[r.sv]}">${r.sv} ${r.r}</span>`:'')(riskOf(q,c))}</summary><div class="g f"><label>Etki<select onchange="yaz(${q.id},'etki',this.value)"><option value="">Otomatik (önem)</option>${[1,2,3].map(v=>`<option value="${v}" ${c.etki==v?'selected':''}>${v} ${['Düşük','Orta','Yüksek'][v-1]}</option>`).join('')}</select></label><label>Olasılık<select onchange="yaz(${q.id},'olas',this.value)"><option value="">Otomatik (durum)</option>${[1,2,3].map(v=>`<option value="${v}" ${c.olas==v?'selected':''}>${v} ${['Düşük','Orta','Yüksek'][v-1]}</option>`).join('')}</select></label></div></details><div id="kd${q.id}">${kanitHtml(q.id)}</div><button onclick="aktar(${q.id})">Aksiyon planına aktar</button></div>`}).join('')+
 `<p>${i>0?`<button onclick="KONU=konular(S)[${i-1}];ciz();scrollTo(0,0)">Önceki konu</button> `:''}${i<ks.length-1?`<button class="p" onclick="KONU=konular(S)[${i+1}];ciz();scrollTo(0,0)">Sonraki konu</button>`:''}</p>`}
function aktar(id){const q=V.sorular.find(q=>q.id==id),c=A.c[id]||{};if(A.bulgu.some(b=>b.q==id))return alert('Bu soru zaten aksiyon planında.');A.bulgu.push({q:id,konu:q.konu,metin:c.oneri||q.metin,oncelik:q.onem,soruNo:q.kod,paket:paketBul(q.metin,c.oneri),efor:'O',kazanim:'Hızlı kazanım',durum:'Planlandı'});kaydet();alert('Aksiyon planına eklendi.')}
const ON=['Kritik','Önemli','Normal'];
const PAKETK=[['KVKK ve veri koruma programı',/KVKK|kişisel veri|VERBİS|hassas veri|veri sınıflandırma|veri sızıntı/i],
['İzleme, log ve zafiyet yönetimi',/SIEM|5651|log kay|log yönet|zafiyet|yama|olay müdahale|olay yönetimi|izleme/i],
['Ağ segmentasyonu ve güvenlik duvarı',/segment|VLAN|firewall|güvenlik duvarı|NVR|kamera|internetten erişime açık|DMZ/i],
['Kimlik, MFA ve ayrıcalıklı erişim',/MFA|çok faktörlü|2FA|ayrıcalıklı|yönetici hesap|tedarikçi|uzaktan erişim|yedeklere erişim/i],
['Süreklilik, yedeklilik ve felaket kurtarma',/felaket|\bDR\b|yedek|replikasyon|\bHA\b|failover|sanallaştırma|fiziksel sunucu|\bRTO\b|\bRPO\b|iş sürekliliği|hedef belirle|envanter/i],
['ERP kontrol ortamı ve değişiklik yönetimi',/ERP|test ve canlı|değişiklik|mükerrer|ana veri|yönetim raporları/i],
['Farkındalık ve eğitim',/eğitim|farkındalık|oltalama|simülasyon/i],
['Politika, yönetişim ve dokümantasyon',/politika|prosedür|doküman|strateji|risk yönetimi/i]];
const PSIRA=['Ağ segmentasyonu ve güvenlik duvarı','Kimlik, MFA ve ayrıcalıklı erişim','Süreklilik, yedeklilik ve felaket kurtarma','İzleme, log ve zafiyet yönetimi','KVKK ve veri koruma programı','ERP kontrol ortamı ve değişiklik yönetimi','Farkındalık ve eğitim','Politika, yönetişim ve dokümantasyon'],psi=a=>{const i=PSIRA.indexOf(a);return i<0?99:i};
function paketBul(m,x){for(const [ad,r] of PAKETK)if(r.test(m||''))return ad;for(const [ad,r] of PAKETK)if(r.test(x||''))return ad;return ''}
function paketler(){const m={};(A.bulgu||[]).forEach(b=>{const k=b.paket||'';(m[k]??=[]).push(b)});return Object.entries(m).map(([ad,l])=>({ad,n:l.length,oi:Math.min(...l.map(b=>{const i=ON.indexOf(b.oncelik);return i<0?9:i})),on:ON[Math.min(...l.map(b=>{const i=ON.indexOf(b.oncelik);return i<0?9:i}))]||'–',sorumlu:(l.find(b=>b.sorumlu)||{}).sorumlu||'',hedef:l.map(b=>b.hedef).filter(Boolean).sort()[0]||''})).sort((a,b)=>(a.ad===''?1:0)-(b.ad===''?1:0)||a.oi-b.oi||psi(a.ad)-psi(b.ad)||a.ad.localeCompare(b.ad,'tr'))}
const sirali=()=>{const o=paketler().map(p=>p.ad);return [...A.bulgu].sort((x,y)=>(o.indexOf(x.paket||'')-o.indexOf(y.paket||''))||ON.indexOf(x.oncelik)-ON.indexOf(y.oncelik))};
function paketOner(bildir){let n=0;(A.bulgu||[]).forEach(b=>{if(b.paket)return;const q=V.tum.find(x=>x.id==b.q),ad=paketBul(q?q.metin:'',(b.metin||'')+' '+(b.oneri||''));if(ad){b.paket=ad;n++}});if(n){kaydet();ciz()}if(bildir)alert(n?n+' aksiyona paket atandı. Paketleri gözden geçirin.':'Paketi boş aksiyon için eşleşen kural bulunamadı; paketi elle yazın.')}
function paketAta(i,k,v){const p=paketler()[i];if(!p)return;A.bulgu.forEach(b=>{if((b.paket||'')===p.ad)b[k]=v});kaydet();ciz()}
const RE={Kritik:3,'Önemli':2,Normal:1};
function riskOf(q,c){const p=PU[c.cevap];if(p==null||p>=100)return null;const ge=v=>[1,2,3].includes(+v)?+v:0,e=ge(c.etki)||RE[q.onem]||2,o=ge(c.olas)||(p<=ES?3:p<=50?2:1),r=e*o;return{e,o,r,p,sv:r>=7?'Yüksek':r>=4?'Orta':'Düşük'}}
const RRENK={Yüksek:'#e05252',Orta:'#e8893a',Düşük:'#e0bd3a'};
function ilkRisk(n=5){const L=[];V.sorular.forEach(q=>{const c=A.c[q.id]||{},r=riskOf(q,c);if(r&&r.p<=50)L.push({q,c,r})});L.sort((a,b)=>b.r.r-a.r.r||(b.q.kw||3)-(a.q.kw||3)||a.r.p-b.r.p||a.q.kod.localeCompare(b.q.kod,'tr',{numeric:true}));const sy={},o=[];for(const x of L){if((sy[x.q.konu]||0)>=2)continue;sy[x.q.konu]=(sy[x.q.konu]||0)+1;o.push(x);if(o.length>=n)break}return o}
function riskKutu(){const l=ilkRisk();if(!l.length)return '';return `<div class="b t"><h3>İlk 5 risk</h3><p><small>Risk = etki × olasılık (1–9). Varsayılan etki sorunun önemine, olasılık cevap durumuna göre gelir; soru kartındaki “Risk” bölümünden değiştirilebilir. Eşit puanlarda konu ağırlığı ve zayıflık sıralar; her konudan en çok 2 risk alınır.</small></p><table><tr><th>No</th><th>Kontrol</th><th>Durum</th><th>Risk</th></tr>${l.map(({q,c,r})=>{const b=(A.bulgu||[]).find(x=>x.q==q.id);return `<tr><td>${esc(q.kod)}</td><td>${esc(q.metin)}${b&&b.paket?`<br><small>Paket: ${esc(b.paket)}</small>`:''}</td><td>${esc(c.cevap)}</td><td><span class="sv" style="background:${RRENK[r.sv]}">${r.sv} ${r.r}</span><br><small>etki ${r.e} × olasılık ${r.o}</small></td></tr>`}).join('')}</table></div>`}
function bul(i,k,v){A.bulgu[i][k]=v;kaydet();ciz()}
const YENI="A.bulgu.push({oncelik:'Önemli',efor:'O',kazanim:'Hızlı kazanım',durum:'Planlandı'});kaydet();ciz()";
function kes(t,n){if(t.length<=n)return t;const k=t.slice(0,n),i=Math.max(k.lastIndexOf('. '),k.lastIndexOf('\n'));return(i>n*.6?k.slice(0,i+1):k.slice(0,k.lastIndexOf(' ')))+' …'}
function taslakAksiyon(onemler,sessiz){let n=0;V.sorular.forEach(q=>{const c=A.c[q.id]||{},p=PU[c.cevap];if(p==null||p>25||!onemler.includes(q.onem)||A.bulgu.some(b=>b.q==q.id))return;const o=c.oneri||'',m=o.match(/Öneri:\s*([\s\S]*)$/),bl=o.match(/Bulgu:\s*([\s\S]*?)(?:\n\s*Öneri:|$)/);A.bulgu.push({q:q.id,konu:q.konu,soruNo:q.kod,metin:kes((bl?bl[1]:c.aciklama||q.metin).trim(),900),oneri:kes((m?m[1]:o).trim(),900),oncelik:q.onem,paket:paketBul(q.metin,o),hedef:'',efor:'O',kazanim:q.onem=='Kritik'?'Dayanıklılık':'Hızlı kazanım',durum:'Planlandı',sorumlu:''});n++});if(sessiz)return n;kaydet();ciz();alert(n?n+' taslak aksiyon eklendi. Sorumlu ve hedef tarih henüz belli değilse boş bırakabilirsiniz; raporda “Belirlenecek” yazar.':'Eklenecek yeni açık yok.')}
function planSil(){const n=(A.bulgu||[]).length;if(!n)return alert('Aksiyon planı zaten boş.');if(!confirm(n+' aksiyonun tümü silinsin mi? Girdiğiniz sorumlu, tarih ve durum bilgileri de silinir. Bu işlem geri alınamaz.'))return;A.bulgu=[];kaydet();ciz()}
function planYenile(){const n=(A.bulgu||[]).length;if(!confirm((n?n+' mevcut aksiyon (sorumlu, tarih ve durumlar dahil) silinecek ve ':'')+'planı güncel Kritik ve Önemli açıklardan yeniden oluşturulacak. Devam edilsin mi?'))return;A.bulgu=[];const e=taslakAksiyon(['Kritik','Önemli'],true);kaydet();ciz();alert(e+' aksiyon oluşturuldu. Paketleri öner düğmesiyle paketleyebilirsiniz.')}
function planGuncelle(){if(!confirm('Mevcut aksiyonlarınız (sorumlu, tarih, durum) korunur. Kapanan açıkların aksiyonları kaldırılır, önceliği değişenler güncellenir, yeni açıklar eklenir. Devam edilsin mi?'))return;let ys=0,kp=0;A.bulgu=(A.bulgu||[]).filter(b=>{if(!b.q)return true;const q=V.sorular.find(x=>x.id==b.q),p=q?PU[(A.c[q.id]||{}).cevap]:null;if(!q||p==null||p>25){if(b.durum=='Tamamlandı')return true;kp++;return false}if(b.oncelik!=q.onem){b.oncelik=q.onem;ys++}return true});const ek=taslakAksiyon(['Kritik','Önemli'],true);kaydet();ciz();alert(ys+' aksiyonun önceliği güncellendi, '+kp+' aksiyon (kapanan veya kapsam dışı açık) kaldırıldı, '+ek+' yeni aksiyon eklendi.')}
let AKP=null,AKD=null,AKS=new Set(),AKF='';
function aidAta(a){a=a||A;if(!a||!a.bulgu)return 0;let m=0;a.bulgu.forEach(b=>{const k=+String(b.aid||'').replace(/\D/g,'');if(k>m)m=k});let n=0;a.bulgu.forEach(b=>{if(!b.aid){b.aid='AK-'+String(++m).padStart(3,'0');n++}});return n}
const akKisiler=()=>[...new Set([...(V.kisiler||[]),...(A.bulgu||[]).map(b=>b.sorumlu).filter(Boolean)])].sort((a,b)=>a.localeCompare(b,'tr'));
const akKapali=b=>b.durum=='Tamamlandı'||b.durum=='İptal',akBugun=()=>new Date().toLocaleDateString('sv'),akGec=b=>!akKapali(b)&&!!b.hedef&&b.hedef<akBugun();
const akEnIyi=()=>Object.keys(PU).sort((a,b)=>PU[b]-PU[a])[0]||'';
function akSet(aid,k,v){const b=A.bulgu.find(x=>x.aid==aid);if(!b)return;if(k=='tamam')v=v===''?'':Math.max(0,Math.min(100,+v||0));b[k]=v;if(k=='durum'&&v=='Tamamlandı'){if(!(b.tamam>=100))b.tamam=100;if(!b.tamTarih)b.tamTarih=akBugun()}kaydet();ciz()}
function akSecim(aid,on){on?AKS.add(aid):AKS.delete(aid)}
function akHepsi(on,l){l.forEach(aid=>on?AKS.add(aid):AKS.delete(aid));ciz()}
function akToplu(){const s=$('tpS').value.trim(),t=$('tpT').value,d=$('tpD').value,L=A.bulgu.filter(b=>AKS.has(b.aid));if(!L.length)return alert('Önce tablodan aksiyon seçin.');if(!s&&!t&&!d)return alert('Sorumlu, termin veya durumdan en az birini doldurun.');
 if(!confirm(L.length+' aksiyona şu değişiklikler uygulanacak:'+(s?'\nSorumlu: '+s:'')+(t?'\nTermin: '+t:'')+(d?'\nDurum: '+d:'')+'\nDevam edilsin mi?'))return;
 L.forEach(b=>{if(s)b.sorumlu=s;if(t)b.hedef=t;if(d){b.durum=d;if(d=='Tamamlandı'){if(!(b.tamam>=100))b.tamam=100;if(!b.tamTarih)b.tamTarih=akBugun()}}});AKS.clear();kaydet();ciz()}
async function akIndir(){if(!A.bulgu.length)return alert('Aksiyon planı boş. Önce aksiyon ekleyin veya taslak üretin.');aidAta();await kaydet();location='/api/aksiyon_excel?id='+A.id}
async function akSec(el){let f=el.files[0];if(!f)return;AKP=null;AKD=null;try{const b=await dosyaB64(el);await kuyruk;const r=await api('aksiyon_onizle',{denetim:A.id,dosya:b});AKD={dosya:b,ad:f.name,den:A.id};AKP=r}catch(e){if(e)alert(e)}el.value='';ciz()}
function akVazgec(){AKP=null;AKD=null;ciz()}
async function akUygula(){if(!AKP||!AKD||AKP.hatalar.length||AKD.den!=A.id)return;const c=AKP.cevaplar.length;if(!confirm('Önizlemedeki değişiklikler denetime işlenecek: '+AKP.degisenAksiyon+' aksiyon, '+c+' soru cevabı. Genel skor '+(AKP.skor.once??'–')+' → '+(AKP.skor.sonra??'–')+'.\nİşlem “Geri al” ile geri alınabilir. Devam edilsin mi?'))return;
 try{await kuyruk;const r=await api('aksiyon_uygula',{denetim:A.id,surum:A.surum,dosya:AKD.dosya,ad:AKD.ad});if(r.cakisma){alert('Bu denetim başka bir pencerede değişti. Sayfa yenilenecek; dosyayı yeniden seçin.');location.reload();return}AKP=null;AKD=null;await yukle(A.id);alert('Uygulandı: '+r.rapor.degisenAksiyon+' aksiyon güncellendi, '+r.rapor.cevaplar.length+' soru cevabı işlendi. Genel skor '+(r.rapor.skor.once??'–')+' → '+(r.rapor.skor.sonra??'–')+'.')}catch(e){if(e)alert(e)}}
async function akGeri(bid){if(!confirm('Parti '+bid+' geri alınsın mı? Bu işlemle değişen soru cevapları ve aksiyon bilgileri eski haline döner; sonradan elle değiştirdiğiniz alanlara dokunulmaz.'))return;
 try{await kuyruk;const r=await api('aksiyon_geri',{denetim:A.id,surum:A.surum,bid});if(r.cakisma){alert('Bu denetim başka bir pencerede değişti. Sayfa yenilenecek.');location.reload();return}await yukle(A.id);alert('Geri alındı.'+(r.uyusmayan?' '+r.uyusmayan+' alan sonradan değiştirildiği için dokunulmadı.':''))}catch(e){if(e)alert(e)}}
const akOk=(e,y)=>`<td>${esc(e===''||e==null?'boş':e)}</td><td>${esc(y===''||y==null?'boş':y)}</td>`;
function akOnizHtml(){const p=AKP;if(!p||!AKD||AKD.den!=A.id)return'';const s=p.skor||{},fark=(s.sonra!=null&&s.once!=null)?s.sonra-s.once:0,hata=p.hatalar.length;
 const bs=Object.entries(s.baslik||{}).filter(([g,v])=>v[0]!==v[1]);
 return `<div class="b" style="border-color:${hata?'#e05252':'var(--v)'}"><h3>İçe aktarma önizlemesi — ${esc(AKD.ad)}</h3><p><small>Henüz hiçbir şey kaydedilmedi. Aşağıdaki değişiklikleri inceleyip onaylayın veya vazgeçin.</small></p>
 ${hata?`<p style="color:#ff9a9a"><b>${hata} hata var; düzeltilmeden uygulanamaz.</b></p><table><tr><th>Satır</th><th>Aksiyon</th><th>Hata</th></tr>${p.hatalar.slice(0,100).map(x=>`<tr><td>${x.satir||''}</td><td>${esc(x.aid)}</td><td>${esc(x.mesaj)}</td></tr>`).join('')}</table>`:`
 <div class="kp" style="grid-template-columns:repeat(4,minmax(0,1fr))"><div class="b"><label>Değişen aksiyon</label><div class="n">${p.degisenAksiyon}</div><small>${p.toplamSatir} satırdan</small></div><div class="b"><label>Değişen soru cevabı</label><div class="n">${p.cevaplar.length}</div><small>tamamlanan aksiyonlardan</small></div><div class="b"><label>Genel skor</label><div class="n">${s.once??'–'} → ${s.sonra??'–'}</div><small>${fark>0?'+'+fark:fark<0?fark:'değişmiyor'}</small></div><div class="b"><label>Kritik açık</label><div class="n">${s.kritikOnce??'–'} → ${s.kritikSonra??'–'}</div><small>kritik kontrolde</small></div></div>`}
 ${p.uyarilar.length?`<p><b>Uyarılar</b></p><ul>${p.uyarilar.slice(0,40).map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`:''}
 ${!hata&&bs.length?`<p><b>Başlık skorları</b></p><table><tr><th>Başlık</th><th>Önce</th><th>Sonra</th></tr>${bs.map(([g,v])=>`<tr><td>${g}. ${esc((GR[g]||[g])[0])}</td><td>${v[0]??'–'}</td><td>${v[1]??'–'}</td></tr>`).join('')}</table>`:''}
 ${!hata&&p.cevaplar.length?`<p><b>Cevabı değişecek sorular</b></p><table><tr><th>Soru</th><th>Konu</th><th>Aksiyon</th><th>Mevcut cevap</th><th>Yeni cevap</th></tr>${p.cevaplar.map(x=>`<tr><td>${esc(x.kod)}</td><td>${esc(String(x.konu).replace(/^[A-Z]\d+ · /,''))}</td><td>${esc(x.aid)}</td><td>${esc(x.eski||'boş')}${x.pe!=null?' ('+x.pe+')':''}</td><td><b>${esc(x.yeni)}</b>${x.py!=null?' ('+x.py+')':''}</td></tr>`).join('')}</table>`:''}
 ${!hata&&p.degisimler.length?`<p><b>Aksiyon alanları</b> <small>(${p.degisimler.length} değişiklik${p.degisimler.length>200?', ilk 200 gösteriliyor':''})</small></p><table><tr><th>Aksiyon</th><th>Soru</th><th>Alan</th><th>Eski</th><th>Yeni</th></tr>${p.degisimler.slice(0,200).map(x=>`<tr><td>${esc(x.aid)}</td><td>${esc(x.soru)}</td><td>${esc(x.alan)}</td>${akOk(x.eski,x.yeni)}</tr>`).join('')}</table>`:''}
 ${!hata&&!p.degisimler.length&&!p.cevaplar.length?'<p>Dosyada uygulanacak bir değişiklik yok.</p>':''}
 <p>${!hata&&(p.degisimler.length||p.cevaplar.length)?'<button class="p" onclick="akUygula()">Onayla ve uygula</button> ':''}<button onclick="akVazgec()">Vazgeç</button></p></div>`}
function aktakip(h){if(aidAta())kaydet();const L=A.bulgu||[],ac=L.filter(b=>!akKapali(b)),gec=L.filter(akGec).length,tm=L.filter(b=>b.durum=='Tamamlandı').length,dv=L.filter(b=>b.durum=='Devam ediyor').length,at=ac.filter(b=>!b.sorumlu).length,tr=ac.filter(b=>!b.hedef).length,
 ort=L.length?Math.round(L.reduce((t,b)=>t+(b.durum=='Tamamlandı'?100:+b.tamam||0),0)/L.length):0,
 kt=[['Toplam aksiyon',L.length,'%'+ort+' ortalama tamamlanma','var(--v)'],['Tamamlanan',tm,'aksiyon','#3fb977'],['Devam eden',dv,'aksiyon','#e0bd3a'],['Geciken',gec,'termini geçmiş, açık','#e05252'],['Sorumlusuz',at,'açık aksiyon','#e8893a'],['Termin yok',tr,'açık aksiyon','#e8893a']],
 f=L.filter(b=>!AKF||(AKF=='acik'&&!akKapali(b))||(AKF=='gec'&&akGec(b))||(AKF=='sorumlusuz'&&!akKapali(b)&&!b.sorumlu)||(AKF=='tam'&&b.durum=='Tamamlandı')),ids=f.map(b=>b.aid),en=akEnIyi(),
 gcm=[...(A.aksGecmis||[])].reverse(),son=gcm.find(x=>x.durum=='Uygulandı');
 h.innerHTML=`<h2>Aksiyon takip</h2><div class="kp">${kt.map(([a,v,k,r])=>`<div class="b" style="--cc:${r}"><label>${a}</label><div class="n" style="color:${r}">${v}</div><small>${k}</small></div>`).join('')}</div>
 <div class="b"><h3>Excel ile takip</h3><p><small>Aksiyon listesini Excel olarak alın, sorumlu ve termin girin; çalışma ilerledikçe durum, tamamlanma ve yapılan işi güncelleyip dosyayı geri yükleyin. Yükleme sonrası önce <b>önizleme</b> görürsünüz; onayladığınızda “Tamamlandı” aksiyonlar ilgili sorunun cevabına işlenir, skor ve tüm raporlar bu cevaplardan otomatik hesaplanır.</small></p>
 <button class="p" onclick="akIndir()">Excel olarak indir</button> <label style="display:inline-block"><span class="ab" style="cursor:pointer;display:inline-block;border:1px solid var(--c);border-radius:5px;padding:7px 9px">Doldurulmuş Excel’i içe aktar…</span><input type="file" accept=".xlsx" style="display:none" onchange="akSec(this)"></label></div>
 ${akOnizHtml()}
 <div class="b"><h3>Toplu atama</h3><div class="g f"><label>Sorumlu<input id="tpS" list="kisiler" placeholder="Listeden seçin veya yazın"></label><label>Termin<input id="tpT" type="date"></label><label>Durum<select id="tpD"><option value="">(değiştirme)</option>${sec(['Planlandı','Devam ediyor','Tamamlandı','Ertelendi','İptal'],'')}</select></label></div><p><button class="p" onclick="akToplu()">Seçili ${AKS.size} aksiyona uygula</button> <small>Aşağıdaki tabloda aksiyonları işaretleyin; boş bıraktığınız alan değişmez.</small></p></div>
 <datalist id="kisiler">${akKisiler().map(k=>`<option value="${esc(k)}">`).join('')}</datalist>
 <div class="b t"><div class="f" style="margin-bottom:8px"><select style="width:auto" aria-label="Filtre" onchange="AKF=this.value;ciz()"><option value="">Tüm aksiyonlar</option>${[['acik','Açık olanlar'],['gec','Geciken'],['sorumlusuz','Sorumlusuz (açık)'],['tam','Tamamlanan']].map(([k,a])=>`<option value="${k}" ${AKF==k?'selected':''}>${a}</option>`).join('')}</select></div>
 <table><tr><th><input type="checkbox" aria-label="Tümünü seç" ${ids.length&&ids.every(i=>AKS.has(i))?'checked':''} onchange='akHepsi(this.checked,${JSON.stringify(ids)})'></th><th>No</th><th>Soru</th><th>Bulgu / aksiyon</th><th>Sorumlu</th><th>Termin</th><th>Durum</th><th>%</th><th>Hedef cevap</th></tr>
 ${f.map(b=>`<tr style="${akGec(b)?'background:#e0525214':''}"><td><input type="checkbox" ${AKS.has(b.aid)?'checked':''} onchange="akSecim('${b.aid}',this.checked)"></td><td style="white-space:nowrap">${esc(b.aid)}</td><td style="white-space:nowrap">${esc(b.soruNo||'')}<br><small>${esc(b.oncelik||'')}</small></td><td style="min-width:260px">${esc(kes(b.oneri||b.metin||'',160))}${b.paket?`<br><small>Paket: ${esc(b.paket)}</small>`:''}${b.uyg?`<br><small>Cevaba işlendi: ${esc(b.uyg)}</small>`:''}</td>
 <td><input list="kisiler" value="${esc(b.sorumlu)}" style="min-width:120px" onchange="akSet('${b.aid}','sorumlu',this.value)"></td><td><input type="date" value="${esc(b.hedef)}" onchange="akSet('${b.aid}','hedef',this.value)">${akGec(b)?'<br><small style="color:#ff9a9a">gecikti</small>':''}</td>
 <td><select onchange="akSet('${b.aid}','durum',this.value)">${sec(['Planlandı','Devam ediyor','Tamamlandı','Ertelendi','İptal'],b.durum)}</select></td><td><input type="number" min="0" max="100" style="width:64px" value="${b.tamam??''}" onchange="akSet('${b.aid}','tamam',this.value)"></td>
 <td>${b.q?`<select onchange="akSet('${b.aid}','hedefCevap',this.value)"><option value="">Otomatik (${esc(en)})</option>${sec(Object.keys(PU),b.hedefCevap)}</select>`:'–'}</td></tr>`).join('')||'<tr><td colspan=9>Gösterilecek aksiyon yok. Önce “Aksiyon planı” ekranından aksiyon ekleyin veya taslak üretin.</td></tr>'}</table></div>
 <div class="b t"><h3>İçe aktarma geçmişi ve geri alma</h3><table><tr><th>Parti</th><th>Zaman</th><th>Kullanıcı</th><th>Dosya</th><th>Aksiyon</th><th>Cevap</th><th>Genel skor</th><th>Durum</th><th></th></tr>
 ${gcm.map(x=>`<tr><td>${x.bid}</td><td>${esc(x.zaman)}</td><td>${esc(x.kullanici)}</td><td>${esc(x.dosya)}</td><td>${x.nAk}</td><td>${x.nCevap}</td><td>${x.skorOnce??'–'} → ${x.skorSonra??'–'}</td><td>${esc(x.durum)}${x.geriZaman?'<br><small>'+esc(x.geriZaman+' '+(x.geriKullanici||''))+'</small>':''}</td><td>${son&&son.bid==x.bid?`<button onclick="akGeri(${x.bid})">Geri al</button>`:''}</td></tr>`).join('')||'<tr><td colspan=9>Henüz içe aktarma yapılmadı.</td></tr>'}</table><p><small>Yalnızca en son uygulanan işlem geri alınabilir; daha eskisini geri almak için önce yenisini geri alın. Tablodan yapılan elle durum değişiklikleri cevaba işlenmez; cevaba işleme Excel içe aktarma ile yapılır.</small></p></div>`}
function bulgular(h){const pk=paketler();h.innerHTML=`<h2>Aksiyon planı</h2><button class="p" onclick="${YENI}">Aksiyon ekle</button> <button onclick="taslakAksiyon(['Kritik'])">Kritik açıklardan taslak üret</button> <button onclick="taslakAksiyon(['Kritik','Önemli'])">Kritik ve önemli açıklardan taslak üret</button> <button onclick="paketOner(true)">Paketleri öner</button> <button onclick="planGuncelle()">Planı güncelle</button> <button onclick="planYenile()">Tümünü sil ve yeniden oluştur</button> <button onclick="planSil()">Tümünü sil</button><p><small>Taslak aksiyonlar, zayıf veya yok cevaplı sorulardan bulgu ve önerileriyle oluşturulur. Sorumlu ve hedef tarih belli değilse boş bırakılabilir; raporlarda “Belirlenecek” yazar. “Planı güncelle” girdiğiniz sorumlu ve tarihleri korur; “Tümünü sil ve yeniden oluştur” sıfırdan başlar. Aynı kök nedene bağlı aksiyonlar “paket” altında toplanır.</small></p><datalist id="pkl">${PAKETK.map(x=>`<option value="${esc(x[0])}">`).join('')}</datalist>`+(pk.length?`<div class="b t"><h3>Aksiyon paketleri</h3><p><small>Sorumlu ve hedef tarihi paket satırından girince paketteki tüm aksiyonlara uygulanır.</small></p><table><tr><th>Paket</th><th>Aksiyon</th><th>Öncelik</th><th>Sorumlu</th><th>Hedef tarih</th></tr>${pk.map((p,i)=>`<tr><td>${esc(p.ad||'Paketsiz')}</td><td>${p.n}</td><td>${p.on}</td><td><input value="${esc(p.sorumlu)}" onchange="paketAta(${i},'sorumlu',this.value)"></td><td><input type="date" value="${esc(p.hedef)}" onchange="paketAta(${i},'hedef',this.value)"></td></tr>`).join('')}</table></div>`:'')+sirali().map(b=>{const i=A.bulgu.indexOf(b),f=(k,ad,t='text')=>`<label>${ad}<input type="${t}" value="${esc(b[k])}" onchange="bul(${i},'${k}',this.value)"></label>`,s=(k,ad,l)=>`<label>${ad}<select onchange="bul(${i},'${k}',this.value)">${sec(l,b[k])}</select></label>`;
 return `<div class="b"><div class="g f"><label>Paket<input list="pkl" value="${esc(b.paket)}" onchange="bul(${i},'paket',this.value)"></label>${f('konu','Başlık / konu')}${f('soruNo','İlgili soru no')}${f('metin','Bulgu / risk')}${f('oneri','Önerilen aksiyon')}${s('oncelik','Öncelik',ON)}${f('sorumlu','Sorumlu')}${f('hedef','Hedef tarih','date')}${s('efor','Efor (D/O/Y)',['D','O','Y'])}${s('kazanim','Kazanım türü',['Hızlı kazanım','Dayanıklılık','Stratejik'])}${s('durum','Durum',['Planlandı','Devam ediyor','Tamamlandı','Ertelendi','İptal'])}</div><button onclick="if(confirm('Aksiyon silinsin mi?')){A.bulgu.splice(${i},1);kaydet();ciz()}">Sil</button></div>`}).join('')}
function halka(v){return `<svg viewBox="0 0 42 42" width="180" role="img" aria-label="Genel skor ${v??'yok'}"><circle cx="21" cy="21" r="15.9" fill="none" stroke="var(--c)" stroke-width="5"/><circle cx="21" cy="21" r="15.9" fill="none" stroke="${seviye(v,skor(V.sorular).k)[1]}" stroke-width="5" stroke-dasharray="${v??0} 100" transform="rotate(-90 21 21)"/><text x="21" y="24" text-anchor="middle" font-size="9" fill="var(--m)">${v??'–'}</text></svg>`}
const cizgi=(ad,v,r,yazi)=>`<div class="cz"><span>${esc(ad)}</span><div class="cub"><i style="width:${v??0}%;background:${r}"></i></div><b>${yazi??v??'–'}</b></div>`;
function dagilim(Q=V.sorular){const n=Q.length,l=Object.keys(RENK).map(k=>[k,Q.filter(q=>A.c[q.id]?.cevap==k).length,RENK[k]]);l.push(['Cevaplanmadı',n-l.reduce((t,x)=>t+x[1],0),'var(--c)']);return l.map(([k,a,r])=>cizgi(k,n?100*a/n:0,r,a)).join('')}
function radar(){const rg=Object.keys(GR).find(g=>GR[g][2]),d=rg?konular(rg):[],n=d.length;if(n<3)return'';const nk=(i,r)=>[150+r*Math.sin(2*Math.PI*i/n),110-r*Math.cos(2*Math.PI*i/n)],cok=f=>d.map((k,i)=>nk(i,f(k)).join()).join(' ');
 return `<svg viewBox="0 0 300 225" style="width:100%;max-width:420px">${[20,40,60,80].map(r=>`<polygon points="${cok(()=>r)}" fill="none" stroke="var(--c)"/>`).join('')}<polygon points="${cok(k=>.8*(skor(V.sorular.filter(q=>q.konu==k)).s??0))}" fill="#38b6c455" stroke="#38b6c4" stroke-width="2"/>${d.map((k,i)=>{const [x,y]=nk(i,96);return `<text x="${x}" y="${y}" text-anchor="middle" font-size="10" fill="var(--m)">${esc(k.split(' ')[0])}</text>`}).join('')}</svg><p>${d.map(esc).join('<br>')}</p>`}
async function word(){await kuyruk;location='/api/word?id='+A.id}
async function sunum(){await kuyruk;location='/api/pptx?id='+A.id}
function deg(h){const g=S[0],Q=V.sorular.filter(q=>q.kod[0]==g),r=skor(Q),d=A.dg?.[g]||{},ks=konular(g).map(k=>({ad:k,...skor(V.sorular.filter(q=>q.konu==k))})),
 acik=Q.map(q=>({q,c:A.c[q.id]||{}})).filter(x=>x.q.onem=='Kritik'&&PU[x.c.cevap]<=ES),
 yz=(f,ad)=>`<label>${ad}<textarea rows="6" onchange="((A.dg??={})['${g}']??={})['${f}']=this.value;kaydet()">${esc(d[f])}</textarea></label>`;
 h.innerHTML=`<h2>${g}. ${GR[g][0]}: değerlendirme</h2><div class="g"><div class="b">${halka(r.s)}<p>${seviye(r.s,r.k)[0]}${r.k>=2&&r.s>=80?' (kritik açık nedeniyle sınırlandı)':''}. ${r.n} / ${Q.length} soru cevaplandı.</p></div><div class="b"><h3>Cevap dağılımı</h3>${dagilim(Q)}</div></div>
 <div class="b"><h3>Konu skorları</h3>${ks.map(x=>cizgi(x.ad,x.s,seviye(x.s,x.k)[1])).join('')}</div>
 <div class="b t"><h3>Kritik açıklar (${acik.length})</h3>${acik.length?`<table>${acik.map(({q,c})=>`<tr><td style="border-left:5px solid ${RENK[c.cevap]}">${esc(q.kod)}<br>${c.cevap}</td><td>${esc(q.metin)}<br><small>${esc(c.oneri||c.aciklama)}</small></td></tr>`).join('')}</table>`:'<p>Kritik açık yok.</p>'}</div>
 <div class="b"><button class="p" ${kilit()} onclick="dgTaslak('${g}')">Taslak yaz (boş alanları doldur)</button> <button ${kilit()} onclick="dgTaslak('${g}',1)">Yeniden yaz (üzerine yazar)</button> <button ${kilit()} onclick="dgTaslakHepsi()">Tüm başlıklar için boş alanları doldur</button><p><small>Taslak, bu başlıktaki cevaplardan, kritik açıklardan ve konu skorlarından üretilir. Mutlaka gözden geçirip kendi denetçi görüşünüzle düzenleyin.</small></p></div>
 <div class="b f">${yz('gorus','Denetçi değerlendirmesi')}${yz('risk','Risk yorumu')}${yz('oneri','Öneri')}</div>`}
function dgMetin(g){
 const Q=V.sorular.filter(q=>q.kod[0]==g),r=skor(Q),ad=GR[g][0],lv=seviye(r.s,r.k)[0].split(' (')[0],tur=s=>(s||'').replace(/\s+/g,' ').trim();
 const ks=konular(g).map(k=>({k,kod:k.split(' · ')[0],ad:k.split(' · ')[1]||k,...skor(V.sorular.filter(q=>q.konu==k))})).filter(x=>x.s!=null).sort((a,b)=>a.s-b.s);
 const cv=Q.map(q=>({q,c:A.c[q.id]||{}})),ans=cv.filter(x=>x.c.cevap&&PU[x.c.cevap]!=null),kn=ans.filter(x=>x.c.kaynak=='Belge incelendi'||x.c.kaynak=='Teknik doğrulama').length,kp=ans.length?Math.round(100*kn/ans.length):0;
 const acik=cv.filter(x=>x.q.onem=='Kritik'&&PU[x.c.cevap]<=ES),zay=ans.filter(x=>PU[x.c.cevap]<=ES).length,gu=ans.filter(x=>PU[x.c.cevap]>=75).length;
 const on=r.s==null?'değerlendirilememiştir':r.s>=80?'hedef seviyeye yakındır':r.s>=60?'geliştirilmesi gereken bir düzeydedir':r.s>=40?'zayıf düzeydedir':'kritik düzeyde zayıftır';
 let a=`${g}. ${ad} başlığı ${r.s??'–'} / 100 ile ${on} (seviye: ${lv}). ${r.n} / ${Q.length} soru değerlendirilmiş, ${gu} kontrol büyük ölçüde veya tam karşılanırken ${zay} kontrol zayıf veya yok durumundadır.`;
 if(ks.length>1)a+=` En güçlü konu ${ks[ks.length-1].kod} ${ks[ks.length-1].ad} (${ks[ks.length-1].s}), en zayıf konular ${ks.slice(0,Math.min(2,ks.length)).map(x=>x.kod+' '+x.ad+' ('+x.s+')').join(' ve ')} olarak öne çıkmaktadır.`;
 a+=acik.length?` Kritik kontrollerde ${acik.length} açık tespit edilmiştir; bu açıklar kapanmadan başlık skorunun yükseltilmesi anlamlı olmayacaktır.`:' Kritik kontrollerde açık tespit edilmemiştir.';
 a+=` Cevapların %${kp}'i belge veya teknik doğrulamaya dayanmaktadır${kp<50?'; kalanı yönetim beyanıdır ve doğrulanması gerekir':''}.`;
 let rk;
 if(acik.length){const by={};acik.forEach(x=>{const k=x.q.konu.split(' · ')[0];by[k]=(by[k]||0)+1});
  rk=`Kritik açıklar ${Object.entries(by).sort((x,y)=>y[1]-x[1]).map(([k,n])=>k+' ('+n+')').join(', ')} konularında yoğunlaşmaktadır. Öne çıkan açıklar: `+acik.slice(0,5).map(x=>`${x.q.kod} (${x.c.cevap}): ${tur(x.q.metin).replace(/\s*mı\?$|\s*mi\?$|\s*mu\?$|\s*mü\?$|\?$/,'')}`).join('; ')+`. Bu açıklar kapatılmadığı sürece hizmet sürekliliği, veri güvenliği ve mevzuat uyumu açısından yüksek risk devam eder.`}
 else rk=`Bu başlıkta kritik kontrolde açık bulunmamıştır. Mevcut risk, ${ks.length?ks[0].kod+' '+ks[0].ad+' ('+ks[0].s+')':'düşük skorlu konular'} gibi daha düşük skorlu konularda toplanmaktadır; bunların izlenmesi ve düzenli gözden geçirilmesi gerekir.`;
 if(kp<50)rk+=` Ayrıca cevapların yarıdan fazlası yalnız beyana dayandığından gerçek risk düzeyi raporlanandan farklı olabilir.`;
 const ol=s=>{const m=/Öneri:\s*([\s\S]*)$/i.exec(s||'');return tur(m?m[1]:'')};
 let on_=[];
 acik.slice(0,4).forEach((x,i)=>{const t=ol(x.c.oneri)||'Bu kontrol için iyileştirme planı hazırlanmalıdır';on_.push(`${i+1}) ${x.q.kod}: ${t.length>170?t.slice(0,167)+'…':t}`)});
 if(!on_.length&&ks.length)ks.slice(0,2).forEach((x,i)=>on_.push(`${i+1}) ${x.kod} ${x.ad}: skoru ${x.s}; zayıf kontroller için iyileştirme planı hazırlanmalıdır.`));
 on_.push(`${on_.length+1}) Tüm bu maddeler sorumlu ve hedef tarih belirlenerek aksiyon planına alınmalı, ilerleme 90 gün sonra yeniden değerlendirilmelidir.`);
 return {gorus:a,risk:rk,oneri:on_.join('\n')}}
function dgTaslak(g,zorla){if(kilit())return;if(zorla&&!confirm('Bu başlıktaki üç alan yeniden yazılacak ve mevcut metinler silinecek. Devam edilsin mi?'))return;
 const m=dgMetin(g),d=((A.dg??={})[g]??={});let n=0;['gorus','risk','oneri'].forEach(f=>{if(zorla||!(d[f]||'').trim()){d[f]=m[f];n++}});kaydet();ciz();if(!n)alert('Alanlar zaten dolu. Üzerine yazmak için "Yeniden yaz" düğmesini kullanın.')}
function dgTaslakHepsi(){if(kilit())return;let n=0;Object.keys(GR).forEach(g=>{if(!V.sorular.some(q=>q.kod[0]==g))return;const m=dgMetin(g),d=((A.dg??={})[g]??={});['gorus','risk','oneri'].forEach(f=>{if(!(d[f]||'').trim()){d[f]=m[f];n++}})});kaydet();ciz();alert(n+' boş alan dolduruldu. Metinleri gözden geçirin.')}
function kritik(h){const l=V.sorular.filter(q=>q.onem=='Kritik');h.innerHTML=`<h2>Kritik kontroller özeti</h2><p>${l.length} kritik kontrol. Durumu girmek için ilgili başlık ekranına gidin.</p><div class="b t"><table><tr><th>No</th><th>Kontrol</th><th>Durum</th><th>Puan %</th>${refOn()?'<th>Standart / Referans</th>':''}</tr>${l.map(q=>{const c=A.c[q.id]||{};return `<tr><td style="border-left:5px solid ${RENK[c.cevap]||'transparent'}">${esc(q.kod)}</td><td>${esc(q.metin)}<br><small>${esc(q.konu)}</small></td><td>${c.cevap||'–'}</td><td>${PU[c.cevap]??'–'}</td>${refOn()?`<td>${esc(stdText(q))}</td>`:''}</tr>`}).join('')}</table></div>`}
const isi=()=>Object.entries(GR).map(([g,x])=>{const l=konuSkor().filter(k=>k.ad[0]==g);const gs=skor(V.sorular.filter(q=>q.kod[0]==g)),gv=seviye(gs.s,gs.k);return `<div class="hmg">${g}. ${esc(x[0])} <span>· Başlık skoru: <b>${gs.s??'–'}</b> / 100 · ${esc(gv[0].split(' (')[0])}</span></div><div class="hm">${l.map(k=>{const sv=seviye(k.s,k.k);return `<div style="background:${sv[1]}" title="${esc(k.ad)}: ${k.s??'–'} · kritik açık ${k.k}"><b>${k.s??'–'}<small> / 100</small></b>${esc(k.ad.replace(' · ','  '))}${k.k?`<br>▲ ${k.k} kritik açık`:''}</div>`}).join('')}</div>`}).join('')+'<p><small>Renk: yeşil ≥80, sarı 60–79, turuncu 40–59, kırmızı &lt;40.</small></p>';
const NEG=/(?<![\p{L}])(yok|yapılmıyor|yapılmamış|kullanılmıyor|kullanılmadığı|uygulanmıyor|tespit edilemedi|görülemedi|erişilemedi|bulunmuyor|yetersiz|tanımlanmamış|alınmıyor|edilmiyor|olmadı)(?![\p{L}])/giu,POS=/(?<![\p{L}])(var|yapılıyor|tanımlı|tanımlanmıştır|aktif|güncel|mevcut|uygulanıyor|alınıyor|izleniyor)(?![\p{L}])/giu;
const NAAD=()=>Object.keys(RENK).find(k=>PU[k]==null)||'Uygulanamaz',SIFIRAD=()=>Object.keys(RENK).find(k=>PU[k]===0&&!/bilinmiyor/i.test(k))||'Yok';
function kaliteBul(){const r=[];V.sorular.forEach(q=>{const c=A.c[q.id]||{},p=PU[c.cevap],ac=c.aciklama||'',tx=ac+' '+(c.oneri||''),neg=(tx.match(NEG)||[]).length,pos=(ac.match(POS)||[]).length,k=q.onem=='Kritik',e=(kural,sv,not,oner,fix)=>r.push({q,c,kural,sv,not,oner,fix}),on=(c.oneri||'').trim(),lib=olibBul(q);
 if(!c.cevap){if(k)e('Cevapsız kritik soru','Yüksek','Kritik soru henüz cevaplanmadı.','Cevaplayın; kapsam dışıysa ölçekteki “'+NAAD()+'” cevabını seçin.');return}
 if(p>=YK&&neg>=1)e('Olumsuz ifade, yüksek puan',k?'Yüksek':'Orta',`Durum “${c.cevap}” ama cevap metninde ${neg} olumsuz ifade var.`,'Eksik yön varsa durumu Kısmen yapın; yoksa cevap metnini netleştirin.');
 else if(p==OR&&neg>=3)e('Olumsuz ifade, orta puan',k?'Orta':'Düşük',`Durum “${c.cevap}” ama cevap metninde ${neg} olumsuz ifade var.`,'Durumun daha düşük olup olmadığını gözden geçirin.');
 if(p!=null&&p<=ES&&pos>=2&&neg==0)e('Olumlu ifade, düşük puan','Orta',`Durum “${c.cevap}” ama cevap metni olumlu anlatıyor.`,'Durumu yükseltmeyi veya eksik yönü cevaba yazmayı değerlendirin.');
 if((c.kaynak=='Teknik doğrulama'||c.kaynak=='Belge incelendi')&&/beyan edildi|incelenemedi|erişilemedi/i.test(tx))e('Kanıt düzeyi şüpheli','Orta',`Kanıt düzeyi “${c.kaynak}” ama metinde beyan veya inceleme yapılamadığı yazıyor.`,'Kanıt düzeyini “Müşteri beyanı” yapın veya kanıtı ekleyin.');
 if(c.cevap==SIFIRAD()&&/(kullanımı yok|kullanılmıyor\.?\s*$|kapsam dışı|mevcut değil)/i.test(ac))e('Uygulanamaz olabilir','Orta','Cevap, kontrolün konusunun hiç kullanılmadığını söylüyor olabilir.','Cihaz veya hizmet hiç yoksa Uygulanamaz seçin (puana girmez); varsa ve kontrol eksikse Yok doğrudur.');
 if(c.cevap==NAAD()&&/(Bulgu:|Öneri:|önerilir)/i.test(c.oneri||''))e('Uygulanamaz ama öneri yazılmış','Orta','Soru Uygulanamaz seçilmiş ama bulgu/öneri metni yazılı; bu metin puanı etkilemez ve rapora girmez.','Gerçekten kapsam dışıysa bulgu/öneriyi temizleyin; değilse durumu değiştirin.');
 if(c.cevap&&c.cevap!=NAAD()&&(c.kaynak=='Teknik doğrulama'||c.kaynak=='Belge incelendi')&&!(c.kanit||'').trim()&&!k)e('Kanıt düzeyi var, referans yok','Düşük',`Kanıt düzeyi “${c.kaynak}” ama kanıt/doküman referansı boş.`,'İncelenen belge veya ekranı yazın; yoksa düzeyi Müşteri beyanı yapın.');
 if(p>=50&&c.kaynak=='Müşteri beyanı'&&/(tespit edildi|görüldü|incelendi|doğrulandı)/i.test(ac)&&!/beyan/i.test(ac))e('İfade kanıt düzeyinden güçlü','Düşük','Cevap metni “tespit edildi/görüldü” diyor ama kanıt düzeyi Müşteri beyanı.','Doğrulandıysa düzeyi yükseltin; doğrulanmadıysa “beyan edildi” yazın.');
 if(/\?["”“]?\s+(ve|veya|ile)\s/i.test(q.metin)||/["”“]\s+ve\s+["”“]/.test(q.metin))e('Birleşik soru metni','Orta','Soru metni iki ayrı sorunun birleşimi gibi görünüyor; “Kısmen” cevabı hangi soruya ait belirsiz.','Soru yönetiminde ikiye bölün veya tek soruya indirin.');
 if(p!=null&&p<=ES&&q.onem!='Normal'&&!(c.oneri||'').trim())e('Bulgu / öneri eksik','Düşük','Düşük puanlı cevapta bulgu ve öneri yazılmamış.','Rapora girecek bir öneri yazın.',ac.trim()?'bosOner':'');
 if(p!=null&&p<=50&&!(c.kanit||'').trim()&&k)e('Kanıt referansı boş','Düşük','Kritik soruda kanıt/doküman referansı yazılmamış.','İncelenen belge veya ekranı yazın ya da kanıt dosyası ekleyin.');
 if(p==YK&&c.kaynak=='Müşteri beyanı')e('Yüksek puan, yalnız beyan',k?'Orta':'Düşük',`Durum “${c.cevap}” (${YK}) ama kanıt düzeyi yalnızca Müşteri beyanı.`,'Belge veya teknik doğrulama yoksa durumu Kısmen yapın; varsa kanıt düzeyini yükseltin.','kismen');
 if(c.cevap==NAAD()){if(ac.trim().length<15)e('Uygulanamaz, gerekçe yok','Orta','Uygulanamaz seçilmiş ama gerekçe yazılmamış.','Neden kapsam dışı olduğunu (örn. saha gözlemi) cevaba yazın.');
  else if(/tespit edilemedi|bulunamadı|görülemedi|bulunmuyor/i.test(ac))e('Uygulanamaz, gerekçe belirsiz','Düşük','Cevap “tespit edilemedi” diyor: konu hiç olmadığı için mi, kontrol eksik olduğu için mi?','Konu hiç yoksa gerekçeyi açık yazın (örn. “test ortamı yok, bkz. C5.01”); kontrol eksikse Yok seçin.')}
 if(p!=null&&p<100&&c.cevap!=NAAD()&&ac.trim().length<40)e('Cevap metni çok kısa','Düşük','Cevap metni 40 karakterden kısa; neye bakıldığı ve eksik olan anlaşılmıyor.','“Ne var/yok · neye bakıldı · eksik olan” biçiminde yazın.');
 if(p!=null&&p<=50&&on&&nzm(on)==nzm(ac))e('Bulgu cevabın kopyası','Düşük','Bulgu / öneri alanı cevap metniyle aynı; bulgu ifadesi ve öneri yok.','“Bulgu:” ve “Öneri:” biçimine çevirin.','kopya');
 else if(p!=null&&p<=50&&on&&!/öneri/i.test(on))e('Öneri cümlesi yok','Düşük','Bulgu yazılmış ama “Öneri:” bölümü yok.','Soruya uygun bir öneri ekleyin.',lib?'oneri':'');
 if(p==OR&&!on&&q.onem!='Normal'&&ac.trim())e('Bulgu / öneri boş (kısmi)','Düşük','Orta puanlı cevapta bulgu ve öneri yazılmamış.','Eksik yönü ve öneriyi yazın.','bosOner');
 if(yazimDuz(ac)!=ac||yazimDuz(c.oneri||'')!=(c.oneri||''))e('Yazım hatası','Düşük','Sık yapılan yazım hataları bulundu (örn. tespi, geri sönüş).','Düzelt düğmesi bunları onarır.','yazim')});
 return r}
const TYPO=[[/\btespi\b/g,'tespit'],[/geri sönüş/gi,'geri dönüş'],[/yerkilendirme/gi,'yetkilendirme'],[/sekmentasyon/gi,'segmentasyon'],[/\bmetris\b/gi,'metrik'],[/entegresyon/gi,'entegrasyon'],[/Windows 2010/g,'Windows 10'],[/Öneri;/g,'Öneri:']];
const yazimDuz=t=>TYPO.reduce((a,[r,y])=>a.replace(r,y),t||'');
const OLIB={"ipadreslemeplanıvevlanlistesigüncelvemer": "IP adresleme planı ve VLAN listesini tek bir merkezi kayıtta (IPAM veya sürümlü tablo) tutun; sahibini belirleyin ve ağ değişikliklerinde güncellemeyi prosedüre bağlayın.", "switchroutervekablosuzerişimnoktalarının": "Ağ cihazı envanterine model, yazılım sürümü, üretici destek bitiş tarihi ve garanti bilgisini ekleyin; destek süresi dolan cihazlar için yenileme takvimi çıkarın.", "dosyasharepointteamspaylaşımlarıenazyetk": "Dosya sunucusu ve SharePoint/Teams paylaşımlarında Everyone ve geniş grup izinlerini tarayıp kaldırın; paylaşım sahiplerini belirleyip yetkileri üç ayda bir gözden geçirin.", "kullanılanerpsürümüüreticipartnerdesteği": "ERP sürümünün üretici/partner destek bitiş tarihini yazılı olarak teyit edin; destek bitmeden yükseltme veya değiştirme planı ve bütçesi hazırlayın.", "erptemelmodüllerifinanssatınalmastoküret": "ERP modüllerinin kullanım kapsamını ve derinliğini modül bazında belgeleyin; kullanılmayan veya kısmi kullanılan modüller için kullanıma alma veya kapatma kararı verin.", "erprolveyetkileriişgereğinegöretanımlıve": "ERP rol ve yetki matrisini iş birimleriyle birlikte tanımlayın; yetkileri yılda en az bir kez gözden geçirip onay kaydını saklayın.", "satıştantahsilatasatınalmadanödemeyeveür": "Kopuk süreçleri (örn. maliyet muhasebesi, işçilik, üretim, stok) tespit edip ERP içine alma planı hazırlayın; muhasebeye elle aktarım yapılan adımları öncelik sırasıyla otomatikleştirin.", "erpdekritikişlemlerdegörevlerayrılığıveo": "Kritik ERP işlemlerinde (ödeme, fatura onayı, stok düzeltme) görevler ayrılığı kuralları ve onay akışları tanımlayın; çakışan yetkileri raporlayıp kaldırın.", "erpyeyapılanözelgeliştirmelerkayıtlıvedo": "ERP'ye yapılan özel geliştirmelerin envanterini ve teknik dokümantasyonunu çıkarın; sürüm yükseltmeden önce etki analizi yapın.", "erpdekiminnezamanhangikaydıdeğiştirdiğii": "ERP'de kayıt değişikliği izleme (audit log) özelliğini kritik tablolar için açın; kayıtları en az yasal süre ve politika gereği saklayın ve periyodik inceleyin.", "erpvekritikişuygulamalarındaortakgenelku": "ERP ve kritik uygulamalarda ortak ve atıl hesapları listeleyin; işten ayrılan hesapları İK bildirimiyle otomatik kapatan bir süreç kurun ve üç ayda bir tarayın.", "anaverilerdemüşteritedarikçimalzemeürüna": "Ana veriler (müşteri, tedarikçi, malzeme, ürün ağacı) için veri sahibi ve tanım standardı belirleyin; mükerrer kayıt kontrolünü düzenli raporla yapın.", "erpilediğersistemlerarasındakiveriakışla": "ERP ile diğer sistemler arasındaki veri akışlarını gösteren bir entegrasyon haritası çıkarın; her akış için sorumlu kişi ve hata durumunda kime bildirileceğini yazın.", "erpilediğersistemlerarasındaveriaktarımı": "Entegrasyon hatalarında otomatik uyarı ve hata kaydı oluşturun; başarısız aktarımları yeniden deneme veya düzeltme prosedürüne bağlayın.", "efaturaearşiveirsaliyeveedeftersüreçleri": "e-Dönüşüm süreçlerinin ERP ile entegre çalıştığını yazılı hale getirin; entegratör kesintilerinde izlenecek adımları ve iletişim kişilerini belirleyin.", "malimühürveelektronikimzalarıngeçerlilik": "Mali mühür ve elektronik sertifika bitiş tarihlerini takip listesine alın; yetkili kişilerin yedeklerini ve hizmet sağlayıcı sözleşmelerini kayıt altına alın.", "efaturaveedefterişlemlerindekihataveretd": "e-Fatura ve e-Defter hata ve ret durumlarını ERP kayıtlarıyla periyodik karşılaştıran bir kontrol listesi oluşturun; sonuçları sorumluya raporlayın.", "rparobotiksüreçotomasyonuotomatikbetikve": "RPA, otomatik betik ve özel entegrasyonların envanterini, sorumlusunu ve teknik dokümantasyonunu çıkarın; bakım ve değişiklikleri değişiklik yönetimi kapsamına alın.", "rpaotomatikbetikveözelentegrasyonlarınen": "RPA, otomatik betik ve özel entegrasyonların envanterini, sorumlusunu ve teknik dokümantasyonunu çıkarın; bakım ve değişiklikleri değişiklik yönetimi kapsamına alın.", "manuelyapılanverigirişiveaktarımadımları": "Elle yapılan veri girişi ve aktarım adımlarını listeleyin; sıklığı ve hata riskine göre otomatikleştirme önceliği belirleyin.", "edefterberatefaturaveearşivkayıtlarıyasa": "Yasal saklama süresi boyunca belgelere erişim ve yedekleme düzenini yazılı hale getirin; entegratör değişikliğinde belgelerin iadesini sözleşmeye bağlayın ve geri alma testi yapın.", "edefterefaturaveearşivkayıtlarıyasalsakl": "Yasal saklama süresi boyunca belgelere erişim ve yedekleme düzenini yazılı hale getirin; entegratör değişikliğinde belgelerin iadesini sözleşmeye bağlayın ve geri alma testi yapın.", "entegratörveyagibservisikesildiğindeefat": "Entegratör veya GİB servisi kesildiğinde uygulanacak alternatif prosedürü (örn. portal üzerinden manuel işlem) yazın, yetkili kişileri belirleyip yılda bir deneyin.", "dönemkapanışındansonrageçmişdönemkayıtla": "Dönem kilidi ayarını kullanın; kapanmış döneme müdahaleyi yetkiye bağlayıp yapılan işlemleri aylık raporla yönetime gösterin.", "kapanmışdönemkayıtlarınamüdahalegeriyedö": "Dönem kilidi ayarını kullanın; kapanmış döneme müdahaleyi yetkiye bağlayıp yapılan işlemleri aylık raporla yönetime gösterin.", "fizikistoksayımıileerpstokkayıtlarıperiy": "Fiziki stok sayımı ile ERP kayıtlarını periyodik karşılaştırın; sayım farklarını ölçüp nedenlerini analiz ederek kalıcı çözüm üretin.", "erpdışındacrmmesikbordrodokümanyönetimie": "ERP dışındaki iş uygulamalarının envanterini çıkarın; ERP ile entegre olmayanlar için entegrasyon veya sonlandırma kararı verin.", "heruygulamaiçinişbirimisorumlusuteknikso": "Her iş uygulaması için iş sahibi, teknik sorumlu, kullanıcı sayısı, önem seviyesi ve tedarikçi bilgisini tek bir kayıtta tutun.", "kullanılanyazılımlarıntedarikçidesteğisü": "Yazılım tedarikçilerinin destek durumu, sürüm ve hizmet seviyesi (SLA) bilgisini takip edin; sözleşmelerde güvenlik ve gizlilik yükümlülüklerini kontrol edin.", "çalışanlarınbtbirimininbilgisidışındakul": "BT bilgisi dışında kullanılan bulut ve web uygulamalarını (gölge BT) ağ ve uç nokta kayıtlarıyla tespit edin; kullanımı ve veri paylaşımını bir politikaya bağlayın.", "erpvekritikişuygulamalarındayedeklemekul": "ERP ve kritik uygulamalar için yedekleme, yetkilendirme ve veri koruma kurallarını yazılı hale getirin; yetki matrisini ve yedek geri yükleme testini belgeleyin.", "yenibiryazılımsatınalınmadanveyadevreyea": "Yeni yazılım alımlarında güvenlik, entegrasyon, toplam sahip olma maliyeti ve KVKK gereklerini içeren bir değerlendirme formu kullanın.", "buluttabanlıuygulamalarınörnedevletenteg": "Bulut uygulamalarının yönetici hesaplarında MFA'yı zorunlu kılın; yönetici sayısını azaltıp güvenlik ayarlarını periyodik gözden geçirin.", "buluttabanlıkritikuygulamalarınyöneticih": "Bulut uygulamalarının yönetici hesaplarında MFA'yı zorunlu kılın; yönetici sayısını azaltıp güvenlik ayarlarını periyodik gözden geçirin.", "dışhizmetsağlayıcılarınerpveişuygulamala": "Tedarikçi erişimlerini talep ve onaya bağlayın; sürekli açık bağlantı yerine süreli, MFA'lı ve kayıtlı erişim sağlayın.", "bulutsaasveyazılımtedarikçilerindeverini": "Bulut/SaaS tedarikçilerinin veri işleme ülkelerini tespit edin; yurt dışı aktarım için KVKK şartlarını ve veri işleyen sözleşmelerini hukuk müşavirliğiyle tamamlayın.", "yönetimveoperasyonraporlarınınenvanterir": "Yönetim ve operasyon raporlarının envanterini (rapor, sahip, kaynak, sıklık, kullanıcı) çıkarın; kullanılmayanları kaldırın.", "standartraporlarerpbiiçindemiexceledışaa": "Elle işlenen kritik Excel raporlarını ERP/BI raporlarına taşıyın; öncelikle yönetime giden raporları standartlaştırın.", "kpitanımlarıformülkaynaksahiptekvetutarl": "KPI tanımlarını (formül, veri kaynağı, sahip) tek bir sözlükte toplayın; aynı göstergenin farklı raporlarda farklı çıkmasını kontrol edin.", "finansinsankaynaklarıveüretimraporlarına": "Finans, İK ve üretim raporlarına erişimi rol bazlı sınırlandırın; erişim listesini periyodik gözden geçirin.", "biplatformupowerbiqliktableauvbkurumsalo": "BI platformunun lisans, çalışma alanı ve paylaşım yetkilerini merkezi yönetin; yönetici ve yayın yetkilerini sınırlandırın.", "yönetimpanolarısatışüretimstokfinansgünc": "Yönetim panolarının veri yenileme sıklığını belirleyin; kritik panoları günlük veya gerçek zamanlı veriyle besleyin.", "yönetimraporlarındakiverilerkaynaksistem": "Yönetim raporlarındaki rakamları kaynak sistemle düzenli çapraz kontrol edin; farklılık çıkan raporlar için veri sahibi ve düzeltme süreci tanımlayın.", "işletmeverileriyalnızcageçmişperformansı": "Raporlamanın yanında tahminleme ve karşılaştırma gibi karar destek kullanım örneklerini belirleyin; öncelikle bir pilot gösterge seti oluşturun.", "malitablolarstokmaliyetveyasalraporlarih": "Mali tablo, stok, maliyet ve yasal raporların ERP'den üretim sürelerini ölçün; elle düzeltme gerektiren raporlar için iyileştirme planı yapın.", "maliyetfinansalveyönetimraporlarınıürete": "Kritik Excel dosyalarının envanterini, sahibini, koruma ve yedekleme durumunu kayıt altına alın; mümkünse ERP/BI raporlarına dönüştürün.", "erpvekritikuygulamalardatestvecanlıortam": "ERP ve kritik uygulamalar için ayrı bir test ortamı kurun; değişiklikleri canlıya almadan önce bu ortamda test etmeyi zorunlu kılın.", "erpgeliştirmevebakımhizmetiverendışfirma": "ERP geliştirme ve bakım yapan dış firmaların erişimlerini onaya, süreye ve kayda bağlayın; sözleşmelerdeki güvenlik yükümlülüklerini kontrol edin.", "desteksürecitalepkaydıöncelikhizmetsüres": "Destek taleplerini bir kayıt sisteminde toplayın; öncelik ve hizmet süresi hedeflerini tanımlayıp ölçün, kullanıcı memnuniyetini yılda bir ölçün.", "kritikkişibağımlılığıtekkişibilgisitespi": "Tek kişiye bağımlı işleri tespit edin; yetkinlik matrisi, dokümantasyon, yedek görevli ve çapraz eğitim planı oluşturun.", "kritikkişibağımlılığıtekkişininbildiğiiş": "Tek kişiye bağımlı işleri tespit edin; yetkinlik matrisi, dokümantasyon, yedek görevli ve çapraz eğitim planı oluşturun.", "erpvekritikuygulamalardadeğişikliklertal": "ERP ve kritik uygulamalar için talep, onay, test ve canlıya geçiş adımlarını içeren bir değişiklik yönetimi prosedürü yazın; büyük değişiklikler öncesi etki analizi ve geri dönüş planı zorunlu olsun.", "erpvekritikuygulamalarınyanıtsüreleriizl": "ERP ve kritik uygulamaların yanıt sürelerini izleyen bir ölçüm yöntemi belirleyin; performans sorunlarında kök neden analizi yapıp aksiyonları kaydedin.", "işstratejisiyleuyumluyazılıbirdijitaldön": "İş stratejisiyle uyumlu, yazılı bir dijital dönüşüm stratejisi ve en az 2–3 yıllık yol haritası hazırlayın; yönetim onayına sunun.", "üstyönetimdijitaldönüşümesponsorlukyapıy": "Dijital dönüşümü üst yönetim gündemine düzenli bir toplantıyla (örn. üç ayda bir) alın; karar ve takip kaydı tutun.", "dijitalprojeleriçinayrılmışbütçeöncelikk": "Dijital projeler için yıllık bütçe kalemi, öncelik kriterleri ve yatırım karar sürecini yazılı hale getirin.", "dijitaldönüşümkurulukomitesidüzenlitopla": "Dijital dönüşüm kurulu/komitesi oluşturup düzenli toplantı ve tutanak düzeni kurun.", "bilgigüvenliğivebtpolitikalarıbilgigüven": "Bilgi güvenliği ve BT politika setini yazılı hale getirin, üst yönetime onaylatın, çalışanlara duyurun ve yılda bir gözden geçirin.", "bilgigüvenliğipolitikasetiyazılıüstyönet": "Bilgi güvenliği ve BT politika setini yazılı hale getirin, üst yönetime onaylatın, çalışanlara duyurun ve yılda bir gözden geçirin.", "dijitalveerpprojeleriiçinprojeyönetimyön": "Dijital ve ERP projeleri için ortak bir proje yönetim yöntemi (kapsam, takvim, bütçe, sorumlu, kabul ölçütü) ve portföy izleme tablosu oluşturun.", "btvebilgigüvenliğiperformansıolaykesinti": "Olay, kesinti, açık sayısı ve proje durumunu içeren bir BT performans raporunu yönetime periyodik sunun; kararları tutanağa bağlayın.", "btvebilgigüvenliğiperformansıyönetimeper": "Olay, kesinti, açık sayısı ve proje durumunu içeren bir BT performans raporunu yönetime periyodik sunun; kararları tutanağa bağlayın.", "dijitalprojelertamamlandığındahedeflenen": "Proje sonunda hedeflenen fayda ile gerçekleşeni karşılaştıran bir kapanış değerlendirmesi uygulayın.", "kritikişsüreçleriharitalanmışnetsürecesa": "Kritik iş süreçlerini haritalayın; her sürece bir süreç sahibi atayıp güncelliğini yılda bir kontrol edin.", "kğıtsızişakışıebyseimzadijitalonayyaygın": "Kâğıtsız iş akışı (e-imza, dijital onay, EBYS) için pilot süreçleri belirleyin; kullanım oranını ölçün.", "süreçperformansısürehataoranıyenidenişis": "Kritik süreçler için süre, hata oranı ve yeniden iş göstergelerini tanımlayıp izleyin; sapmalarda kök neden analizi yapın.", "müşteritedarikçiveişortaklarıyladijitalk": "Müşteri, tedarikçi ve iş ortakları ile dijital veri alışverişini (portal, API, EDI) önceliklendirin; ilk adım olarak bir kanalı pilot olarak devreye alın.", "üretimvesahaverilerimakinedurumukaliteiz": "Üretim ve saha verisinin (makine durumu, kalite, izlenebilirlik) dijital sistemlere akışı için bir fizibilite çalışması yapın; kritik hat için pilot belirleyin.", "çalışanlarındijitalyetkinliklerideğerlen": "Çalışanların dijital yetkinliklerini değerlendirin; rol bazlı eğitim planı ve bütçesi ile yeni kullanıcı oryantasyonunu tanımlayın.", "dönüşümprojelerindeiletişimeğitimvedeğiş": "Dönüşüm projeleri için iletişim, eğitim ve direnç yönetimi planı hazırlayın; proje ekibine dahil edin.", "dijitaldönüşümlideriveişbirimlerindedeği": "Dijital dönüşüm liderini belirleyin; iş birimlerinde gönüllü değişim elçileri ağı kurun.", "dijitalaraçlarınaktifkullanımıveözellikb": "Dijital araçların aktif kullanım oranını ölçecek göstergeler (kullanıcı sayısı, özellik kullanımı) belirleyip düzenli izleyin.", "çalışangeribildirimidijitalaraçlarsüreçl": "Çalışan geri bildirimini (anket, toplantı) düzenli toplayın; her turda en az birkaç aksiyonu kayda geçirin.", "verisahibisorumlusuatanmışveripolitikası": "Veri sahiplerini atayın; veri politikası, sınıflandırma ve veri sözlüğünü hazırlayıp onaylatın.", "verimimarisiveriambarıveriaktarımsüreçle": "Veri mimarisini (kaynaklar, veri ambarı, aktarım süreçleri) dokümante edin; ihtiyaç doğrultusunda veri ambarı ve ETL kurulumu için yol haritası çıkarın.", "çalışanlardaselfservisişlemleribiveanali": "Self-servis analitik ve BI kullanımını rol ve veri erişim kurallarıyla birlikte yaygınlaştırın; bir yönetişim kuralı seti belirleyin.", "kvkktemelyükümlülükleriyerinegetiriliyor": "Kişisel veri envanterini çıkarın; aydınlatma metinleri, açık rıza, ilgili kişi başvuru süreci ve VERBİS durumunu hukuk müşavirliğiyle tamamlayıp yönetim onayına sunun; sorumlu atayın.", "kvkktemelyükümlülükleriverienvanteriaydı": "Kişisel veri envanterini çıkarın; aydınlatma metinleri, açık rıza, ilgili kişi başvuru süreci ve VERBİS durumunu hukuk müşavirliğiyle tamamlayıp yönetim onayına sunun; sorumlu atayın.", "çalışanlarınyapayzekaraçlarınıhangiamaçl": "Yapay zekâ araçlarının kullanımına ilişkin kabul edilebilir kullanım politikası yazın; müşteri, finans, kişisel veri ve ticari sırların paylaşımını teknik olarak da kısıtlayın.", "çalışanlarınyapayzekaraçlarınıhangiamaçv": "Yapay zekâ araçlarının kullanımına ilişkin kabul edilebilir kullanım politikası yazın; müşteri, finans, kişisel veri ve ticari sırların paylaşımını teknik olarak da kısıtlayın.", "verininişkararlarındakietkisifaydakarark": "Veri kaynaklı kararların faydasını (süre, maliyet, hata) ölçen birkaç gösterge belirleyin; yönetime yılda bir raporlayın.", "verikalitesimetrikleritamlıkdoğruluktuta": "Veri kalitesi metriklerini (tamlık, doğruluk, tutarlılık, zamanlılık) kritik veri alanları için tanımlayın ve düzenli raporlayın.", "veriyaşamdöngüsüoluşturmasaklamaarşivimh": "Veri saklama, arşiv ve imha politikasını yazın; kişisel veriler için periyodik imha ve imha kaydı düzeni kurun, ticari belgeler için yasal saklama sürelerini tanımlayın.", "verininsaklamaarşivlemeveimhasüreciyazıl": "Veri saklama, arşiv ve imha politikasını yazın; kişisel veriler için periyodik imha ve imha kaydı düzeni kurun, ticari belgeler için yasal saklama sürelerini tanımlayın.", "kişiselveriihlalihalindeilgilikişilereve": "Kişisel veri ihlali bildirim prosedürünü, sorumluları, süreleri ve ihlal kayıt defterini tanımlayın; masa başı bir tatbikatla deneyin.", "dijitalinovasyonvepilotçalışmalariçinayr": "Dijital inovasyon ve pilot çalışmalar için ayrılmış zaman, bütçe veya alan tanımlayın.", "yeniteknolojiaiiotrpalowcodedenemelerisi": "Yeni teknoloji denemelerini bir değerlendirme formu ve başarı ölçütüyle yönetin; başarılı pilotları ölçeklendirme kararına bağlayın.", "dijitaldönüşümrisklerisiberoperasyoneluy": "Dijital dönüşüm risklerini (siber, operasyonel, uyum, insan) yılda en az bir kez değerlendirin ve aksiyon planına bağlayın.", "sürekliiyileştirmeyöntemleriörpdcaleansi": "Sürekli iyileştirme için bir yöntem (PDCA gibi) belirleyin; kullanıcı geri bildirimlerini aksiyon listesine bağlayın.", "sürekliiyileştirmeyöntemipdcaleanvbdijit": "Sürekli iyileştirme için bir yöntem (PDCA gibi) belirleyin; kullanıcı geri bildirimlerini aksiyon listesine bağlayın.", "sektörrakipeniyiuygulamakıyaslamasıbench": "Sektör ve rakip kıyaslamasını yılda bir yapıp bulguları iç hedeflere yansıtın.", "ilgilimevzuatvestandartlarkvkk5651efatur": "Uyulacak mevzuat ve standartların listesini çıkarın; sorumlu atayın, değişiklikleri takip edin ve uyum durumunu yılda bir gözden geçirin.", "uyulmasıgerekenmevzuatvestandartlarkvkk5": "Uyulacak mevzuat ve standartların listesini çıkarın; sorumlu atayın, değişiklikleri takip edin ve uyum durumunu yılda bir gözden geçirin.", "bucheckupgibibirolgunlukölçümüyıldaenazb": "Bu check-up gibi bir olgunluk ölçümünü yılda bir tekrarlayıp sonuçları iyileştirme planına dönüştürün.", "btvebilgigüvenliğiriskleriyıldaenazbirke": "BT ve bilgi güvenliği risk değerlendirmesini yılda bir yapın; risk kaydında sahip, işlem planı ve yönetimin kabul ettiği riskleri tutun.", "btvebilgigüvenliğikontrolleribağımsızola": "BT ve güvenlik kontrollerini yılda en az bir kez bağımsız (iç denetim, dış denetim veya danışman) gözden geçirtin; bulguları kapanana kadar izleyin."};
const olibBul=q=>{const k=nzm(q.metin);for(const a in OLIB)if(k.startsWith(a))return OLIB[a];return ''};
const FIXAD={kismen:'Orta düzeye al',kopya:'Bulgu/öneri biçimine çevir',oneri:'Öneri ekle',bosOner:'Bulgu ve öneri taslağı yaz',yazim:'Yazımı düzelt'};
function duzeltUygula(id,fix){const c=(A.c[id]??={}),q=V.sorular.find(x=>x.id==id),ac=(c.aciklama||'').trim(),on=(c.oneri||'').trim(),lib=q?olibBul(q):'';
 if(fix=='kismen')c.cevap=Object.keys(PU).find(k=>PU[k]==OR)||'Kısmen';
 else if(fix=='kopya'||fix=='bosOner')c.oneri='Bulgu: '+ac+(lib?'\nÖneri: '+lib:'');
 else if(fix=='oneri'&&lib)c.oneri=(/^Bulgu:/i.test(on)?on:'Bulgu: '+on)+'\nÖneri: '+lib;
 else if(fix=='yazim'){if(c.aciklama)c.aciklama=yazimDuz(c.aciklama);if(c.oneri)c.oneri=yazimDuz(c.oneri)}}
function duzelt(id,fix){if(kilit())return;duzeltUygula(id,fix);kaydet();ciz()}
function topluDuzelt(){const l=kaliteBul().filter(x=>x.kural==KF&&x.fix);if(!l.length||kilit())return;if(!confirm(l.length+' sorunun düzeltmesi uygulanacak ("'+FIXAD[l[0].fix]+'"). Metinler taslaktır; sonra gözden geçirin. Devam edilsin mi?'))return;l.forEach(x=>duzeltUygula(x.q.id,x.fix));kaydet();ciz();alert(l.length+' düzeltme uygulandı.')}
function kalite(h){const r=kaliteBul(),sv=['Yüksek','Orta','Düşük'],ren={Yüksek:'#e05252',Orta:'#e8893a',Düşük:'#e0bd3a'},kur={};r.forEach(x=>kur[x.kural]=(kur[x.kural]||0)+1);const ft=KF?r.filter(x=>x.kural==KF):r;
 h.innerHTML=`<h2>Cevap kalite kontrolü</h2><div class="b">Cevap metni ile seçilen durum, kanıt düzeyi ve boş alanlar otomatik karşılaştırılır. Bunlar <b>otomatik ipuçlarıdır</b>: karar denetçiye aittir. Toplam ${r.length} ipucu: ${sv.map(x=>`<span class="sv" style="background:${ren[x]}">${x} ${r.filter(y=>y.sv==x).length}</span>`).join(' ')}</div>
 <div class="b f"><select onchange="KF=this.value;ciz()"><option value="">Tüm kurallar</option>${Object.keys(kur).map(k=>`<option ${KF==k?'selected':''} value="${esc(k)}">${esc(k)} (${kur[k]})</option>`).join('')}</select>${KF&&ft.some(x=>x.fix)&&!kilit()?` <button class="p" onclick="topluDuzelt()">Bu kuraldaki ${ft.filter(x=>x.fix).length} düzeltmeyi uygula</button>`:''}</div>
 <div class="b t"><table><tr><th>No</th><th>Soru</th><th>Durum</th><th>İpucu</th><th>Öneri</th><th></th></tr>${ft.sort((a,b)=>sv.indexOf(a.sv)-sv.indexOf(b.sv)).map(x=>`<tr><td>${esc(x.q.kod)}<br><span class="sv" style="background:${ren[x.sv]}">${x.sv}</span></td><td style="min-width:220px">${esc(x.q.metin)}</td><td>${esc(x.c.cevap||'–')}</td><td><b>${esc(x.kural)}</b><br><small>${esc(x.not)}</small></td><td><small>${esc(x.oner)}</small></td><td><button onclick="soruyaGit(${x.q.id})">Git</button>${x.fix&&!kilit()?` <button class="p" onclick="duzelt(${x.q.id},'${x.fix}')">${FIXAD[x.fix]}</button>`:''}</td></tr>`).join('')||'<tr><td colspan="6">İpucu yok.</td></tr>'}</table></div>`}
const ONER=[["ağtopolojişemasıcihazlarbağlantılarvlanl","Önemli","","","A1.01"],["ofissunucumisafirwifikameraveyönetimağla","Kritik","AG","","A1.02"],["ipadreslemeplanıvevlanlistesigüncelvemer","Normal","","","A1.03"],["kritikağnoktalarındaomurgaswitchgüvenlik","Önemli","","","A1.04"],["switchroutervekablosuzerişimnoktalarının","Önemli","","","A1.05"],["ağcihazlarınınyönetimarayüzlerinefirewal","Kritik","ERIS","Yönetim arayüzü ele geçirilirse tüm ağ kontrol edilir.","A1.06"],["ağcihazıkonfigürasyonyedeklerialınıyorde","Önemli","","","A1.07"],["ağdolaplarıkilitlikablolarvepatchpanelpo","Normal","","","A1.08"],["kurumsalwifiağıkullanıcıbazlıkimlikdoğru","Önemli","","","A1.09"],["ağperformansıvecihazdurumumerkeziaraçlai","Normal","","","A1.10"],["fizikselsanalvebulutsunucularınenvanteri","Önemli","","Envanter diğer kritik kontrollerin ön koşuludur (CIS 1) ama yokluğu tek başına olay yaratmaz.","A2.01"],["üreticidesteğibitmişişletimsistemiveyasu","Kritik","YAMA","","A2.02"],["sunucuodasındafizikselerişimiklimlendirm","Önemli","","","A2.03"],["birsunucuarızalandığındasanalmakinelerba","Kritik","SUR","Tek fiziksel sunucuda tüm sistemler tek arızayla durur.","A2.04"],["sunucuvedepolamakaynaklarıişlemcibellekd","Önemli","","","A2.05"],["kullanılanbuluthizmetleriörmicrosoft365a","Önemli","","","A2.06"],["tümuçcihazlarınpcmobilyazıcıelterminalik","Önemli","","","A3.01"],["cihazlarınzimmetiiadesikaybıvegüvenliimh","Önemli","","","A3.02"],["cihazyaşıveyenilemeplanıtakipediliyorgün","Normal","","","A3.03"],["cihazlarstandartimajkurulumvetemelgüvenl","Önemli","","","A3.04"],["yazıcıveçokişlevlicihazlargüvenliyapılan","Önemli","","","A3.05"],["elterminalivekioskcihazlarıyalnızgerekli","Önemli","","","A3.06"],["kişiselcihazbyodkullanımıiçinpolitikakay","Normal","","","A3.07"],["kurumsalmobilcihazlarmerkeziyönetimmdmue","Önemli","","","A3.08"],["kritikişleriçininternetbağlantısıyedekli","Önemli","","Üretim, ERP veya bulut hizmetleri internete bağımlıysa Kritik yapın.","A4.01"],["fabrikaşubevedepobağlantılarıvpnsdwanvbg","Önemli","","","A4.02"],["otiotcihazlarınınplcscadahmisensörtartır","Önemli","","OT/IoT yoksa Uygulanamaz seçin.","A4.03"],["itveotağlarıayrılmışvekontrollügeçişdmzf","Kritik","AG","OT/PLC yoksa Uygulanamaz seçin.","A4.04"],["tedarikçiüreticivedanışmanlarınuzaktaner","Kritik","ERIS","Tedarikçi erişimi sık görülen saldırı yoludur.","A4.05"],["plchmiscadaprogramveayaryedekleridüzenli","Kritik","SUR","Yalnız OT/PLC varsa; yoksa Uygulanamaz seçin.","A4.06"],["kameraveiptelefonsistemleriayrıvlandavar","Önemli","","","A4.07"],["kullanıcılardaizinsizyazılımkurulumukısı","Önemli","","","A5.01"],["veritabanısistemleriörsqlserveroraclepos","Önemli","","","A5.02"],["veritabanıyedekleritamfarkveişlemgünlüğü","Kritik","VER","","A5.03"],["veritabanıyöneticihesaplarısınırlısayıda","Önemli","","","A5.04"],["yazılımlisanslarıadettürbitiştarihienvan","Önemli","","Lisans uyumsuzluğu hukuki ve mali risktir, güvenlik olayı yaratmaz.","A5.05"],["güvenlikduvarlarıüreticidesteğindegüncel","Kritik","AG","Desteği bitmiş veya güncellenmemiş güvenlik duvarı dışarıdan ele geçirilebilir.","B1.01"],["firewallkuralsetienazyetkiyeuygunanyanya","Kritik","AG","","B1.02"],["ipsidszararlıyazılımveurlfiltrelemeözell","Önemli","","","B1.03"],["internettenerişimeaçıkservislerwebvpnrdp","Kritik","AG","","B1.04"],["şifrelitrafiğindenetlenmesissltlsincelem","Normal","","Gelişmiş kontrol; KVKK ve gizlilik sınırları nedeniyle önce politika gerekir.","B1.05"],["activedirectoryenazikietkialanıdenetleyi","Kritik","SUR","Tek etki alanı denetleyicisi arızasında kimlik doğrulama durur.","B2.01"],["etkialanıdenetleyicileridesteklenensürüm","Kritik","YAMA","Etki alanı denetleyicisi ele geçirilirse tüm ağ ele geçirilir.","B2.02"],["çokfaktörlüdoğrulamamfayöneticihesapları","Kritik","ERIS","","B2.03"],["parolapolitikasıuzunlukkarmaşıklıkkilitl","Önemli","","Parola politikası MFA yokluğunda önemlidir ama tek başına kritik değildir (NIST 800-63B).","B2.04"],["sistemyöneticileriayrıyöneticihesaplarık","Kritik","ERIS","","B2.05"],["dosyasharepointteamspaylaşımlarıenazyetk","Önemli","","","B2.06"],["iştenayrılanveyarolüdeğişenlerinyetkiler","Kritik","ERIS","","B2.07"],["kritiksistemlerdeperiyodikerişimgözdenge","Önemli","","","B2.08"],["kritikuygulamalardamerkezitekoturumaçmas","Önemli","","","B2.09"],["tümuçnoktalardapcsunucuzararlıyazılımkor","Kritik","ERIS","Zararlı yazılım koruması CIS 10 ve ISO A.8.7 kapsamında temel kontroldür.","B3.01"],["kurumsalepostaalanadlarındasahtegönderim","Önemli","","","B3.02"],["epostadaoltalamazararlıekvebağlantıtaram","Kritik","ERIS","E-posta en sık saldırı başlangıcıdır.","B3.03"],["hassasverilerkvkkfinansvbiçinverisızıntı","Önemli","","DLP, CIS 3.13 kapsamında ileri düzey (IG3) kontroldür; önce veri sınıflandırma gerekir.","B3.04"],["bulutpaylaşımıonedrivegoogledrivewetrans","Önemli","","","B3.05"],["çalışanlaradüzenlisibergüvenlikfarkındal","Önemli","","","B3.06"],["yamayönetimisüreciyazılıvekritikaçıklari","Kritik","YAMA","","B4.01"],["işletimsistemiveüçüncütarafuygulamayamau","Önemli","","","B4.02"],["içvedışzafiyettaramalarıdüzenliyapılıpbu","Önemli","","Yama süreci (B4.01) Kritik; tarama CIS 7.5 ile ileri düzey (IG2) kontroldür.","B4.03"],["yamauygulanamayansistemleriçinistisnakay","Normal","","","B4.04"],["interneterişimkayıtları5651sayılıkanunim","Kritik","YASAL","5651 sayılı Kanun kapsamında kayıt tutma zorunluluğu.","B4.05"],["güvenlikolaylarıiçinyazılıolaymüdahalepl","Kritik","OLAY","","B4.06"],["başarısızoturumveyetkisizerişimgibianoma","Önemli","","","B4.07"],["nacnetworkaccesscontrolveyaeşdeğercihazu","Normal","","NAC, CIS 13.9 kapsamında ileri düzey (IG3) kontroldür.","B4.08"],["yedeklemepolitikasınenesıklıklanekadarsa","Önemli","","Yedek kapsamı B5.05 için Kritik; burada politika yazılı olmasının kendisi değerlendirilir.","B5.01"],["321yedeklemekuralıuygulanıyormu3kopya2fa","Kritik","VER","","B5.02"],["yedeklemesistemikurumsaletkialanıadhesap","Kritik","VER","Yedekleme sistemi AD ile aynı hesaplarla yönetiliyorsa fidye yazılımı yedekleri de siler.","B5.03"],["yedekgeriyüklemetestleridüzenliyıldaenaz","Kritik","VER","Test edilmemiş yedek, çalışan yedek sayılamaz.","B5.04"],["yedeklemeplanıkritiksistemlerintümünükap","Kritik","VER","","B5.05"],["işetkianalizibiayapılmışkritiksüreçsiste","Önemli","","","B5.06"],["felaketkurtarmaplanıyazılıgüncelveonaylı","Kritik","SUR","","B5.07"],["drtatbikatıtamveyamasabaşıson12aydayapıl","Önemli","","Plan (B5.07) Kritik; tatbikat planın doğrulanmasıdır.","B5.08"],["fidyeyazılımısaldırısıiçinözelkurtarmase","Önemli","","","B5.09"],["sistemkesintisindeişindevamıiçinmanuelve","Önemli","","","B5.10"],["kullanılanerpsürümüüreticipartnerdesteği","Kritik","ERP","Desteği biten ERP mevzuat güncellemesi ve güvenlik yaması alamaz.","C1.01"],["erptemelmodüllerifinanssatınalmastoküret","Normal","","","C1.02"],["erprolveyetkileriişgereğinegöretanımlıve","Önemli","","Görevler ayrılığı (C1.05) Kritik; burada rol tanımı ve gözden geçirme değerlendirilir.","C1.03"],["satıştantahsilatasatınalmadanödemeyeveür","Normal","","","C1.04"],["erpdekritikişlemlerdegörevlerayrılığıveo","Kritik","ERP","","C1.05"],["erpyeyapılanözelgeliştirmelerkayıtlıvedo","Önemli","","","C1.06"],["erpdekiminnezamanhangikaydıdeğiştirdiğii","Önemli","","","C1.07"],["erpvekritikişuygulamalarındaortakgenelku","Önemli","","Hesap ayrılma süreci B2.07 ile örtüşür.","C1.08"],["anaverilerdemüşteritedarikçimalzemeürüna","Önemli","","","C2.01"],["erpilediğersistemlerarasındakiveriakışla","Normal","","","C2.02"],["erpilediğersistemlerarasındaveriaktarımı","Önemli","","","C2.03"],["efaturaearşiveirsaliyeveedeftersüreçleri","Kritik","YASAL","E-fatura/e-defter süreçleri yasal yükümlülüktür.","C2.04"],["malimühürveelektronikimzalarıngeçerlilik","Kritik","YASAL","Mali mühür süresi dolarsa belge üretilemez.","C2.05"],["efaturaveedefterişlemlerindekihataveretd","Önemli","","","C2.06"],["rparobotiksüreçotomasyonuotomatikbetikve","Normal","","","C2.07"],["manuelyapılanverigirişiveaktarımadımları","Normal","","","C2.08"],["edefterberatefaturaveearşivkayıtlarıyasa","Kritik","YASAL","Saklama süresi (TTK, VUK) ihlali idari yaptırım doğurur.","C2.09"],["entegratörveyagibservisikesildiğindeefat","Önemli","","","C2.10"],["dönemkapanışındansonrageçmişdönemkayıtla","Kritik","ERP","Geriye dönük kayıt, hata veya hile riskinin klasik kontrolüdür.","C2.11"],["fizikistoksayımıileerpstokkayıtlarıperiy","Önemli","","","C2.12"],["erpdışındacrmmesikbordrodokümanyönetimie","Normal","","","C3.01"],["heruygulamaiçinişbirimisorumlusuteknikso","Normal","","","C3.02"],["kullanılanyazılımlarıntedarikçidesteğisü","Önemli","","","C3.03"],["çalışanlarınbtbirimininbilgisidışındakul","Önemli","","","C3.04"],["erpvekritikişuygulamalarındayedeklemekul","Önemli","","","C3.05"],["yenibiryazılımsatınalınmadanveyadevreyea","Normal","","","C3.06"],["buluttabanlıuygulamalarınörnedevletenteg","Kritik","ERIS","","C3.07"],["dışhizmetsağlayıcılarınerpveişuygulamala","Önemli","","Ağ katmanı tedarikçi erişimi A4.05 için Kritik; burada uygulama katmanı değerlendirilir.","C3.08"],["bulutsaasveyazılımtedarikçilerindeverini","Önemli","","KVKK m.9 ihlali yaptırım doğurur ama çoğu kurumda yaygın bir eksiktir; önce envanter gerekir.","C3.09"],["yönetimveoperasyonraporlarınınenvanterir","Normal","","","C4.01"],["standartraporlarerpbiiçindemiexceledışaa","Normal","","","C4.02"],["kpitanımlarıformülkaynaksahiptekvetutarl","Normal","","","C4.03"],["finansinsankaynaklarıveüretimraporlarına","Önemli","","","C4.04"],["biplatformupowerbiqliktableauvbkurumsalo","Normal","","","C4.05"],["yönetimpanolarısatışüretimstokfinansgünc","Normal","","","C4.06"],["yönetimraporlarındakiverilerkaynaksistem","Önemli","","","C4.07"],["işletmeverileriyalnızcageçmişperformansı","Normal","","","C4.08"],["malitablolarstokmaliyetveyasalraporlarih","Önemli","","","C4.09"],["maliyetfinansalveyönetimraporlarınıürete","Önemli","","","C4.10"],["erpvekritikuygulamalardatestvecanlıortam","Kritik","ERP","","C5.01"],["testortamındagerçekmüşteripersonelveyafi","Önemli","","Ayrı test ortamı yoksa Uygulanamaz seçilebilir (bkz. C5.01).","C5.02"],["erpgeliştirmevebakımhizmetiverendışfirma","Önemli","","","C5.03"],["desteksürecitalepkaydıöncelikhizmetsüres","Normal","","","C5.04"],["kritikkişibağımlılığıtekkişibilgisitespi","Önemli","","","C5.05"],["erpvekritikuygulamalardadeğişikliklertal","Kritik","ERP","","C5.06"],["erpvekritikuygulamalarınyanıtsüreleriizl","Normal","","","C5.07"],["işstratejisiyleuyumluyazılıbirdijitaldön","Önemli","","","D1.01"],["üstyönetimdijitaldönüşümesponsorlukyapıy","Önemli","","","D1.02"],["dijitalprojeleriçinayrılmışbütçeöncelikk","Normal","","","D1.03"],["dijitaldönüşümkurulukomitesidüzenlitopla","Normal","","","D1.04"],["bilgigüvenliğivebtpolitikalarıbilgigüven","Önemli","","","D1.05"],["dijitalveerpprojeleriiçinprojeyönetimyön","Önemli","","","D1.06"],["btvebilgigüvenliğiperformansıolaykesinti","Önemli","","","D1.07"],["kritikişsüreçleriharitalanmışnetsürecesa","Önemli","","","D2.01"],["kğıtsızişakışıebyseimzadijitalonayyaygın","Normal","","","D2.02"],["süreçperformansısürehataoranıyenidenişis","Normal","","","D2.03"],["müşteritedarikçiveişortaklarıyladijitalk","Normal","","","D2.04"],["üretimvesahaverilerimakinedurumukaliteiz","Normal","","","D2.05"],["çalışanlarındijitalyetkinliklerideğerlen","Önemli","","","D3.01"],["dönüşümprojelerindeiletişimeğitimvedeğiş","Önemli","","","D3.02"],["dijitaldönüşümlideriveişbirimlerindedeği","Normal","","","D3.03"],["dijitalaraçlarınaktifkullanımıveözellikb","Normal","","","D3.04"],["çalışangeribildirimidijitalaraçlarsüreçl","Normal","","","D3.05"],["verisahibisorumlusuatanmışveripolitikası","Önemli","","","D4.01"],["verimimarisiveriambarıveriaktarımsüreçle","Normal","","","D4.02"],["çalışanlardaselfservisişlemleribiveanali","Normal","","","D4.03"],["kvkktemelyükümlülükleriyerinegetiriliyor","Kritik","YASAL","6698 sayılı KVKK kapsamında idari para cezası riski.","D4.04"],["çalışanlarınyapayzekaraçlarınıhangiamaçl","Önemli","","","D4.05"],["verininişkararlarındakietkisifaydakarark","Normal","","","D4.06"],["verikalitesimetrikleritamlıkdoğruluktuta","Önemli","","","D4.07"],["veriyaşamdöngüsüoluşturmasaklamaarşivimh","Önemli","","","D4.08"],["kişiselveriihlalihalindeilgilikişilereve","Kritik","YASAL","KVKK ihlal bildirimi Kurul kararına göre 72 saat içinde yapılmalıdır.","D4.09"],["dijitalinovasyonvepilotçalışmalariçinayr","Normal","","","D5.01"],["yeniteknolojiaiiotrpalowcodedenemelerisi","Normal","","","D5.02"],["dijitaldönüşümrisklerisiberoperasyoneluy","Önemli","","","D5.03"],["sürekliiyileştirmeyöntemleriörpdcaleansi","Normal","","","D5.04"],["sektörrakipeniyiuygulamakıyaslamasıbench","Normal","","","D5.05"],["ilgilimevzuatvestandartlarkvkk5651efatur","Önemli","","","D5.06"],["bucheckupgibibirolgunlukölçümüyıldaenazb","Normal","","","D5.07"],["btvebilgigüvenliğiriskleriyıldaenazbirke","Önemli","","","D5.08"],["btvebilgigüvenliğikontrolleribağımsızola","Önemli","","","D5.09"]];
const OKAT={VER:'Veri kaybı ve fidye yazılımı: yedek veya geri dönüş yoksa kayıp telafi edilemez. (CIS 11, ISO A.8.13, NIST PR.DS-11)',SUR:'İş sürekliliği: tek bir arıza operasyonu durdurur. (ISO A.5.30, A.8.14, NIST PR.IR-03)',ERIS:'Yetkisiz erişim ve hesap ele geçirme: saldırıların en sık başlangıcı. (CIS 5-6, ISO A.5.15-A.8.5, NIST PR.AA)',AG:'Saldırı yayılımı ve dışa açıklık: ağ ve çevre savunması. (CIS 4, 12, 13; ISO A.8.20-A.8.22; NIST PR.IR-01)',YAMA:'Bilinen açıkların kapatılması: güncel olmayan sistem doğrudan sömürülür. (CIS 7, ISO A.8.8, NIST ID.RA, PR.PS)',YASAL:'Yasal yükümlülük: ihlalde idari para cezası veya hukuki sorumluluk doğar.',OLAY:'Olay müdahalesi: plan yoksa olay yönetilemez, zarar ve yasal bildirim gecikir. (ISO A.5.24, NIST RS.MA, CIS 17)',ERP:'Mali kayıt bütünlüğü: kontrol yoksa hata ve hile fark edilmez. (COBIT BAI06/BAI07/DSS05, ISO A.8.31-A.8.32)'};
const OGEN={Önemli:'Kontrol yokluğu tek başına kesinti, veri kaybı veya yasal ihlal yaratmaz; güvenlik ve operasyon olgunluğu için gereklidir.',Normal:'İyileştirme ve olgunluk göstergesi; yokluğu doğrudan kesinti, veri kaybı veya yasal ihlal doğurmaz.'};
const nzm=s=>String(s||'').toLowerCase().replace(/[^a-z0-9çğıöşü]+/g,'');
function onemOner(q){const k=nzm(q.metin).slice(0,60),r=ONER.find(x=>k.startsWith(x[0]))||((q.tur||1)==1?ONER.find(x=>x[4]==q.kod):null);if(!r)return null;return{onem:r[1],gerekce:(r[1]=='Kritik'?OKAT[r[2]]||'':OGEN[r[1]])+(r[3]?' '+r[3]:'')}}
let OFLT='fark',OKON='',OSEC={};
const ORENK={Kritik:'#e05252',Önemli:'#e8893a',Normal:'#6aa7c9'};
function onemEkran(h){const L=V.tum.filter(q=>q.aktif!==false).map(q=>({q,o:onemOner(q)})),OV=L.some(x=>x.o),ks=[...new Set(L.map(x=>x.q.konu))],say=(f)=>['Kritik','Önemli','Normal'].map(k=>`${k} ${L.filter(x=>f(x)==k).length}`).join(' · '),fark=L.filter(x=>x.o&&x.o.onem!=x.q.onem);
 const ft=L.filter(x=>(!OKON||x.q.konu==OKON)&&((OFLT=='fark'&&OV)?(x.o&&x.o.onem!=x.q.onem):(OFLT=='tum'||OFLT=='fark')?true:x.q.onem==OFLT));
 h.innerHTML=`<h2>Önem dereceleri</h2><div class="b"><p>Her sorunun önem derecesi (Kritik, Önemli, Normal) skor ağırlığını ve “kritik açık” sayımını belirler. ${OV?'Önerilen düzey, soruların güvenlik ve operasyon etkisine ve ISO 27001, NIST CSF, CIS Controls, COBIT ile Türk mevzuatına göre hazırlanmıştır; karar denetçiye aittir. ':'Bu denetim türü için hazır öneri yoktur; düzeyi ölçütlere göre siz belirlersiniz. '}Değişiklik taslak denetimlerin skorlarına hemen yansır, onaylı denetimler onay anındaki değerle sabit kalır.</p>
 <details><summary><b>Ölçütler</b></summary>${OV?`<p><b style="color:${ORENK.Kritik}">Kritik:</b> kontrol yoksa veri kaybı, süreklilik kaybı, hesap ele geçirme veya yasal yaptırım doğar. <b style="color:${ORENK.Önemli}">Önemli:</b> güvenlik ve operasyon olgunluğu için gerekli; tek başına olay yaratmaz. <b style="color:${ORENK.Normal}">Normal:</b> iyileştirme ve olgunluk göstergesi.</p>`:`<p><b style="color:${ORENK.Kritik}">Kritik:</b> süreç sistem dışında yürürse mali kayıt doğruluğu, stok/maliyet doğruluğu, yasal yükümlülük veya işin sürekliliği doğrudan etkilenir (bu sorularda “kritik açık” sayılır). <b style="color:${ORENK.Önemli}">Önemli:</b> sürecin verimli ve izlenebilir yürümesi için gerekli; tek başına kesinti veya yasal sorun yaratmaz. <b style="color:${ORENK.Normal}">Normal:</b> iyileştirme ve olgunluk göstergesi.</p>`}</details>
 <p>Mevcut: ${say(x=>x.q.onem)}${OV?`<br>Önerilen: ${say(x=>x.o?x.o.onem:x.q.onem)}<br>Önerilenden farklı: <b>${fark.length}</b> soru${L.some(x=>!x.o)?` · ${L.filter(x=>!x.o).length} soru için öneri yok (yeni veya düzenlenmiş soru)`:''}`:''}</p></div>
 <div class="b f"><div class="g"><label>Göster<select onchange="OFLT=this.value;ciz()">${OV?`<option value="fark" ${OFLT=='fark'?'selected':''}>Önerilenden farklı olanlar</option>`:''}<option value="tum" ${(OFLT=='tum'||(OFLT=='fark'&&!OV))?'selected':''}>Tümü</option>${['Kritik','Önemli','Normal'].map(k=>`<option value="${k}" ${OFLT==k?'selected':''}>Mevcutta ${k}</option>`).join('')}</select></label><label>Konu<select onchange="OKON=this.value;ciz()"><option value="">Tüm konular</option>${ks.map(k=>`<option ${OKON==k?'selected':''} value="${esc(k)}">${esc(k)}</option>`).join('')}</select></label></div>
 ${OV?`<button class="p" onclick="onemUygula(${JSON.stringify(fark.map(x=>x.q.id))})" ${fark.length?'':'disabled'}>Tüm önerileri uygula (${fark.length})</button> <button onclick="onemUygula(Object.keys(OSEC).filter(k=>OSEC[k]).map(Number),true)">Seçili satırlara öneriyi uygula</button> <button onclick="OSEC={};ciz()">Seçimi temizle</button>`:''}</div>
 <div class="b t"><table><tr>${OV?'<th></th>':''}<th>No</th><th>Soru</th><th>Mevcut</th>${OV?'<th>Önerilen</th><th>Gerekçe</th>':''}</tr>${ft.map(({q,o})=>{const d=o&&o.onem!=q.onem;return `<tr style="${d?'background:#ffffff0d':''}">${OV?`<td><input type="checkbox" ${OSEC[q.id]?'checked':''} onchange="OSEC[${q.id}]=this.checked"></td>`:''}<td>${esc(q.kod)}</td><td>${esc(q.metin)}${stdText(q)!='–'?`<br><small>${esc(stdText(q))}</small>`:''}</td><td><select style="border-left:5px solid ${ORENK[q.onem]}" onchange="onemKaydet([{id:${q.id},onem:this.value}])">${['Kritik','Önemli','Normal'].map(k=>`<option ${q.onem==k?'selected':''}>${k}</option>`).join('')}</select></td>${OV?`<td>${o?`<span class="sv" style="background:${ORENK[o.onem]}">${o.onem}</span>${d?`<br><button onclick="onemKaydet([{id:${q.id},onem:'${o.onem}'}])">Uygula</button>`:''}`:'–'}</td><td><small>${esc(o?o.gerekce:'Bu soru için hazır öneri yok; ölçütlere göre kendiniz belirleyin.')}</small></td>`:''}</tr>`}).join('')||'<tr><td colspan="6">Bu filtreyle soru yok.</td></tr>'}</table></div>`}
async function onemKaydet(l){if(!l.length)return alert('Soru seçilmedi.');await api('onem_toplu',{liste:l});await yukle(A?.id)}
async function onemUygula(ids,sec){const L=ids.map(id=>{const q=V.tum.find(x=>x.id==id),o=q&&onemOner(q);return o&&o.onem!=q.onem?{id,onem:o.onem}:null}).filter(Boolean);if(!L.length)return alert(sec?'Seçili satırlarda önerilenden farklı soru yok.':'Uygulanacak fark yok.');if(!confirm(L.length+' sorunun önem derecesi önerilene göre değiştirilsin mi? Kritik soru sayısı ve skorlar değişebilir.'))return;OSEC={};await onemKaydet(L)}
let KF='';
function zorunluParola(){const o=document.createElement('div');o.style.cssText='position:fixed;inset:0;z-index:999;overflow:auto;background:#0f1720';document.body.appendChild(o);o.innerHTML=`<div style="max-width:420px;margin:10vh auto;padding:0 16px"><div class="b f"><h2>Parolanızı değiştirin</h2><p>Hesabınız yönetici tarafından oluşturuldu veya parolası sıfırlandı. Devam etmeden önce kendi parolanızı belirleyin (en az 8 karakter).</p><label>Mevcut (geçici) parola<input id="z0" type="password" autocomplete="current-password"></label><label>Yeni parola<input id="z1" type="password" autocomplete="new-password"></label><label>Yeni parola (tekrar)<input id="z2" type="password" autocomplete="new-password"></label><p id="zh" style="color:#ff9a9a"></p><button class="p" onclick="zorunluKaydet()">Parolayı değiştir</button> <button onclick="cikis()">Çıkış</button></div></div>`}
async function zorunluKaydet(){if($('z1').value!=$('z2').value){$('zh').textContent='Yeni parolalar aynı değil.';return}try{await api('parola',{eski:$('z0').value,yeni:$('z1').value});location.reload()}catch(e){}}
const IZAD={cevap:'Durum',kaynak:'Kanıt düzeyi',etki:'Etki',olas:'Olasılık',aciklama:'Cevap metni',kanit:'Kanıt referansı',oneri:'Bulgu/öneri'};
function izSatir(a){if(!a)return [];const o=[],t=x=>x?`“${x}”`:'boş';(a.c||[]).forEach(([id,k,e,y])=>{const q=V.tum.find(x=>x.id==id);o.push(`${q?q.kod:'soru '+id} · ${IZAD[k]||k}: ${t(e)} → ${t(y)}`)});if(a.cn>(a.c||[]).length)o.push(`… ve ${a.cn-a.c.length} değişiklik daha`);(a.al||[]).forEach(([k,e,y])=>o.push(`${k}: ${t(e)} → ${t(y)}`));if(a.dg)o.push('Başlık değerlendirmeleri değişti');if(a.ag)o.push('Başlık ağırlıkları değişti');if(a.bulgu)o.push(`Aksiyon planı: ${a.bulgu[0]} → ${a.bulgu[1]} satır, ${a.bulgu[2]} satırda değişiklik`);(a.ak||[]).forEach(x=>o.push(x));if(a.firma)o.push(a.firma);if(a.dosya)o.push(a.dosya);return o}
function izEkran(h){h.innerHTML='<h2>Değişiklik geçmişi</h2><div class="b">Yükleniyor…</div>';const id=A.id;api('iz_liste',{id}).then(l=>{if(S!='iz'||A.id!=id)return;h.innerHTML=`<h2>Değişiklik geçmişi</h2><div class="b">Bu denetimde kimin neyi ne zaman değiştirdiği kayıt altındadır (son ${l.length} kayıt, en yenisi üstte). Kayıtlar silinemez ve düzenlenemez; metin değişikliklerinde ilk 80 karakter saklanır.</div><div class="b t"><table><tr><th>Zaman</th><th>Kullanıcı</th><th>İşlem</th><th>Ayrıntı</th></tr>${l.map(r=>`<tr><td>${esc(r.zaman)}</td><td>${esc(r.kullanici)}</td><td>${esc(r.islem)}</td><td>${izSatir(r.ayrinti).map(esc).join('<br>')}</td></tr>`).join('')||'<tr><td colspan=4>Henüz kayıt yok.</td></tr>'}</table></div>`}).catch(()=>{})}
function soruyaGit(id){const q=V.sorular.find(x=>x.id==id);if(!q)return;KONU=q.konu;FIL='';git(q.kod[0]);let n=0;const t=setInterval(()=>{const e=$('q'+id);if(e){clearInterval(t);e.scrollIntoView({block:'center'});e.style.outline='3px solid #4fd1c5';setTimeout(()=>e.style.outline='',2500)}else if(++n>20)clearInterval(t)},80)}
function yt(m){const g=genel(),t=skor(V.sorular);return String(m||'').replace(/\{skor\}/g,g??'–').replace(/\{seviye\}/g,seviye(g,t.k)[0]).replace(/\{kritik\}/g,t.k).replace(/\{cevaplanan\}/g,t.n).replace(/\{toplam\}/g,V.sorular.length).replace(/\{firma\}/g,A.firma||'')}
function hazirlik(){const g=genel(),t=skor(V.sorular),r=[],ok=(d,m,y)=>r.push({d,m,y}),ac=V.sorular.filter(q=>!(A.c[q.id]||{}).cevap).length;
 ac?ok('Eksik',`${ac} soru cevapsız. Rapor ön değerlendirme olarak çıkar.`,`Cevaplayın veya kapsam dışıysa “${NAAD()}” seçin.`):ok('Tamam','Tüm sorular cevaplandı.');
 A.denetimSirketi?ok('Tamam','Denetim şirketi yazılı.'):ok('Uyarı','Denetim şirketi boş; kapak ve başlıkta görünmez.','Şirket bilgileri ekranından girin.');
 (A.bulgu||[]).length?ok('Tamam',`Aksiyon planında ${(A.bulgu||[]).length} satır var.`):ok(t.k?'Eksik':'Uyarı',`Aksiyon planı boş${t.k?` (${t.k} kritik açık var)`:''}.`,'Aksiyon planı ekranında “Kritik açıklardan taslak üret” ile başlayın; sorumlu ve tarih girin.');
 const bl_=A.bulgu||[],ac_=bl_.filter(b=>!['Tamamlandı','İptal'].includes(b.durum)),so_=ac_.filter(b=>!(b.sorumlu||'').trim()).length;
 if(bl_.length){so_?ok('Uyarı',`${so_} aksiyonun sorumlusu henüz atanmamış; raporda “Belirlenecek” yazar.`,'Belli olunca paket tablosundan toplu atayabilirsiniz.'):ok('Tamam','Tüm aksiyonların sorumlusu yazılı.');
  const hb=ac_.filter(b=>!b.hedef).length;hb?ok('Uyarı',`${hb} aksiyonun hedef tarihi henüz belirlenmemiş; raporda “Belirlenecek” yazar.`,'Belli olunca paket tablosundan paket bazında verebilirsiniz.'):0;
  const ht=[...new Set(ac_.map(b=>b.hedef).filter(Boolean))];ht.length==1&&ac_.length>3&&!hb?ok('Uyarı',`Tüm aksiyonların hedef tarihi aynı (${ht[0]}).`,'Önceliğe ve eforuna göre hedef tarihleri ayırın; paket tablosundan paket bazında verebilirsiniz.'):0;
  const es_=bl_.filter(b=>{const q=V.sorular.find(x=>x.id==b.q);return q&&b.oncelik!=q.onem}).length;es_?ok('Uyarı',`${es_} aksiyonun önceliği sorunun güncel önem derecesiyle uyuşmuyor (önem sonradan değişmiş olabilir).`,'Aksiyon satırlarının önceliğini güncelleyin veya gereksiz satırı silin.'):0;
  const ey=V.sorular.filter(q=>q.onem=='Kritik'&&PU[(A.c[q.id]||{}).cevap]<=25&&!bl_.some(b=>b.q==q.id)).map(q=>q.kod);ey.length?ok('Eksik',`${ey.length} kritik açığın aksiyonu yok: ${ey.slice(0,8).join(', ')}${ey.length>8?'…':''}.`,'“Kritik açıklardan taslak üret” ile ekleyin.'):0}
 if((A.gorus||'').length>750)ok('Uyarı',`Denetçi görüşü ${A.gorus.length} karakter; tek sayfa özette 750 karakterde kısaltılır, tamamı 7. bölümde yer alır.`,'Özette görünmesini istediğiniz cümleleri başa alın veya metni kısaltın.');
 const ym=[['gorus','Denetçi görüşü'],['oneriler','Ana öneriler'],['plan90','İlk 90 gün planı'],['kararlar','Yönetimden beklenen kararlar']].filter(x=>!(A[x[0]]||'').trim()).map(x=>x[1]);
 ym.length?ok('Eksik','Yönetici özeti metinleri boş: '+ym.join(', ')+'.','Yönetici özeti ekranının altındaki kutuları doldurun.'):ok('Tamam','Denetçi görüşü ve yönetim metinleri yazılı.');
 const mt=['gorus','oneriler','plan90','kararlar'].map(k=>A[k]||'').join(' ').replace(/\{[a-z]+\}/g,''),es=[];
 [...mt.matchAll(/(\d+)\s*\/\s*100/g)].forEach(m=>{if(g!=null&&+m[1]!=g)es.push(`“${m[0]}” (güncel: ${g}/100)`)});
 [...mt.matchAll(/(\d+)\s*kritik\s*(açık|kontrol)/gi)].forEach(m=>{if(+m[1]!=t.k)es.push(`“${m[0]}” (güncel: ${t.k})`)});
 es.length?ok('Eksik','Metinlerdeki rakamlar güncel sonuçla uyuşmuyor: '+es.join('; ')+'.','Rakamı düzeltin ya da {skor}, {kritik}, {cevaplanan}, {toplam} yer tutucularını kullanın; rapor üretilirken otomatik dolar.'):ok('Tamam','Metinlerdeki rakamlar güncel sonuçla uyumlu.');
 const dv=dogrulamaOran();dv!=null&&dv<50?ok('Uyarı',`Doğrulanan cevap oranı %${dv}. Skorlar ağırlıkla müşteri beyanına dayanıyor.`,'Kritik sorularda belge, ekran veya teknik kanıt toplayın.'):0;
 const yu=kaliteBul().filter(x=>x.sv=='Yüksek').length;
 yu?ok('Uyarı',`Cevap kalite kontrolünde ${yu} yüksek öncelikli ipucu var.`,'Cevap kalite kontrolü ekranını açın.'):ok('Tamam','Yüksek öncelikli kalite ipucu yok.');
 return r}
function dogrulamaOran(){let n=0,d=0;V.sorular.forEach(q=>{const c=A.c[q.id]||{};if(c.cevap&&PU[c.cevap]!=null){n++;if(c.kaynak=='Belge incelendi'||c.kaynak=='Teknik doğrulama')d++}});return n?Math.round(100*d/n):null}
function hazirlikKutu(){const r=hazirlik(),rn={Tamam:'#2fbf71',Uyarı:'#e0bd3a',Eksik:'#e05252'},e=r.filter(x=>x.d!='Tamam').length;
 return `<div class="b yok"><h3>Rapor hazırlık kontrolü ${e?`<small>(${e} madde bekliyor)</small>`:'<small>(hazır)</small>'}</h3>${r.map(x=>`<div style="margin:4px 0"><span class="sv" style="background:${rn[x.d]}">${x.d}</span> ${esc(x.m)}${x.y&&x.d!='Tamam'?` <small>→ ${esc(x.y)}</small>`:''}</div>`).join('')}</div>`}
function ozet(h){const l=konuSkor().filter(x=>x.s!=null).sort((a,b)=>b.s-a.s),g=genel(),t=skor(V.sorular);
 const acik=V.sorular.map(q=>({q,c:A.c[q.id]||{}})).filter(x=>PU[x.c.cevap]<100).map(x=>({...x,o:AG[x.q.onem]*(100-PU[x.c.cevap])})).sort((a,b)=>b.o-a.o).slice(0,15);
 const kl=x=>x.map(y=>cizgi(y.ad,y.s,seviye(y.s,y.k)[1])).join('');
 h.innerHTML=`<button class="p yok" onclick="word()">Word raporu indir</button> <button class="p yok" onclick="sunum()">Sunum indir (PowerPoint)</button> <button class="yok" onclick="excel()">Excel'e aktar</button> <button class="yok" onclick="print()">Yazdır / PDF</button><h1>${esc(turOf().ad)}: Yönetici Özeti Raporu</h1><p><b>${esc(A.firma)}</b><br>${[['Denetim şirketi',A.denetimSirketi],['Denetçi / ekip',A.denetci],['Tarih',((A.tarih||'')+' '+(A.saati||'')).trim()]].filter(x=>x[1]).map(x=>x[0]+': '+esc(x[1])).join(' · ')}${A.kapsam||A.gorusulen?'<br>'+[['Kapsam',A.kapsam],['Görüşülen kişiler',A.gorusulen]].filter(x=>x[1]).map(x=>x[0]+': '+esc(x[1])).join(' · '):''}</p>${hazirlikKutu()}${kartlar()}${riskKutu()}
 <div class="g"><div class="b">${halka(g)}<p>${t.n} / ${V.sorular.length} soru değerlendirildi. Genel skor ${g??'–'}, ${seviye(g,t.k)[0]}. Kritik açık: ${t.k}.${t.n<V.sorular.length?' Sorular tamamlanmadığı için ön değerlendirmedir.':''}</p></div><div class="b"><h3>Cevap dağılımı</h3>${dagilim()}</div></div>
 <div class="b"><h3>Başlık skorları</h3>${Object.entries(GR).map(([k,x])=>{const r=skor(V.sorular.filter(q=>q.kod[0]==k)),s=r.s;return cizgi(k+'. '+x[0],s,seviye(s,r.k)[1])}).join('')}</div>
 ${esOn()?uyumKisa():''}<div class="g">${radar()?`<div class="b"><h3>${esc(GR[Object.keys(GR).find(g=>GR[g][2])][0])}</h3>${radar()}</div>`:''}<div class="b"><h3>En yüksek skorlu 5 konu</h3>${kl(l.slice(0,5))}<h3>En zayıf 5 konu</h3>${kl(l.slice(-5).reverse())}</div></div>
 <div class="b"><h3>Konu ısı haritası</h3>${isi()}</div>
 ${Object.entries(GR).map(([g,x])=>{const r=skor(V.sorular.filter(q=>q.kod[0]==g)),d=A.dg?.[g]||{};return `<div class="b"><h3>${g}. ${x[0]}: ${r.s??'–'} (${seviye(r.s,r.k)[0]}), kritik açık ${r.k}</h3>${[['gorus','Değerlendirme'],['risk','Risk yorumu'],['oneri','Öneri']].map(([f,ad])=>d[f]?`<p><b>${ad}:</b> <span style="white-space:pre-wrap">${esc(d[f])}</span></p>`:'').join('')}</div>`}).join('')}
 <div class="b t"><h3>En öncelikli 15 açık</h3><table>${acik.map(({q,c})=>`<tr><td style="border-left:5px solid ${RENK[c.cevap]}">${esc(q.kod)}<br>${c.cevap}</td><td>${esc(q.metin)}<br><small>${esc(c.oneri||c.aciklama)}</small></td><td>${q.onem}</td>${refOn()?`<td>${esc(stdText(q))}</td>`:''}</tr>`).join('')}</table></div>
 <div class="b t"><h3>Aksiyon planı</h3><table><tr><th>Öncelik</th><th>Bulgu</th><th>Aksiyon</th><th>Sorumlu / tarih</th><th>Durum</th></tr>${sirali().length?'':'<tr><td colspan="5">Aksiyon planı henüz girilmedi.</td></tr>'}${sirali().map(b=>`<tr><td>${b.oncelik}</td><td>${b.paket?'<b>['+esc(b.paket)+']</b><br>':''}${esc(b.soruNo)} ${esc(b.konu)}: ${esc(b.metin)}</td><td>${esc(b.oneri)}</td><td>${b.sorumlu||b.hedef?esc(b.sorumlu)+'<br>'+esc(b.hedef):'<i>Belirlenecek</i>'}</td><td>${b.durum}</td></tr>`).join('')}</table></div>
 ${[['gorus','Denetçi görüşü'],['oneriler','Ana öneriler'],['plan90','İlk 90 gün planı'],['kararlar','Yönetimden beklenen kararlar']].map(([k,ad])=>`<div class="b"><h3>${ad}</h3><textarea class="yok" rows="4" ${kilit()} onchange="A.${k}=this.value;kaydet();ciz()">${esc(A[k])}</textarea><div style="white-space:pre-wrap">${esc(yt(A[k]))}</div></div>`).join('')}`}
function form(q){const i=q.id,p=q.aktif===false;return `<div class="b" style="${p?'opacity:.6':''}"><div class="g f"><label>No (otomatik) · ilk liste: ${esc(q.ref||'–')}<input value="${esc(q.kod)}" readonly></label><label>Konu<input id="k${i}" value="${esc(q.konu)}"></label><label>Önem<select id="o${i}">${sec(Object.keys(AG),q.onem)}</select></label><label>Hızlı check-up<select id="h${i}"><option value="0">Hayır</option><option value="1" ${q.hizli?'selected':''}>Evet</option></select></label></div><div class="g f">${ESV()?`<label>NIST CSF 2.0<input id="ns${i}" value="${esc(q.nist)}"></label><label>ISO 27001<input id="is${i}" value="${esc(q.iso)}"></label><label>CIS<input id="cs${i}" value="${esc(q.cis)}"></label><label>Eşleme<select id="ed${i}"><option value="0">Taslak</option><option value="1" ${q.eslemeDog?'selected':''}>Doğrulandı</option></select></label>`:''}<label>Referans (madde)<input id="rf${i}" value="${esc(q.refm)}"></label></div><textarea id="m${i}" rows="3" aria-label="Soru">${esc(q.metin)}</textarea><label>Kontrol ipucu / beklenen kanıt (denetçiye yardımcı not)<input id="ip${i}" value="${esc(q.ipucu)}"></label><button onclick="soru(${i})">Güncelle</button> <button onclick="soruAktif(${i},${p})">${p?'Aktif yap':'Pasif yap'}</button> <button onclick="soruSil(${i})">Sil</button> <b>${p?'Pasif':''}</b>${p&&q.pasifNot?' <small>'+esc(q.pasifNot)+'</small>':''}</div>`}
async function soru(i){const d={id:i,konu:$('k'+i).value.trim(),onem:$('o'+i).value,hizli:$('h'+i).value=='1',...(ESV()?{nist:$('ns'+i).value.trim(),iso:$('is'+i).value.trim(),cis:$('cs'+i).value.trim(),eslemeDog:$('ed'+i).value=='1'}:{}),refm:$('rf'+i).value.trim(),ipucu:$('ip'+i).value.trim(),metin:$('m'+i).value.trim()};if(!d.konu||!d.metin)return alert('Konu ve soru boş olamaz.');await api('soru',d);yukle(A?.id)}
async function soruAktif(id,a){await api('soru',{id,aktif:a});yukle(A?.id)}
async function soruSil(id){if(confirm('Soru silinsin mi? Pasif yapmak, silmeden çıkarır.')){await api('soru_sil',{id});yukle(A?.id)}}
async function baslikKaydet(g){const ad=$('bg'+g).value.trim();if(!ad)return;await api('baslik',{kod:g,ad,agirlik:+$('bw'+g).value,radar:$('br'+g).value=='1'});yukle(A?.id)}
async function baslikEkle(){const ad=$('bgyeni').value.trim();if(!ad)return alert('Başlık adı girin.');await api('baslik',{ad,agirlik:+$('bwyeni').value});yukle(A?.id)}
async function baslikSil(g){const n=V.tum.filter(q=>q.g==g).length;if(confirm(`“${GR[g][0]}” başlığı ve ${n} sorusu silinsin mi? Bu işlem geri alınamaz.`)){await api('baslik_sil',{kod:g});yukle(A?.id)}}
async function birlestirmeGeri(){if(confirm('Birleştirilen tüm sorular yeniden aktif olur ve genişletilen metinler ilk haline döner. Devam edilsin mi?')){await api('birlestirme_geri',{});yukle(A?.id)}}
async function yeniKonu(){const g=$('yg').value,ad=$('yk').value.trim(),m=$('ym').value.trim();if(!ad||!m)return alert('Konu adı ve ilk soru gerekli.');KONU=ad;await api('soru',{g,konu:ad,onem:$('yo').value,kw:+$('yw').value,metin:m,aktif:true});yukle(A?.id)}
async function konuAg(){await api('konu_agirlik',{konu:KONU,kw:+$('kw').value});yukle(A?.id)}
async function konuAd(){const y=$('kad').value.trim();if(!y)return;await api('konu',{eski:KONU,yeni:y});KONU=y;yukle(A?.id)}
async function konuAktif(a){await api('konu_aktif',{konu:KONU,aktif:a});yukle(A?.id)}
async function konuSil(){if(confirm(`“${KONU}” konusu ve tüm soruları silinsin mi? Pasif yapmak, silmeden çıkarır.`)){await api('konu_sil',{konu:KONU});KONU='';yukle(A?.id)}}
async function soruEkle(){const m=$('sm').value.trim(),k=V.tum.find(q=>q.konu==KONU);if(!m||!k)return;await api('soru',{g:k.g,konu:KONU,onem:$('so').value,metin:m,aktif:true});yukle(A?.id)}
function sorular(h){const ks=konular('',V.tum);if(!ks.includes(KONU))KONU=ks[0]||'';const l=V.tum.filter(q=>q.konu==KONU),pk=l.length&&l.every(q=>q.aktif===false);
 h.innerHTML=`<h2>Soru ve konu yönetimi</h2><p>Aktif soru: ${V.tum.filter(q=>q.aktif!==false).length} / ${V.tum.length}, hızlı check-up kapsamı: ${V.tum.filter(q=>q.aktif!==false&&q.hizli).length}. Numaralar ve sıra otomatik verilir; yalnız aktif sorular numaralanır ve skor, rapor ve cevap ekranlarında görünür.</p>${TUR==1?`<div class="b"><button onclick="birlestirmeGeri()">Birleştirmeleri geri al (tüm sorular aktif, ilk metinler)</button></div>`:''}
 <div class="b f"><h3>Başlıklar</h3>${Object.entries(GR).map(([g,x])=>`<div class="g"><label>${g} başlık adı<input id="bg${g}" value="${esc(x[0])}"></label><label>Varsayılan ağırlık (%)<input id="bw${g}" type="number" min="0" max="100" value="${x[1]}"></label><label>Radar grafiği<select id="br${g}"><option value="0">Hayır</option><option value="1" ${x[2]?'selected':''}>Evet</option></select></label><div><br><button onclick="baslikKaydet('${g}')">Güncelle</button> <button onclick="baslikSil('${g}')">Sil</button></div></div>`).join('')}<div class="g"><label>Yeni başlık adı<input id="bgyeni"></label><label>Ağırlık (%)<input id="bwyeni" type="number" min="0" max="100" value="10"></label><div><br><button class="p" onclick="baslikEkle()">Başlık ekle</button></div></div></div><div class="b f"><h3>Excel ile toplu işlem (bu tür)</h3><button onclick="location='/api/tur_sablon'">Şablonu indir</button> <button onclick="location='/api/tur_disari?tur='+TUR">Mevcut soruları Excel'e aktar</button><p></p><label>Doldurulmuş şablon (.xlsx)<input type="file" accept=".xlsx" id="tf${TUR}"></label><p></p><button onclick="turIce('ekle',TUR)">Ekle (mevcut sorulara dokunmaz)</button> <button onclick="turIce('degistir',TUR)">Tümünü değiştir (denetim yoksa)</button></div><div class="b f"><h3>Yeni konu ekle</h3><div class="g"><label>Başlık<select id="yg">${Object.entries(GR).map(([g,x])=>`<option value="${g}">${g}. ${x[0]}</option>`).join('')}</select></label><label>Konu adı<input id="yk"></label><label>Önem<select id="yo">${sec(Object.keys(AG),'Önemli')}</select></label><label>Konu ağırlığı (1-5)<select id="yw">${sec([1,2,3,4,5],3)}</select></label></div><label>İlk soru<textarea id="ym" rows="2"></textarea></label><button class="p" onclick="yeniKonu()">Konu ekle</button></div>
 <div class="b f"><label>Düzenlenecek konu<select onchange="KONU=konular('',V.tum)[this.value];ciz()">${ks.map((k,n)=>{const t=V.tum.filter(q=>q.konu==k);return `<option value="${n}" ${k==KONU?'selected':''}>${esc(k)} (${t.filter(q=>q.aktif!==false).length}/${t.length})${t.every(q=>q.aktif===false)?' - pasif':''}</option>`}).join('')}</select></label><label>Konu adı<input id="kad" value="${esc(kAd(KONU))}"></label><label>Konu ağırlığı (1-5)<select id="kw">${sec([1,2,3,4,5],l[0]?.kw??3)}</select></label><button onclick="konuAg()">Ağırlığı kaydet</button> <button onclick="konuAd()">Adı değiştir</button> <button onclick="konuAktif(${pk})">${pk?'Konuyu aktif yap':'Konuyu pasif yap'}</button> <button onclick="konuSil()">Konuyu sil</button></div>
 <div class="b f"><h3>Bu konuya soru ekle</h3><textarea id="sm" rows="2" aria-label="Yeni soru"></textarea><select id="so" style="width:auto">${sec(Object.keys(AG),'Önemli')}</select> <button class="p" onclick="soruEkle()">Soru ekle</button></div>`+l.map(form).join('')}
basla();
</script></html>"""


DEFAULT_OLCEK = [{"ad": "Tam karşılıyor", "puan": 100, "renk": "#2fbf71"}, {"ad": "Büyük ölçüde", "puan": 75, "renk": "#8ac44a"}, {"ad": "Kısmen", "puan": 50, "renk": "#e0bd3a"},
                 {"ad": "Zayıf", "puan": 25, "renk": "#ee8a35"}, {"ad": "Yok", "puan": 0, "renk": "#e5484d"}, {"ad": "Bilinmiyor", "puan": 0, "renk": "#a77bd8"}, {"ad": "Uygulanamaz", "puan": None, "renk": "#7d8b96"}]
OLCEK_ONAYAR = [
    {"ad": "Olgunluk (varsayılan, 5 kademe)", "olcek": DEFAULT_OLCEK},
    {"ad": "Uygunluk (Uygun / Kısmen uygun / Uygun değil)", "olcek": [{"ad": "Uygun", "puan": 100, "renk": "#2fbf71"}, {"ad": "Kısmen uygun", "puan": 50, "renk": "#e0bd3a"}, {"ad": "Uygun değil", "puan": 0, "renk": "#e5484d"}, {"ad": "Uygulanamaz", "puan": None, "renk": "#7d8b96"}]},
    {"ad": "Uygunsuzluk sınıfları (gözlem, minör, majör)", "olcek": [{"ad": "Uygun", "puan": 100, "renk": "#2fbf71"}, {"ad": "Gözlem", "puan": 75, "renk": "#8ac44a"}, {"ad": "Minör uygunsuzluk", "puan": 40, "renk": "#ee8a35"}, {"ad": "Majör uygunsuzluk", "puan": 0, "renk": "#e5484d"}, {"ad": "Uygulanamaz", "puan": None, "renk": "#7d8b96"}]},
    {"ad": "Evet / Hayır", "olcek": [{"ad": "Evet", "puan": 100, "renk": "#2fbf71"}, {"ad": "Hayır", "puan": 0, "renk": "#e5484d"}, {"ad": "Uygulanamaz", "puan": None, "renk": "#7d8b96"}]}]
_tl = threading.local()
def _harita(ol): return ({o["ad"]: o["puan"] for o in ol if o.get("puan") is not None}, {o["ad"]: o["renk"].lstrip("#").upper() for o in ol})
_VARSAYILAN = _harita(DEFAULT_OLCEK)
class _OlcekHaritasi(Mapping):
    """Raporlar oluşturulurken, çalışan iş parçacığının (isteğin) cevap ölçeğini döndürür."""
    def __init__(self, i): self.i = i
    def _d(self): return (getattr(_tl, "h", None) or _VARSAYILAN)[self.i]
    def __getitem__(self, k): return self._d()[k]
    def __iter__(self): return iter(self._d())
    def __len__(self): return len(self._d())
PU = _OlcekHaritasi(0)
RENK = _OlcekHaritasi(1)
def esik_hesap(ol):
    """“Kritik açık” eşiği: en az 4 farklı puan varsa ikinci en düşük puan (varsayılan ölçekte 25), yoksa yalnız 0."""
    v = sorted({o["puan"] for o in ol if o.get("puan") is not None})
    return v[1] if len(v) >= 4 else 0
def ESIK(): return getattr(_tl, "esik", 25)
def olcek_ayarla(ol): _tl.h = _harita(ol); _tl.esik = esik_hesap(ol)
AG = {"Kritik": 3, "Önemli": 2, "Normal": 1}
GRP = {"A": "BT Altyapı Yönetimi", "B": "Bilgi Güvenliği Yönetimi", "C": "ERP ve Dijital Dönüşüm", "D": "Dijital Olgunluk"}
YONTEM = ("Denetim; yetkililerle yapılan görüşmeler, doküman incelemesi ve mümkün olan yerlerde teknik doğrulama ile yürütülmüştür. "
 "Kontrol seti NIST CSF 2.0, ISO 27001:2022, CIS Controls v8.1, COBIT 2019, KVKK ve e-Devlet gereklilikleri esas alınarak hazırlanmıştır. "
 "Her kontrol Tam karşılıyor (100), Büyük ölçüde (75), Kısmen (50), Zayıf (25), Yok (0) veya Bilinmiyor (0, risk olarak puanlanır) ölçeğiyle değerlendirilmiştir; Uygulanamaz cevaplar puanlamaya dahil edilmez. "
 "Konu skoru, soru önem ağırlıklarına (Kritik 3, Önemli 2, Normal 1) göre ağırlıklı ortalamadır. Başlık skoru, konu skorlarının konu ağırlığına (1-5) göre ağırlıklı ortalamasıdır; genel skor başlık ağırlıklarına göre hesaplanır. "
 "Seviyeler: Yeşil 80 ve üzeri, Sarı 60-79, Turuncu 40-59, Kırmızı 40 altı. İki veya daha fazla kritik kontrolde puan 25 veya altında kalırsa (örneğin Zayıf, Yok veya Bilinmiyor), skor ne olursa olsun seviye en fazla Sarı gösterilir.")
# ERP Check-up (Workcube) hazır denetim türü: (başlık, konu, konu ağırlığı, önem, hızlı, soru, kontrol ipucu, referans)
ERP_WC_BASLIK = [('A', 'Modül Kapsamı, Ana Veri ve Benimseme', 10), ('B', 'CRM, Teklif ve Satış (SD)', 14), ('C', 'Satınalma, Stok ve Depo', 18), ('D', 'Üretim Planlama ve Maliyet', 18), ('E', 'Finans, Muhasebe ve e-Dönüşüm', 18), ('F', 'İş Akışı, Proje, İK ve Dış Sistemler', 8), ('G', 'Raporlama ve Karar Destek', 14)]
ERP_WC_SORU = [
 ('A', 'Modül Kapsamı ve Kullanım Haritası', 5, 'Kritik', 1, 'Lisanslı Workcube modüllerinin ne kadarı günlük işte fiilen kullanılıyor?', 'Lisanslı modül listesini, son 90 günde kayıt üretilen modüllerle karşılaştırın. Kullanılmayan modülleri not alın.'),
 ('A', 'Modül Kapsamı ve Kullanım Haritası', 5, 'Kritik', 1, "İşletmenin ana iş akışları (teklif→sipariş→sevk→fatura→tahsilat; talep→satınalma→mal kabul→ödeme; üretim) baştan sona Workcube'de izlenebiliyor mu?", 'Bir müşteri siparişini ve bir satınalma siparişini rastgele seçip belge zincirini ekranda baştan sona izleyin.'),
 ('A', 'Modül Kapsamı ve Kullanım Haritası', 5, 'Önemli', 0, 'Az kullanılan veya hiç kullanılmayan lisanslı modüller için devreye alma ya da lisans sadeleştirme çalışması ne düzeyde yürütülüyor?', 'Seviyeler: Dışarıda = konu hiç ele alınmamış; Pasif kayıt = konuşulmuş, karar yok; Aktif = karar ve sorumlu var; Uçtan uca = takvimli plan var ve izleniyor. Kanıt: karar kaydı veya yol haritası.'),
 ('A', 'Modül Kapsamı ve Kullanım Haritası', 5, 'Önemli', 0, 'Modüllerin ve süreçlerin iş sahipleri belirlenmiş ve kullanım düzeyleri ne ölçüde izleniyor?', 'Seviyeler: Dışarıda = sahip yok; Pasif kayıt = sahip var, izlenmiyor; Aktif = sahip düzenli bakıyor; Uçtan uca = periyodik rapor ve gözden geçirme var. Kanıt: modül–süreç sahibi listesi.'),
 ('A', 'Ana Veri Standartları (Cari ve Ürün)', 4, 'Önemli', 1, 'Yeni cari kartı açılırken zorunlu alanlar, kodlama kuralı ve kategori standardı uygulanıyor mu?', 'Kanıt: Son 30 günde açılan cari kartlarından 10 örnek; eksik alan ve standart dışı kodları sayın.'),
 ('A', 'Ana Veri Standartları (Cari ve Ürün)', 4, 'Önemli', 1, 'Ürün/stok kartı standartları (kod yapısı, birim, kategori, varyasyon, KDV ve muhasebe kodu) uygulanıyor mu?', 'Kanıt: Son 30 günde açılan ürün kartlarından örnek; eksik alanlı kart sayısı.'),
 ('A', 'Ana Veri Standartları (Cari ve Ürün)', 4, 'Önemli', 1, 'Mükerrer cari/ürün kaydı kontrolü (vergi no, unvan, kod) yapılıyor mu?', 'Aynı vergi numarasına sahip birden fazla cari kartı var mı sorgulatın.'),
 ('A', 'Kullanıcı Yetkileri ve Kayıt Disiplini', 4, 'Önemli', 1, 'Kullanıcı yetkileri göreve/rolün gerektirdiği kapsamda mı, yoksa "iş aksamasın" diye genişletilmiş mi?', 'Yetki matrisini 3–5 kullanıcı için görev tanımıyla karşılaştırın.'),
 ('A', 'Kullanıcı Yetkileri ve Kayıt Disiplini', 4, 'Kritik', 0, 'Geçmiş tarihli fiş/fatura/hareket oluşturma, düzenleme ve silme yetkisi sınırlı ve kontrollü mü?', 'Kimlerde açık olduğunu ve son dönemde yapılan geriye dönük değişiklikleri sorgulayın.'),
 ('A', 'Kullanıcı Yetkileri ve Kayıt Disiplini', 4, 'Önemli', 1, 'Süreç notları, revizyonlar ve onay geçmişi Workcube içinde mi tutuluyor, yoksa e-posta ve mesajlaşmada mı kalıyor?', 'Bir sipariş veya teklif üzerindeki notları ve revizyon geçmişini gösterin.'),
 ('A', 'Veri Temizliği ve Arşiv', 2, 'Normal', 0, 'Pasif kartlar, kapanmamış eski siparişler ve bekleyen taslaklar periyodik olarak kapatılıyor mu?', 'Kanıt: Açık/vadesi geçmiş sipariş ve bekleyen taslak listesi.'),
 ('A', 'Kullanıcı Benimsemesi ve Eğitim', 3, 'Önemli', 0, "Her departmanın kullanıcıları işlerini fiilen Workcube'de mi yapıyor?", 'Departman bazında son 30 günde işlem yapan kullanıcı sayısını toplam kullanıcıyla karşılaştırın.'),
 ('A', 'Kullanıcı Benimsemesi ve Eğitim', 3, 'Normal', 0, 'Yeni personel ve süreç değişiklikleri için kullanım eğitimi ve güncel kılavuz ne düzeyde sağlanıyor?', 'Seviyeler: Dışarıda = eğitim/kılavuz yok; Pasif kayıt = ihtiyaç olunca bilen biri anlatıyor; Aktif = planlı eğitim ve kılavuz var; Uçtan uca = eğitim kayıtlı, kılavuz güncel, etkinliği ölçülüyor. '),
 ('A', 'Kullanıcı Benimsemesi ve Eğitim', 3, 'Önemli', 1, 'Kritik süreçlerin sistem bilgisi tek kişiye bağımlı olmaktan ne ölçüde çıkarılmış (yedek kullanıcı, doküman, ortak bilgi)?', 'Seviyeler: Dışarıda = her şey bir kişide; Pasif kayıt = yedek kişi var ama bilgisi zayıf; Aktif = yedek kişi ve temel doküman var; Uçtan uca = yedekler eğitimli, süreçler dokümante, rotasyon yapılıyor. Sorun: o kişi yarın yoksa süreç sürer mi?'),
 ('B', 'CRM ve Müşteri Takibi', 3, 'Önemli', 0, 'Müşteri/aday kayıtları, görüşme-ziyaret notları ve satış fırsatları CRM modülünde mi tutuluyor?', 'Satış ekibinin müşteri notlarını nerede tuttuğunu sorun; Excel/Outlook varsa not alın.'),
 ('B', 'CRM ve Müşteri Takibi', 3, 'Normal', 0, 'Satış hunisi ve kaybedilen fırsatların nedenleri sistemden izlenebiliyor mu?', 'Fırsat aşamalarını ve kayıp nedeni raporunu gösterin.'),
 ('B', 'CRM ve Müşteri Takibi', 3, 'Normal', 0, "Müşteri şikâyeti, servis ve talep kayıtları Workcube'de mi yürütülüyor?", 'Son şikâyetlerin kaydını ve kapanış sürecini izleyin.'),
 ('B', 'Teklif ve Fiyatlama', 4, 'Önemli', 1, "Teklifler Workcube'de hazırlanıp revizyonlarıyla birlikte tutuluyor mu?", 'Bir tekliften 3 revizyonu gösterin; Word/Excel teklifleri varsa not alın.'),
 ('B', 'Teklif ve Fiyatlama', 4, 'Kritik', 1, 'Onaylanan teklifler yeniden yazılmadan, tek tıkla siparişe dönüştürülüyor mu?', 'Dönüşmüş bir teklif–sipariş çiftini örnekleyin.'),
 ('B', 'Teklif ve Fiyatlama', 4, 'Önemli', 0, 'Fiyat listeleri, iskonto limitleri ve kampanyalar sistemde tanımlı mı; limit aşımı onaya düşüyor mu?', 'Fiyat listesi sahibi ve son güncelleme tarihi; limit aşan bir örnek.'),
 ('B', 'Sipariş Yönetimi', 4, 'Kritik', 1, 'Müşteri siparişlerinin tamamı sistemde açılıyor mu (telefon/e-posta siparişleri sonradan mı giriliyor)?', 'Kanıt: Son 30 günde sevk edilen siparişlerin sipariş tarihi ile sevk tarihini karşılaştırın.'),
 ('B', 'Sipariş Yönetimi', 4, 'Önemli', 0, 'Açık siparişler ve termin sapmaları sistem raporlarıyla takip ediliyor mu?', 'Kanıt: Açık/vadesi geçmiş sipariş listesi.'),
 ('B', 'Sipariş Yönetimi', 4, 'Kritik', 1, 'Sipariş veya sevk aşamasında cari bakiye, vade aşımı ve risk limiti otomatik kontrol ediliyor mu?', 'Limit aşan bir müşteri için sistemin uyarı/bloke davranışını gösterin.'),
 ('B', 'Sevkiyat, İrsaliye ve Faturalama', 5, 'Kritik', 1, 'Depo çıkışı, irsaliye ve fatura tek zincirde, siparişe bağlı olarak mı oluşuyor?', 'Bir faturadan geriye irsaliye ve siparişe gidin; kopuk belge sayısını not edin.'),
 ('B', 'Sevkiyat, İrsaliye ve Faturalama', 5, 'Önemli', 1, 'İade, iptal ve değişim işlemleri stoku ve muhasebeyi tutarlı güncelliyor mu?', 'Son iade faturasının stok ve muhasebe hareketlerini kontrol edin.'),
 ('B', 'Sevkiyat, İrsaliye ve Faturalama', 5, 'Önemli', 0, 'Sevkiyat planlaması (araç, rota, kargo) ve teslimat teyidi sistemde mi izleniyor?', 'Kargo/sevk takibinin Excel ya da dış programda yürütülüp yürütülmediğini sorun.'),
 ('C', 'Satınalma Talebi ve Sipariş', 4, 'Önemli', 1, 'Satınalma talepleri sistemde ve gerçek ihtiyaçtan (minimum stok, satış, proje, üretim) mi doğuyor, yoksa telefon/e-posta ile mi başlıyor?', 'Son 10 talebin kaynağını ve açılış biçimini sorun.'),
 ('C', 'Satınalma Talebi ve Sipariş', 4, 'Kritik', 1, "Satınalma siparişlerinin tamamı önce Workcube'de açılıp onaylanıyor mu (sipariş sonradan faturayla mı kaydediliyor)?", 'Kanıt: Son 30 gündeki alış faturalarının kaçında önceden açılmış sipariş var?'),
 ('C', 'Satınalma Talebi ve Sipariş', 4, 'Önemli', 0, 'Alternatif teklif karşılaştırması, anlaşmalı fiyatlar ve tedarikçi performansı sistem üzerinden mi yürütülüyor?', 'Teklif karşılaştırma kaydı ve tedarikçi değerlendirme raporu.'),
 ('C', 'Satınalma Talebi ve Sipariş', 4, 'Normal', 0, 'Tedarikçi teslim takibi ve geciken siparişler sistem raporlarıyla izleniyor mu?', 'Bekleyen satınalma siparişleri raporu.'),
 ('C', 'Mal Kabul ve Alış Maliyeti', 4, 'Kritik', 1, 'Mal kabul, satınalma siparişine ve irsaliyeye karşı sistemde mi yapılıyor?', 'Son 5 mal kabulün siparişe bağlı olup olmadığını izleyin.'),
 ('C', 'Mal Kabul ve Alış Maliyeti', 4, 'Önemli', 1, "Alış faturaları sipariş ve mal kabul ile sistemde eşleştiriliyor mu (3'lü eşleştirme)?", 'Son 5 alış faturasının sipariş ve irsaliye bağını kontrol edin.'),
 ('C', 'Mal Kabul ve Alış Maliyeti', 4, 'Normal', 0, 'İthalat/nakliye gibi ek maliyetler alış maliyetine sistemde yansıtılıyor mu (varsa)?', 'Bir ithalat dosyasının maliyet dağıtımını gösterin.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Kritik', 1, 'Tüm stok hareketleri (giriş, çıkış, transfer) anlık olarak sisteme işleniyor mu?', 'Fiziksel sayım ile sistem stoğunu 5 kalemde karşılaştırın.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Önemli', 1, 'Depo, lokasyon ve raf yönetimi sistemde mi yürütülüyor ve fiili yerleşimle örtüşüyor mu?', 'Bir ürünün sistemdeki lokasyonu ile raftaki gerçek yerini karşılaştırın.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Önemli', 1, 'Lot/seri ve son kullanma tarihi takibi uygulanıyor ve fiili durumla örtüşüyor mu?', 'Bir lotun giriş–çıkış geçmişini ve SKT bilgisini kontrol edin.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Önemli', 1, 'Negatif stok uyarısı/engeli aktif mi ve eksi bakiye veren kalem sayısı düşük mü?', 'Kanıt: Negatif stok / eksi bakiye veren hareket raporu.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Önemli', 0, 'Depolar arası transferler ve yoldaki stok sistemde izleniyor mu?', 'Bir transferin çıkış ve giriş fişlerini karşılaştırın.'),
 ('C', 'Depo ve Stok Doğruluğu', 5, 'Normal', 0, 'Barkod/el terminali gibi saha araçları kullanılıyor mu?', 'Depo personelinin işlemleri kâğıt/Excel ile mi sisteme mi girdiğini gözlemleyin.'),
 ('C', 'Sayım ve Stok Kontrolü', 3, 'Önemli', 1, 'Dönemsel/döngüsel sayımlar sistemde yapılıyor, sayım farkları kök neden analiziyle mahsup fişine dönüşüyor mu?', 'Son sayım tutanağı ve mahsup fişi.'),
 ('C', 'Sayım ve Stok Kontrolü', 3, 'Normal', 0, 'Kritik stok seviyesi, yavaş hareket eden ve ölü stok sistem raporlarıyla izleniyor mu?', 'Stok yaşlandırma raporu.'),
 ('D', 'Ürün Ağacı ve Rotalar', 4, 'Kritik', 1, 'Üretimde kullanılan güncel reçete (BOM) ve revizyonları sistemdeki ile birebir aynı mı?', 'Bir mamulün sahadaki reçetesi ile sistem reçetesini karşılaştırın.'),
 ('D', 'Ürün Ağacı ve Rotalar', 4, 'Önemli', 0, 'İş merkezi/istasyon, operasyon süreleri ve rotalar tanımlı ve güncel mi?', 'Rota tanımı ve son güncelleme tarihi.'),
 ('D', 'Ürün Ağacı ve Rotalar', 4, 'Önemli', 0, 'Formül/reçete bilgisine erişim yetkisi ve revizyon onayı kontrol altında mı?', 'Reçeteyi kimlerin görüp değiştirebildiğini ve son revizyon onayını sorun.'),
 ('D', 'Planlama ve İş Emri', 4, 'Önemli', 0, 'Üretim planı ve malzeme ihtiyacı (MRP) satış siparişi ve stoktan sistemde mi çıkarılıyor?', 'Planlamacının kullandığı araç: Workcube mi Excel mi?'),
 ('D', 'Planlama ve İş Emri', 4, 'Kritik', 1, 'Üretim emirleri sistemde açılıp üretim bitince anlık kapatılıyor mu?', 'Kanıt: Açık/geciken iş emri listesi.'),
 ('D', 'Planlama ve İş Emri', 4, 'Önemli', 1, 'Hammadde sarfı, yarı mamul hareketi, fire ve duruş nedenleri sahadan sisteme giriliyor mu?', 'Bir iş emrinin sarf ve fire kayıtlarını inceleyin.'),
 ('D', 'Kalite ve İzlenebilirlik', 4, 'Önemli', 1, 'Hammadde giriş kalite kontrolü (kabul/ret, analiz sonucu) sistemde mi kaydediliyor?', 'Bir hammadde partisinin kalite kabul kaydını gösterin.'),
 ('D', 'Kalite ve İzlenebilirlik', 4, 'Önemli', 0, 'Proses ve son ürün kalite kontrol sonuçları sistemde mi tutuluyor?', 'Bir iş emrine bağlı kalite kayıtlarını inceleyin.'),
 ('D', 'Kalite ve İzlenebilirlik', 4, 'Kritik', 1, 'Parti/lot izlenebilirliği (hammaddeden müşteriye ve geriye doğru) sistemden çıkarılabiliyor mu?', 'Bir mamul lotundan geriye hammadde lotlarına, ileriye müşteri sevklerine izleyin.'),
 ('D', 'Kalite ve İzlenebilirlik', 4, 'Önemli', 0, 'Analiz sertifikası (COA), raf ömrü ve uygunsuz ürün/karantina süreçleri sistemde mi yönetiliyor?', 'Karantinadaki stok ve COA kaydı örneği.'),
 ('D', 'Kalite ve İzlenebilirlik', 4, 'Normal', 0, 'Tehlikeli madde (SDS/ADR) bilgileri ürün kartı veya belgelerle sistemde tutuluyor mu (kapsamdaysa)?', 'Bir tehlikeli ürünün kartındaki güvenlik bilgisi/ekini gösterin.'),
 ('D', 'Fason, Hurda ve Yan Ürün', 2, 'Normal', 0, 'Fason/dış üretim süreçleri sistemde izleniyor mu?', 'Fasona giden malzemenin çıkış–giriş kayıtları.'),
 ('D', 'Fason, Hurda ve Yan Ürün', 2, 'Normal', 0, 'Hurda, yan ürün ve iade hammadde hareketleri sistemde kayıtlı mı?', 'Son ayın hurda/yan ürün fişleri.'),
 ('D', 'Üretim Maliyeti ve Kârlılık', 5, 'Kritik', 1, "Ay sonu fiili üretim maliyeti (hammadde, işçilik, genel üretim gideri) Workcube içinde hesaplanıyor mu, yoksa Excel'de mi kuruluyor?", 'Son ay maliyet kapanışının hazırlandığı dosyayı/ekranı isteyin.'),
 ('D', 'Üretim Maliyeti ve Kârlılık', 5, 'Önemli', 0, 'Satılan malın maliyeti ve ürün/sipariş bazlı kârlılık sistemden alınabiliyor mu?', 'Bir ürün için maliyet–satış fiyatı–marj raporu.'),
 ('E', 'Muhasebe Entegrasyonu', 5, 'Kritik', 1, 'Operasyonel hareketler (fatura, irsaliye, tahsilat, ödeme) otomatik muhasebeleşiyor, manuel yevmiye oranı düşük mü?', 'Kanıt: Manuel yevmiye fişlerinin toplam fişlere oranı.'),
 ('E', 'Muhasebe Entegrasyonu', 5, 'Kritik', 0, "Muhasebe kayıtları Workcube'de mi tutuluyor, yoksa başka bir programa (mali müşavir/muhasebe yazılımı) yeniden mi giriliyor?", 'Çift girişin varlığını ve nedenini sorun.'),
 ('E', 'Muhasebe Entegrasyonu', 5, 'Önemli', 0, "Muhasebe şablonları ve hesap planı Workcube'de tanımlı olup operasyonel belgelerde otomatik kullanılıyor mu?", 'Muhasebe şablonu listesi; belgelerde elle hesap seçimi oranı.'),
 ('E', 'Muhasebe Entegrasyonu', 5, 'Önemli', 0, "Masraf merkezi ve proje bazlı kırılımlar Workcube'de tanımlı ve raporlarda kullanılıyor mu?", 'Masraf merkezi bazlı bir raporu gösterin.'),
 ('E', 'Kasa, Banka ve Mutabakat', 4, 'Önemli', 1, 'Banka ekstreleri ve POS hareketleri sistematik olarak içe alınıp cari/virman eşleştirmeleri zamanında yapılıyor mu?', 'Son ayın ekstre aktarımı ve açık kalan eşleşmeler.'),
 ('E', 'Kasa, Banka ve Mutabakat', 4, 'Kritik', 1, 'Tahsilatlar ve alacak vade takibi sistemde mi yürütülüyor (gecikme uyarıları dahil)?', 'Kanıt: Vadesi geçmiş alacak raporu ve tahsilat fişleri.'),
 ('E', 'Kasa, Banka ve Mutabakat', 4, 'Önemli', 1, 'Ödemeler, çek/senet ve borç vade takibi sistemde mi yürütülüyor?', 'Çek/senet portföyü ve ödeme planı raporu.'),
 ('E', 'Kasa, Banka ve Mutabakat', 4, 'Önemli', 0, 'Cari hesap mutabakatları (Ba/Bs dahil) sistem raporlarıyla yapılıyor mu?', 'Son mutabakat dönemi ve kullanılan rapor.'),
 ('E', 'Kasa, Banka ve Mutabakat', 4, 'Önemli', 0, 'Nakit akışı ve ödeme planı sistemden üretiliyor mu?', 'Haftalık/aylık nakit planının kaynağı.'),
 ('E', 'e-Dönüşüm (e-Fatura, e-Arşiv, e-İrsaliye, e-Defter)', 5, 'Kritik', 1, 'e-Fatura/e-Arşiv belgeleri Workcube içinden mi gönderiliyor ve alınıyor (ayrı portal/manuel yükleme yok mu)?', 'Son faturaların gönderim kanalını sorun.'),
 ('E', 'e-Dönüşüm (e-Fatura, e-Arşiv, e-İrsaliye, e-Defter)', 5, 'Önemli', 1, 'e-İrsaliye ve e-Defter süreçleri Workcube üzerinden yürütülüyor mu (kapsamdaysa)?', 'Gönderim ve berat kayıtlarını gösterin.'),
 ('E', 'e-Dönüşüm (e-Fatura, e-Arşiv, e-İrsaliye, e-Defter)', 5, 'Önemli', 0, 'Gelen e-faturalar siparişle ve muhasebe ile otomatik eşleşiyor mu?', 'Bir gelen e-faturanın siparişle eşleştirilme sürecini izleyin.'),
 ('E', 'Dış Ticaret ve Kur Yönetimi', 3, 'Önemli', 1, 'Dövizli belgeler (sipariş, fatura, tahsilat, ödeme) kuruyla işleniyor ve kur farkları otomatik hesaplanıyor mu?', 'Dövizli bir faturanın kur farkı fişini izleyin.'),
 ('E', 'Dış Ticaret ve Kur Yönetimi', 3, 'Önemli', 0, 'İthalat ve ihracat dosyaları (gümrük, navlun, ek masraflar, belgeler) sistemde mi izleniyor (varsa)?', 'Bir ithalat dosyasının belge ve masraf kayıtlarını gösterin.'),
 ('E', 'Dönem Sonu ve Bütçe', 3, 'Kritik', 1, 'Dönem sonu işlemleri (kur değerleme, amortisman, reeskont, kapanış fişleri) sistemde mi yapılıyor?', "Son kapanışta hangi işlemlerin Excel'de hazırlanıp fişle girildiğini sorun."),
 ('E', 'Dönem Sonu ve Bütçe', 3, 'Önemli', 1, 'Ay sonu finansal kapanış kaç günde tamamlanıyor ve darboğaz sistem içinde mi (veri tamamlama, mutabakat) yaşanıyor?', 'Kapanış süresini gün olarak not alın; en çok bekleyen kontrol nedir?'),
 ('E', 'Dönem Sonu ve Bütçe', 3, 'Normal', 0, "Bütçe ve gider takibi (bütçe–gerçekleşen) Workcube'de mi yürütülüyor?", 'Bütçe raporunun üretildiği ortam.'),
 ('E', 'Dönem Sonu ve Bütçe', 3, 'Normal', 0, 'Duran varlık kayıtları ve amortisman takibi sistemde mi?', 'Duran varlık listesi.'),
 ('E', 'Dönem Sonu ve Bütçe', 3, 'Normal', 0, 'Birden fazla şirket/işletme varsa tek sistemde yürütülüyor ve konsolide raporlanabiliyor mu (varsa)?', 'Şirketler arası işlemler ve konsolidasyonun kaynağı.'),
 ('F', 'Onay ve İş Akışları', 4, 'Kritik', 1, 'Tutar/yetki bazlı dinamik onay akışları (satınalma, ödeme, iskonto, masraf) tanımlı ve aktif olarak çalışıyor mu?', 'Bir satınalma onayının sistemde izlenen adımlarını gösterin; sözlü/e-posta onayı varsa not alın.'),
 ('F', 'Onay ve İş Akışları', 4, 'Normal', 0, 'Bekleyen onaylar için süre (SLA) ve eskalasyon takibi var mı?', 'Kanıt: Bekleyen onay listesi ve bekleme süreleri.'),
 ('F', 'Onay ve İş Akışları', 4, 'Normal', 0, 'İş atama, görev ve bildirimler sistem içinde mi yürüyor?', 'Görev/uyarı kullanım örneği.'),
 ('F', 'Proje, Hizmet ve Sözleşme Yönetimi', 2, 'Önemli', 0, 'Proje bazlı gelir-gider, hakediş ve bütçe takibi ERP içinde mi yapılıyor (varsa)?', 'Bir projenin maliyet ve hakediş raporu.'),
 ('F', 'Proje, Hizmet ve Sözleşme Yönetimi', 2, 'Normal', 0, 'Sözleşme, servis ve abonelik süreçleri sistemde izleniyor mu (varsa)?', 'Sözleşme bitiş uyarısı ve yenileme takibi.'),
 ('F', 'İK ve Doküman Yönetimi', 2, 'Normal', 0, "Personel kartı, izin, mesai ve masraf/avans süreçleri ERP'den mi yürütülüyor (varsa)?", "İK'nın izin/masraf takibini nerede yaptığını sorun."),
 ('F', 'İK ve Doküman Yönetimi', 2, 'Normal', 0, 'Sözleşme, teknik doküman, prosedür ve revizyonları ERP/doküman modülünde mi yönetiliyor?', 'Doküman revizyon örneği.'),
 ('F', 'Dış Sistemler ve Entegrasyon Kullanımı', 3, 'Önemli', 0, "E-ticaret, pazaryeri, B2B/bayi portalı siparişleri Workcube'e otomatik düşüyor mu (varsa)?", 'Siparişlerin elle yeniden girilip girilmediğini kontrol edin.'),
 ('F', 'Dış Sistemler ve Entegrasyon Kullanımı', 3, 'Önemli', 0, 'Kargo, banka, barkod/terminal ve BI araçlarıyla veri akışı çift yönlü ve hatasız mı?', 'Hata/bekleyen kuyruk kayıtları.'),
 ('F', 'Dış Sistemler ve Entegrasyon Kullanımı', 3, 'Önemli', 1, 'ERP dışında yürüyen yan programların (Excel, başka yazılım) envanteri çıkarılmış ve nedenleri belirlenmiş mi?', 'Departman bazında kullanılan dış yazılım/Excel listesi.'),
 ('F', 'Dış Sistemler ve Entegrasyon Kullanımı', 3, 'Normal', 0, 'Saha ekipleri (satış, servis, depo) işlemlerini mobil/uzaktan erişimle sisteme girebiliyor mu?', 'Sahadaki personelin siparişi, ziyaret notunu veya sayımı nereye yazdığını sorun.'),
 ('G', 'Tek Gerçeklik Kaynağı', 5, 'Kritik', 1, 'Yönetim toplantılarında Workcube ekranları/raporları mı kullanılıyor, yoksa "bir de Excel\'den bakalım" refleksi mi baskın?', 'Son yönetim toplantısı sunumunun veri kaynağını sorun.'),
 ('G', 'Tek Gerçeklik Kaynağı', 5, 'Önemli', 1, "Workcube'den Excel'e aktarılıp işlenen raporların envanteri çıkarılmış ve ERP'deki karşılığı planlanmış mı?", 'Kanıt: En çok kullanılan "Excel\'e aktar" raporları (gölge sistem göstergesi).'),
 ('G', 'Tek Gerçeklik Kaynağı', 5, 'Önemli', 0, 'Farklı bölümlerin aynı konuda verdiği rakamlar (satış, stok, tahsilat) tutarlı mı?', 'Satış ve finansın aynı dönem ciro rakamlarını karşılaştırın.'),
 ('G', 'KPI ve Sapma Takibi', 4, 'Önemli', 1, 'Termin sapması, marj erimesi, yavaş stok ve tahsilat gecikmesi için standart rapor ve uyarı seti ne düzeyde kullanılıyor?', 'Seviyeler: Dışarıda = rapor/uyarı yok; Pasif kayıt = rapor var, kimse bakmıyor; Aktif = düzenli bakılıyor; Uçtan uca = uyarılar aksiyona bağlı, sapmalar izleniyor. '),
 ('G', 'KPI ve Sapma Takibi', 4, 'Normal', 0, 'Yönetici panoları ve periyodik rapor dağıtımı ne düzeyde kullanılıyor?', 'Seviyeler: Dışarıda = pano/rapor yok; Pasif kayıt = kurulu ama kullanılmıyor; Aktif = yöneticiler düzenli bakıyor; Uçtan uca = toplantı gündemi bu panolardan yürüyor. '),
 ('G', 'KPI ve Sapma Takibi', 4, 'Önemli', 0, "Kullanıcılar ihtiyaç duydukları raporu BT'ye bağımlı olmadan alabiliyor mu?", 'Son 3 aydaki rapor talepleri ve karşılanma süresi.'),
]
ERP_WC_YONTEM = ("ERP Kullanım Check-up'ı; yetkili ve süreç sahipleriyle yapılan görüşmeler ile canlı ERP ekranı ve rapor kanıtlarına dayanarak yürütülmüştür. "
 "Kapsam yalnızca Workcube ERP'nin iş kullanımıdır (hangi modüllerin kullanıldığı, hangi iş süreçlerinin sisteme taşındığı, Excel ve harici araçlara kaçış); sunucu, veritabanı ve altyapı teknik denetimi kapsam dışıdır. "
 "Her soru, sürecin fiilen ne düzeyde Workcube'de yürütüldüğünü gösteren bir kullanım seviyesiyle (Dışarıda / Pasif kayıt / Aktif operasyon / Uçtan uca ve otomatik) puanlanır; mümkün olan her yerde görüşme beyanı canlı ekran veya rapor kanıtıyla doğrulanır. "
 + YONTEM[YONTEM.index("Her kontrol"):YONTEM.index("Seviyeler:")] + "Seviyeler: Yeşil 80 ve üzeri, Sarı 60-79, Turuncu 40-59, Kırmızı 40 altı. İki veya daha fazla kritik kontrolde süreç en düşük iki kullanım düzeyinde (Dışarıda yürüyor, Bilinmiyor veya Pasif kayıt; puan 33 veya altı) kalırsa, skor ne olursa olsun seviye en fazla Sarı gösterilir.")

ERP_WC_OLCEK = [{"ad": "Uçtan uca ve otomatik", "puan": 100, "renk": "#2fbf71"}, {"ad": "Aktif operasyon", "puan": 67, "renk": "#8ac44a"}, {"ad": "Pasif kayıt", "puan": 33, "renk": "#ee8a35"},
                {"ad": "Dışarıda yürüyor", "puan": 0, "renk": "#e5484d"}, {"ad": "Bilinmiyor", "puan": 0, "renk": "#a77bd8"}, {"ad": "Kapsam dışı", "puan": None, "renk": "#7d8b96"}]

SINIR = ("Bu rapor, denetim tarihindeki beyanlara ve incelenen kanıtlara dayanır. Doğrulanmayan beyanlar doğru kabul edilmiştir. "
 "Ayrıca belirtilmedikçe sızma testi, zafiyet taraması veya teknik altyapı denetiminin yerine geçmez. Rapor gizlidir ve yalnızca ilgili kuruluşun yetkilileriyle paylaşılmalıdır.")

def seviye(s, k=0):
    if s is None: return "–", "808080"
    if s >= 80 and k < 2: return "Yeşil (İyi)", "2FBF71"
    if s >= 60: return "Sarı (Geliştirilmeli)", "E0BD3A"
    if s >= 40: return "Turuncu (Zayıf)", "E8893A"
    return "Kırmızı (Kritik)", "E5484D"

def xlsx_yaz(sheets):
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"; hd = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    ct = (hd + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
          + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(len(sheets))) + "</Types>")
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    wbx = hd + f'<workbook xmlns="{ns}" xmlns:r="{R}"><sheets>' + "".join(f'<sheet name="{xe(n)}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, (n, *_) in enumerate(sheets)) + "</sheets></workbook>"
    rl = hd + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(f'<Relationship Id="rId{i + 1}" Type="{R}/worksheet" Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(sheets))) + f'<Relationship Id="rId{len(sheets) + 1}" Type="{R}/styles" Target="styles.xml"/></Relationships>'
    sty = (hd + f'<styleSheet xmlns="{ns}"><fonts count="2"><font><sz val="10"/><name val="Calibri"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>'
           '<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F3A4D"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F7A6B"/></patternFill></fill></fills><borders count="1"><border/></borders>'
           '<cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="3"><xf fontId="0" fillId="0" borderId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
           '<xf fontId="1" fillId="2" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf fontId="1" fillId="3" borderId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", hd + f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{R}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", wbx); z.writestr("xl/_rels/workbook.xml.rels", rl); z.writestr("xl/styles.xml", sty)
        for i, sh_ in enumerate(sheets): z.writestr(f"xl/worksheets/sheet{i + 1}.xml", _sayfa(sh_[1], sh_[2], *sh_[3:4]))
    return buf.getvalue()

def xlsx_oku(b):
    z = zipfile.ZipFile(io.BytesIO(b))
    if sum(x.file_size for x in z.infolist()) > 60 * 2**20: raise ValueError("Dosya çok büyük.")
    def xml(ad):
        veri = z.read(ad)
        if b"<!ENTITY" in veri or b"<!DOCTYPE" in veri: raise ValueError("Geçersiz dosya.")
        return ET.fromstring(veri)
    M = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"; RR = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
    ss = [] if "xl/sharedStrings.xml" not in z.namelist() else ["".join(t.text or "" for t in si.iter(M + "t")) for si in xml("xl/sharedStrings.xml").iter(M + "si")]
    rels = {r.get("Id"): r.get("Target") for r in xml("xl/_rels/workbook.xml.rels")}
    out = {}
    for sh in xml("xl/workbook.xml").iter(M + "sheet"):
        hedef = rels[sh.get(RR + "id")].lstrip("/"); yol = hedef if hedef.startswith("xl/") else "xl/" + hedef
        rows = []
        for r in xml(yol).iter(M + "row"):
            satir = {}
            for c in r.iter(M + "c"):
                col = 0
                for ch in re.match(r"[A-Z]+", c.get("r")).group(): col = col * 26 + ord(ch) - 64
                t = c.get("t"); v = c.find(M + "v"); val = ""
                if t == "s" and v is not None: val = ss[int(v.text)]
                elif t == "inlineStr": val = "".join(x.text or "" for x in c.iter(M + "t"))
                elif v is not None and v.text is not None:
                    val = v.text
                    if t in (None, "n"):
                        try: f = float(val); val = str(int(f)) if f == int(f) else str(f)
                        except ValueError: pass
                satir[col - 1] = val.strip()
            rows.append([satir.get(k, "") for k in range(max(satir) + 1)] if satir else [])
        out[sh.get("name")] = rows
    return out

BAS_BASLIK = ["Başlık Kodu", "Başlık Adı", "Ağırlık (%)", "Radar grafiği (Evet/Hayır)"]
SORU_BASLIK = ["Başlık Kodu", "Konu", "Konu Ağırlığı (1-5)", "Soru", "Önem (Kritik/Önemli/Normal)", "Hızlı Check-up (Evet/Hayır)", "Referans", "Aktif (Evet/Hayır)"]
ACIKLAMA = ["Bu şablon, bir denetim türünün başlık, konu ve sorularını içerir. Doldurduktan sonra uygulamada Yönetim > Denetim türleri bölümünden içe aktarın.",
 "",
 "BAŞLIKLAR sayfası: Her satır bir ana başlıktır. Başlık Kodu tek harftir (A, B, C...). Ağırlık, başlığın genel skora katkısıdır; oran olarak kullanılır, toplamın 100 olması şart değildir. Radar grafiği: Evet yazılırsa başlığın konuları raporda radar grafiğiyle de gösterilir.",
 "SORULAR sayfası: Her satır bir sorudur. Başlık Kodu, Başlıklar sayfasındaki bir koda karşılık gelmelidir. Konu, soruların grubudur (ör. Yedekleme). Konu Ağırlığı 1-5 arasındadır; konunun başlık skorundaki payını belirler (aynı konunun ilk satırındaki değer geçerlidir).",
 "Önem: Kritik, Önemli veya Normal (boşsa Önemli). Hızlı Check-up: Evet yazılırsa soru kısa denetim profiline girer. Referans: standart veya mevzuat maddesi (ör. ISO 9001: 8.5.1). Aktif: Hayır yazılırsa soru pasif eklenir.",
 "Cevap ölçeği tüm türlerde aynıdır: Tam karşılıyor (100), Büyük ölçüde (75), Kısmen (50), Zayıf (25), Yok (0), Bilinmiyor (0), Uygulanamaz (hesaba katılmaz).",
 "Soru numaraları (A1.01 gibi) ve konu numaraları otomatik verilir; şablona yazmayın. Örnek satırları (ÖRNEK ile başlayanlar) silin veya değiştirin.",
 "İçe aktarma seçenekleri: yeni tür olarak; mevcut türe ekleme (aynı soru tekrar eklenmez); mevcut türün tümünü değiştirme (yalnız türde denetim yoksa). Dosyada hata varsa hiçbir şey aktarılmaz ve hatalı satırlar bildirilir."]

def tur_sablon():
    bas = [BAS_BASLIK, ["A", "ÖRNEK: Yönetim ve Planlama", 40, "Hayır"], ["B", "ÖRNEK: Operasyon", 40, "Hayır"], ["C", "ÖRNEK: İzleme ve İyileştirme", 20, "Evet"]]
    sor = [SORU_BASLIK,
           ["A", "ÖRNEK konu 1", 3, "ÖRNEK: Politika yazılı, onaylı ve çalışanlara duyurulmuş mu?", "Kritik", "Evet", "ISO 9001: 5.2", "Evet"],
           ["A", "ÖRNEK konu 1", 3, "ÖRNEK: Roller ve sorumluluklar tanımlı mı?", "Önemli", "Hayır", "ISO 9001: 5.3", "Evet"],
           ["B", "ÖRNEK konu 2", 4, "ÖRNEK: Süreçler dokümante edilmiş ve güncel mi?", "Önemli", "Evet", "", "Evet"],
           ["C", "ÖRNEK konu 3", 2, "ÖRNEK: Performans göstergeleri düzenli izleniyor mu?", "Normal", "Hayır", "", "Evet"]]
    return xlsx_yaz([("Başlıklar", bas, [14, 40, 12, 26]), ("Sorular", sor, [14, 30, 18, 70, 24, 24, 22, 18]), ("Açıklama", [["Açıklama"]] + [[x] for x in ACIKLAMA], [130])])

def tur_disari(tid):
    bas = [BAS_BASLIK] + [[b["kod"], b["ad"], b["agirlik"], "Evet" if b.get("radar") else "Hayır"] for b in gruplar(tid)]
    sor = [SORU_BASLIK] + [[v["g"], temel(v["konu"]), v.get("kw", 3), v["metin"], v["onem"], "Evet" if v.get("hizli") else "Hayır", v.get("refm", ""), "Evet" if v.get("aktif", True) else "Hayır"]
                           for i, v in sorted(tum_sorular(), key=lambda x: x[1].get("sira", 0)) if v.get("tur", 1) == tid]
    return xlsx_yaz([("Başlıklar", bas, [14, 40, 12, 26]), ("Sorular", sor, [14, 30, 18, 70, 24, 24, 22, 18]), ("Açıklama", [["Açıklama"]] + [[x] for x in ACIKLAMA], [130])])

def _n(x): return re.sub(r"\s+", " ", str(x if x is not None else "").strip().translate(str.maketrans("İIıÖöÜüŞşÇçĞğ", "iiioouusscc" + "gg")).lower())
def _evet(x): return _n(x) in ("evet", "e", "yes", "true", "1", "x")
def _sutunlar(baslik, anahtarlar):
    idx = {}
    for j, h in enumerate(baslik):
        hn = _n(h)
        for k in anahtarlar:
            if hn.startswith(k) and k not in idx: idx[k] = j; break
    return idx

def tur_oku(b):
    if len(b) > 5 * 2**20: raise ValueError("Dosya en fazla 5 MB olabilir.")
    try: sh = xlsx_oku(b)
    except ValueError: raise
    except Exception: raise ValueError("Dosya okunamadı. Geçerli bir .xlsx dosyası yükleyin (şablonu kullanın).")
    sf = {_n(k): v for k, v in sh.items()}
    if "sorular" not in sf: raise ValueError("Dosyada “Sorular” sayfası yok. Şablonu indirip kullanın.")
    hata = []; gr = {}
    def hucre(r, ix, k): return r[ix[k]] if k in ix and ix[k] < len(r) else ""
    if sf.get("basliklar"):
        ix = _sutunlar(sf["basliklar"][0] if sf["basliklar"] else [], ["baslik kodu", "baslik adi", "agirlik", "radar"])
        if "baslik kodu" not in ix or "baslik adi" not in ix: hata.append("Başlıklar sayfasında “Başlık Kodu” ve “Başlık Adı” sütunları olmalı.")
        else:
            for n, r in enumerate(sf["basliklar"][1:], 2):
                kod = hucre(r, ix, "baslik kodu").upper(); ad = hucre(r, ix, "baslik adi")
                if not kod and not ad: continue
                if not re.fullmatch(r"[A-Z]", kod): hata.append(f"Başlıklar, satır {n}: Başlık Kodu tek harf (A-Z) olmalı."); continue
                if kod in gr: hata.append(f"Başlıklar, satır {n}: “{kod}” kodu birden fazla kez geçiyor."); continue
                if not ad: hata.append(f"Başlıklar, satır {n}: Başlık Adı boş."); continue
                try: w = float(hucre(r, ix, "agirlik").replace(",", ".") or 10)
                except ValueError: hata.append(f"Başlıklar, satır {n}: Ağırlık sayı olmalı."); continue
                if not 0 <= w <= 100: hata.append(f"Başlıklar, satır {n}: Ağırlık 0-100 arasında olmalı."); continue
                gr[kod] = {"kod": kod, "ad": ad[:120], "agirlik": w, "radar": 1 if _evet(hucre(r, ix, "radar")) else 0}
    ss = sf["sorular"]; ix = _sutunlar(ss[0] if ss else [], ["konu agirligi", "baslik kodu", "konu", "soru", "onem", "hizli", "referans", "aktif"])
    for k, ad in (("baslik kodu", "Başlık Kodu"), ("konu", "Konu"), ("soru", "Soru")):
        if k not in ix: hata.append(f"Sorular sayfasında “{ad}” sütunu olmalı.")
    so = []; kw = {}
    if "baslik kodu" in ix and "konu" in ix and "soru" in ix:
        onemler = {"kritik": "Kritik", "onemli": "Önemli", "normal": "Normal"}
        for n, r in enumerate(ss[1:], 2):
            g = hucre(r, ix, "baslik kodu").upper(); konu = hucre(r, ix, "konu"); metin = hucre(r, ix, "soru")
            if not g and not konu and not metin: continue
            if not re.fullmatch(r"[A-Z]", g): hata.append(f"Sorular, satır {n}: Başlık Kodu tek harf (A-Z) olmalı."); continue
            if gr and g not in gr: hata.append(f"Sorular, satır {n}: “{g}” kodu Başlıklar sayfasında yok."); continue
            if not konu or not metin: hata.append(f"Sorular, satır {n}: Konu ve Soru boş olamaz."); continue
            if len(metin) > 1000 or len(konu) > 120: hata.append(f"Sorular, satır {n}: Konu veya Soru çok uzun."); continue
            on = _n(hucre(r, ix, "onem")) or "onemli"
            if on not in onemler: hata.append(f"Sorular, satır {n}: Önem Kritik, Önemli veya Normal olmalı."); continue
            try: w = int(float(hucre(r, ix, "konu agirligi").replace(",", ".") or 3))
            except ValueError: hata.append(f"Sorular, satır {n}: Konu Ağırlığı 1-5 arasında sayı olmalı."); continue
            if not 1 <= w <= 5: hata.append(f"Sorular, satır {n}: Konu Ağırlığı 1-5 arasında olmalı."); continue
            kw.setdefault((g, konu), w)
            so.append({"g": g, "konu": konu, "metin": metin, "onem": onemler[on], "kw": kw[(g, konu)], "hizli": _evet(hucre(r, ix, "hizli")),
                       "refm": hucre(r, ix, "referans")[:200], "aktif": (_n(hucre(r, ix, "aktif")) not in ("hayir", "h", "no", "false", "0"))})
        if not so and not hata: hata.append("Sorular sayfasında soru bulunamadı.")
    if len(so) > 2000: hata.append("Bir dosyada en çok 2000 soru olabilir.")
    if hata: raise ValueError("İçe aktarma yapılmadı:\n" + "\n".join(hata[:20]) + (f"\n... ve {len(hata) - 20} hata daha" if len(hata) > 20 else ""))
    if not gr:
        for q in so: gr.setdefault(q["g"], {"kod": q["g"], "ad": q["g"], "agirlik": 10, "radar": 0})
    if len(gr) > 26: raise ValueError("En çok 26 başlık olabilir.")
    return gr, so


def erp_soru_yaz(tur, mevcut=None):
    """Banka sorularını türe yazar. Aynı metinli soru güncellenir (cevaplar korunur), olmayan eklenir, bankada kalmayan pasife alınır."""
    mevcut = {v["metin"]: (i, v) for i, v in (mevcut or [])}; enb = max([v.get("sira", 0) for _i, v in tum_sorular()] + [0])
    for g, konu, kw, onem, hizli, metin, ipucu in ERP_WC_SORU:
        enb += 1
        if metin in mevcut:
            i, v = mevcut.pop(metin); v.update({"g": g, "konu": konu, "onem": onem, "hizli": bool(hizli), "kw": kw, "ipucu": ipucu, "sira": enb})
            calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
        else:
            v = {"tur": tur, "g": g, "konu": konu, "onem": onem, "metin": metin, "aktif": True, "hizli": bool(hizli), "kw": kw, "ipucu": ipucu, "kod": g + "0.0", "sira": enb}
            calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),))
    for i, v in mevcut.values():
        v["aktif"] = False; calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))

def erp_checkup():
    """ERP Check-up (Workcube) — kullanım odaklı denetim türünü ekler; önceki sürümü varsa yerinde günceller (cevaplar korunur)."""
    if calistir("SELECT 1 FROM meta WHERE k='erp_wc_v3'")[0]: return
    v2 = calistir("SELECT v FROM meta WHERE k='erp_wc_v2'")[0]
    if v2 and calistir("SELECT 1 FROM tur WHERE id=?", (int(v2[0]["v"]),))[0]:
        tur = int(v2[0]["v"])
        for g, ad, w in ERP_WC_BASLIK:
            calistir("INSERT OR IGNORE INTO baslik2 VALUES(?,?,?,?,0)", (tur, g, ad, w)); calistir("UPDATE baslik2 SET ad=?, agirlik=? WHERE tur=? AND kod=?", (ad, w, tur, g))
        calistir("UPDATE tur SET yontem=? WHERE id=?", (ERP_WC_YONTEM, tur))
        erp_soru_yaz(tur, [(i, v) for i, v in tum_sorular() if v.get("tur", 1) == tur])
        meta_yaz("erp_wc_v3", str(tur)); duzenle(); log(f"ERP Check-up (Workcube) güncellendi: {len(ERP_WC_SORU)} soru."); return
    eski = calistir("SELECT v FROM meta WHERE k='erp_wc_v1'")[0]
    if eski:  # ilk (teknik) sürüm eklenmişse: kullanılmamışsa kaldır, kullanılmışsa adını değiştirip sakla
        t1 = int(eski[0]["v"])
        if calistir("SELECT 1 FROM tur WHERE id=?", (t1,))[0]:
            if any(json.loads(r["veri"]).get("tur", 1) == t1 for r in calistir("SELECT veri FROM denetim")[0]):
                calistir("UPDATE tur SET ad=? WHERE id=?", ("ERP Check-up (Workcube) - eski teknik sürüm", t1))
            else:
                calistir("DELETE FROM baslik2 WHERE tur=?", (t1,)); calistir("DELETE FROM yetki WHERE tur=?", (t1,)); calistir("DELETE FROM tur WHERE id=?", (t1,))
                for i, v in tum_sorular():
                    if v.get("tur", 1) == t1: calistir("DELETE FROM soru WHERE id=?", (i,))
    tur = calistir("INSERT INTO tur(ad, kisa, aciklama, yontem, sira, olcek) VALUES(?,?,?,?, (SELECT COALESCE(MAX(sira),0)+1 FROM tur), ?)",
                   ("ERP Check-up (Workcube)", "ERP Check-up", "ERP Kullanım Durumu ve Eksiklik Tespiti Raporu", ERP_WC_YONTEM, json.dumps(ERP_WC_OLCEK)))[1]
    for g, ad, w in ERP_WC_BASLIK: calistir("INSERT OR IGNORE INTO baslik2 VALUES(?,?,?,?,0)", (tur, g, ad, w))
    erp_soru_yaz(tur)
    meta_yaz("erp_wc_v2", str(tur)); meta_yaz("erp_wc_v3", str(tur))
    duzenle()
    log(f"ERP Check-up (Workcube) kullanım denetimi türü eklendi: {len(ERP_WC_SORU)} soru.")


def tur_ice_aktar(d):
    gr, so = tur_oku(base64.b64decode(d["veri"], validate=True)); mod = d.get("mod")
    if mod not in ("yeni", "ekle", "degistir"): raise ValueError("Geçersiz içe aktarma türü.")
    if mod == "yeni":
        ad = str(d.get("ad", "")).strip()[:120] or "İçe aktarılan tür"
        tur = calistir("INSERT INTO tur(ad, kisa, aciklama, yontem, sira) VALUES(?,?,?,?, (SELECT COALESCE(MAX(sira),0)+1 FROM tur))", (ad, ad[:40], "Denetim Raporu", ""))[1]
    else:
        tur = int(d["tur"])
        if not calistir("SELECT 1 FROM tur WHERE id=?", (tur,))[0]: raise ValueError("Tür bulunamadı.")
        if mod == "degistir" and any(json.loads(r["veri"]).get("tur", 1) == tur for r in calistir("SELECT veri FROM denetim")[0]):
            raise ValueError("Bu türde denetim var; tümünü değiştirmek mevcut cevapları geçersiz kılar. “Ekle” seçeneğini kullanın veya yeni tür olarak içe aktarın.")
    n = atl = 0; c = sqlite3.connect(DB, timeout=30)
    try:
        with c:
            if mod == "degistir":
                c.execute("DELETE FROM baslik2 WHERE tur=?", (tur,))
                for i, vv in c.execute("SELECT id, veri FROM soru").fetchall():
                    if json.loads(vv).get("tur", 1) == tur: c.execute("DELETE FROM soru WHERE id=?", (i,))
            var = {r[0] for r in c.execute("SELECT kod FROM baslik2 WHERE tur=?", (tur,))}
            for g in gr.values():
                if g["kod"] not in var: c.execute("INSERT INTO baslik2 VALUES(?,?,?,?,?)", (tur, g["kod"], g["ad"], g["agirlik"], g["radar"]))
            var = {r[0] for r in c.execute("SELECT kod FROM baslik2 WHERE tur=?", (tur,))}
            mevcut = set(); enb = 0
            for (vv,) in c.execute("SELECT veri FROM soru").fetchall():
                v = json.loads(vv); enb = max(enb, v.get("sira", 0))
                if v.get("tur", 1) == tur: mevcut.add((v["g"], temel(v["konu"]), v["metin"]))
            for q in so:
                if q["g"] not in var: raise ValueError(f"“{q['g']}” başlığı bu türde yok.")
                if (q["g"], q["konu"], q["metin"]) in mevcut: atl += 1; continue
                mevcut.add((q["g"], q["konu"], q["metin"])); n += 1; enb += 1
                v = {"tur": tur, "g": q["g"], "konu": q["konu"], "onem": q["onem"], "metin": q["metin"], "aktif": q["aktif"], "hizli": q["hizli"], "kw": q["kw"], "refm": q["refm"], "kod": q["g"] + "0.0", "sira": enb}
                c.execute("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),))
    finally:
        c.close()
    duzenle()
    return {"ok": True, "tur": tur, "baslik": len(gr), "soru": n, "atlanan": atl}

def olg(s): return "–" if s is None else 1 if s <= 20 else 2 if s <= 40 else 3 if s <= 60 else 4 if s <= 80 else 5

def hesap(c, qs):
    """Konu skoru: soru önem ağırlığıyla; üst düzey skor: konu ağırlığına (1-5) göre ortalama."""
    T = {}
    for q in qs: T.setdefault(q["konu"], []).append(q)
    t = w = n = k = 0
    for l in T.values():
        a = b = 0
        for q in l:
            cv = c.get(str(q["id"]), {}).get("cevap")
            if not cv: continue
            n += 1
            if cv in PU:
                x = AG[q["onem"]]; a += PU[cv] * x; b += x
                if q["onem"] == "Kritik" and PU[cv] <= ESIK(): k += 1
        if b:
            kw = l[0].get("kw", 3); t += a / b * kw; w += kw
    return (int(t / w + .5) if w else None), n, k

def _r(t, b=False, col=None, sz=None):
    pr = ("<w:b/>" if b else "") + (f'<w:color w:val="{col}"/>' if col else "") + (f'<w:sz w:val="{sz}"/>' if sz else "")
    return f'<w:r><w:rPr>{pr}</w:rPr><w:t xml:space="preserve">{xe(str(t))}</w:t></w:r>'

def P(t="", st=None, al=None, **k):
    pr = (f'<w:pStyle w:val="{st}"/>' if st else "") + (f'<w:jc w:val="{al}"/>' if al else "")
    return "".join(f'<w:p><w:pPr>{pr}</w:pPr>{_r(l, **k) if l else ""}</w:p>' for l in (str(t or "").split("\n") or [""]))

def T(rows, widths):
    g = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = []
    for i, row in enumerate(rows):
        cells = []
        for c, w in zip(row, widths):
            t, f, b, col = (list(c if isinstance(c, tuple) else (c,)) + [None, None, None])[:4]
            if i == 0: f, b, col = "1F3A4D", True, "FFFFFF"
            shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{f}"/>' if f else ""
            cells.append(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shd}</w:tcPr>{P(t, b=bool(b), col=col, sz=18)}</w:tc>')
        out.append(f'<w:tr>{"<w:trPr><w:tblHeader/></w:trPr>" if i == 0 else ""}{"".join(cells)}</w:tr>')
    bd = "".join(f'<w:{x} w:val="single" w:sz="4" w:color="BFBFBF"/>' for x in ("top", "left", "bottom", "right", "insideH", "insideV"))
    return f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{bd}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{g}</w:tblGrid>{"".join(out)}</w:tbl>' + P()

def bar(s, k=0):
    n = int((s or 0) / 10 + .5)
    return ("█" * n + "░" * (10 - n), seviye(s, k)[1])


def _bs(t): return f'<c:title><c:tx><c:rich><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1100" b="1"/></a:pPr><a:r><a:rPr lang="tr-TR" sz="1100" b="1"/><a:t>{xe(t)}</a:t></a:r></a:p></c:rich></c:tx><c:overlay val="0"/></c:title><c:autoTitleDeleted val="0"/>'
def _kat(k): return f'<c:cat><c:strLit><c:ptCount val="{len(k)}"/>' + "".join(f'<c:pt idx="{i}"><c:v>{xe(x)}</c:v></c:pt>' for i, x in enumerate(k)) + "</c:strLit></c:cat>"
def _deg(v): return f'<c:val><c:numLit><c:formatCode>General</c:formatCode><c:ptCount val="{len(v)}"/>' + "".join(f'<c:pt idx="{i}"><c:v>{x}</c:v></c:pt>' for i, x in enumerate(v)) + "</c:numLit></c:val>"
_TX = '<c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="800"/></a:pPr><a:endParaRPr lang="tr-TR"/></a:p></c:txPr>'
_LB = '<c:dLbls><c:dLblPos val="outEnd"/><c:showLegendKey val="0"/><c:showVal val="1"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/></c:dLbls>'
_NS = 'xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
def _cs(baslik, govde, lejant=""): return f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><c:chartSpace {_NS}><c:roundedCorners val="0"/><c:chart>{_bs(baslik)}<c:plotArea><c:layout/>{govde}</c:plotArea>{lejant}<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart></c:chartSpace>'
def _dpt(renk, pasta=False): return "".join(f'<c:dPt><c:idx val="{i}"/>' + ('<c:bubble3D val="0"/>' if pasta else '<c:invertIfNegative val="0"/><c:bubble3D val="0"/>') + f'<c:spPr><a:solidFill><a:srgbClr val="{r}"/></a:solidFill></c:spPr></c:dPt>' for i, r in enumerate(renk))
def _eksen(yon):
    kat = f'<c:catAx><c:axId val="111"/><c:scaling><c:orientation val="{"maxMin" if yon == "bar" else "minMax"}"/></c:scaling><c:delete val="0"/><c:axPos val="{"l" if yon == "bar" else "b"}"/><c:numFmt formatCode="General" sourceLinked="0"/><c:majorTickMark val="none"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>{_TX}<c:crossAx val="222"/><c:crosses val="autoZero"/><c:auto val="1"/><c:lblAlgn val="ctr"/><c:lblOffset val="100"/><c:noMultiLvlLbl val="0"/></c:catAx>'
    val = f'<c:valAx><c:axId val="222"/><c:scaling><c:orientation val="minMax"/><c:max val="100"/><c:min val="0"/></c:scaling><c:delete val="0"/><c:axPos val="{"b" if yon == "bar" else "l"}"/><c:majorGridlines/><c:numFmt formatCode="General" sourceLinked="0"/><c:majorTickMark val="out"/><c:minorTickMark val="none"/><c:tickLblPos val="nextTo"/>{_TX}<c:crossAx val="111"/><c:crosses val="{"max" if yon == "bar" else "autoZero"}"/><c:crossBetween val="between"/><c:majorUnit val="20"/></c:valAx>'
    return kat + val
def grafik_bar(baslik, kat, deger, renk):
    ser = f'<c:ser><c:idx val="0"/><c:order val="0"/><c:tx><c:v>Skor</c:v></c:tx><c:spPr><a:solidFill><a:srgbClr val="0B6E79"/></a:solidFill></c:spPr><c:invertIfNegative val="0"/>{_dpt(renk)}{_LB}{_kat(kat)}{_deg(deger)}</c:ser>'
    return _cs(baslik, f'<c:barChart><c:barDir val="bar"/><c:grouping val="clustered"/><c:varyColors val="0"/>{ser}<c:gapWidth val="50"/><c:axId val="111"/><c:axId val="222"/></c:barChart>' + _eksen("bar"))
def grafik_radar(baslik, kat, deger):
    ser = f'<c:ser><c:idx val="0"/><c:order val="0"/><c:tx><c:v>Skor</c:v></c:tx><c:spPr><a:ln w="28575"><a:solidFill><a:srgbClr val="0B6E79"/></a:solidFill></a:ln></c:spPr><c:marker><c:symbol val="circle"/><c:size val="6"/></c:marker>{_kat(kat)}{_deg(deger)}</c:ser>'
    return _cs(baslik, f'<c:radarChart><c:radarStyle val="marker"/><c:varyColors val="0"/>{ser}<c:axId val="111"/><c:axId val="222"/></c:radarChart>' + _eksen("radar"))
def grafik_halka(baslik, kat, deger, renk):
    ser = f'<c:ser><c:idx val="0"/><c:order val="0"/><c:tx><c:v>Soru</c:v></c:tx>{_dpt(renk, True)}<c:dLbls><c:showLegendKey val="0"/><c:showVal val="1"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/></c:dLbls>{_kat(kat)}{_deg(deger)}</c:ser>'
    return _cs(baslik, f'<c:doughnutChart><c:varyColors val="1"/>{ser}<c:firstSliceAng val="0"/><c:holeSize val="55"/></c:doughnutChart>', '<c:legend><c:legendPos val="r"/><c:overlay val="0"/></c:legend>')

def _boyut(b, tip):
    if tip == "png": return int.from_bytes(b[16:20], "big"), int.from_bytes(b[20:24], "big")
    i = 2
    while i + 9 < len(b):
        if b[i] != 0xFF: i += 1; continue
        m = b[i + 1]
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC): return int.from_bytes(b[i + 7:i + 9], "big"), int.from_bytes(b[i + 5:i + 7], "big")
        i += 2 + int.from_bytes(b[i + 2:i + 4], "big")
    return 400, 150

def _tc(w, fill, ust, *ps):
    sd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
    return f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{ust}{sd}</w:tcPr>{"".join(ps)}</w:tc>'

def _tbl(rows, widths):
    g = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    bd = "".join(f'<w:{x} w:val="single" w:sz="24" w:color="FFFFFF"/>' for x in ("top", "left", "bottom", "right", "insideH", "insideV"))
    return f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{bd}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{g}</w:tblGrid>{"".join(f"<w:tr><w:trPr><w:cantSplit/></w:trPr>{r}</w:tr>" for r in rows)}</w:tbl>' + P()

def KPI(items):
    w = 9638 // len(items)
    return _tbl(["".join(_tc(w, "F3F6F8", f'<w:tcBorders><w:top w:val="single" w:sz="24" w:color="{col}"/></w:tcBorders>', P(lab, sz=14, col="5B6770"), P(val, b=True, sz=34, col=col), P(alt, sz=14, col="5B6770")) for lab, val, alt, col in items)], [w] * len(items))

def _pastel(sc, k=0):
    return "E0E0E0" if sc is None else "C8E6C9" if sc >= 80 and k < 2 else "FFF2B3" if sc >= 60 else "FBD3A8" if sc >= 40 else "F5B7B1"

def ISI(c, soru, GRP, adet=5):
    out = []
    for g, ad in GRP.items():
        ks = [(k, *hesap(c, [q for q in soru if q["konu"] == k])) for k in dict.fromkeys(q["konu"] for q in soru if q["kod"][0] == g)]
        if not ks: continue
        gsc, _gn, gkr = hesap(c, [q for q in soru if q["kod"][0] == g])
        out.append(P(f"{g}. {ad}  ·  Başlık skoru: {gsc if gsc is not None else '–'} / 100  ·  {seviye(gsc, gkr)[0].split(' (')[0]}", "Heading3"))
        rows = []
        for i in range(0, len(ks), adet):
            ch = ks[i:i + adet]; w = 9638 // adet; cells = []
            for k, sc, n, kr in ch:
                kod, _, nm = k.partition(" · ")
                cells.append(_tc(w, _pastel(sc, kr), "", P(f"{kod} {nm}", sz=14, col="26323A"), P(f"{sc if sc is not None else '–'} / 100", b=True, sz=28, col="26323A"), P(f"▲ {kr} kritik açık" if kr else " ", sz=13, col="9C2B23")))
            cells += [_tc(w, "", "", P())] * (adet - len(ch))
            rows.append("".join(cells))
        out.append(_tbl(rows, [9638 // adet] * adet))
    return "".join(out) + P("Renkler: yeşil 80 ve üzeri, sarı 60–79, turuncu 40–59, kırmızı 40 altı. ▲ kritik kontrolde açık sayısını gösterir.", sz=15, col="666666")

PAKET_SIRA = ['Ağ segmentasyonu ve güvenlik duvarı', 'Kimlik, MFA ve ayrıcalıklı erişim', 'Süreklilik, yedeklilik ve felaket kurtarma', 'İzleme, log ve zafiyet yönetimi', 'KVKK ve veri koruma programı', 'ERP kontrol ortamı ve değişiklik yönetimi', 'Farkındalık ve eğitim', 'Politika, yönetişim ve dokümantasyon']
RISK_ETKI = {"Kritik": 3, "Önemli": 2, "Normal": 1}


def risk_hesap(q, a):
    p = PU.get(a.get("cevap")) if a else None
    if p is None or p >= 100: return None
    def sec(k, ot):
        try: v = int(a.get(k) or 0)
        except (TypeError, ValueError): v = 0
        return v if v in (1, 2, 3) else ot
    e = sec("etki", RISK_ETKI.get(q["onem"], 2)); o = sec("olas", 3 if p <= ESIK() else 2 if p <= 50 else 1); r = e * o
    return {"e": e, "o": o, "r": r, "p": p, "sv": "Yüksek" if r >= 7 else "Orta" if r >= 4 else "Düşük"}


def _kodsira(k): return [k[0]] + [int(x) for x in re.findall(r"\d+", k)]


def ilk_riskler(c, soru, n=5):
    L = []
    for q in soru:
        a = c.get(str(q["id"]), {}); r = risk_hesap(q, a)
        if r and r["p"] <= 50: L.append((q, a, r))
    L.sort(key=lambda x: (-x[2]["r"], -float(x[0].get("kw", 3) or 3), x[2]["p"], _kodsira(x[0]["kod"])))
    sy = {}; o = []
    for x in L:
        if sy.get(x[0]["konu"], 0) >= 2: continue
        sy[x[0]["konu"]] = sy.get(x[0]["konu"], 0) + 1; o.append(x)
        if len(o) >= n: break
    return o


def kisalt(t, n):
    t = (t or "").strip()
    if len(t) <= n: return t
    k = t[:n]; i = max(k.rfind(". "), k.rfind("\n"))
    return (k[:i + 1] if i > n * .5 else k.rsplit(" ", 1)[0]) + " …"


def _sh(b):
    s_, h_ = (b.get("sorumlu") or "").strip(), (b.get("hedef") or "").strip()
    if not s_ and not h_: return "Belirlenecek"
    return f'{s_ or "Sorumlu belirlenecek"} {h_ or "tarih belirlenecek"}'

def _yt(m, gen, lv, gk, gn, tp, firma):
    for a, b in (("{skor}", gen if gen is not None else "–"), ("{seviye}", lv[0]), ("{kritik}", gk), ("{cevaplanan}", gn), ("{toplam}", tp), ("{firma}", firma)):
        m = (m or "").replace(a, str(b))
    return m


def word_rapor(d, soru):
    soru, GRP, vag = baglam(d, soru)
    ol_ = olcek_al(d); olcek_ayarla(ol_)
    T_ = tur_al(int(d.get("tur", 1))); rad = radar_kodlari(d)
    esl = d.get("esleme", "Evet") == "Evet" and any(q.get("nist") or q.get("iso") or q.get("cis") for q in soru)
    kol = esl or any(q.get("refm") for q in soru)
    std = lambda q: " · ".join(x for x in (((q.get("nist"), q.get("iso"), "CIS " + q["cis"] if q.get("cis") else "") if esl else ()) + (q.get("refm"),)) if x) or "–"
    c = d.get("c", {}); ag = d.get("agirlik", {}); dg = d.get("dg", {})
    ge, gn, gk = hesap(c, soru)
    tw = sum(float(ag.get(g, vag[g])) for g in GRP if hesap(c, [q for q in soru if q["kod"][0] == g])[0] is not None)
    gen = int(sum(hesap(c, [q for q in soru if q["kod"][0] == g])[0] * float(ag.get(g, vag[g])) for g in GRP
                  if hesap(c, [q for q in soru if q["kod"][0] == g])[0] is not None) / tw + .5) if tw else None
    lv = seviye(gen, gk)
    dv, dn = dogrulama(c, soru); dp = int(100 * dv / dn + .5) if dn else 0
    konular = list(dict.fromkeys(q["konu"] for q in soru))
    ks = [(k, *hesap(c, [q for q in soru if q["konu"] == k])) for k in konular]
    puanli = sorted([x for x in ks if x[1] is not None], key=lambda x: x[1])
    CH = []
    def gr(xml, en=16.0, boy=7.0):
        CH.append(xml); i = len(CH)
        return (f'<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{int(en * 360000)}" cy="{int(boy * 360000)}"/><wp:effectExtent l="0" t="0" r="0" b="0"/>'
                f'<wp:docPr id="{i}" name="Grafik {i}"/><wp:cNvGraphicFramePr/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart r:id="rIdG{i}"/></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
    logo_p = P(); logo_b = None
    if meta_al("logo"):
        logo_b = base64.b64decode(meta_al("logo")); lt = meta_al("logo_tip", "png"); lw, lh = _boyut(logo_b, lt); ey = int(min(5.5 / lw, 2.2 / lh) * 360000 * 1)
        cx, cy = int(lw * ey / 1), int(lh * ey / 1)
        logo_p = (f'<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="900" name="Logo"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>'
                  f'<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="logo"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rIdLogo"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
                  f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
    B = []
    B += [logo_p, P(), P(T_["ad"], "Title"), P(T_["aciklama"] or "Denetim Raporu", "Heading2"), P(),
          T([["Bilgi", "Değer"]] + [x for x in [["Denetlenen kuruluş", d.get("firma", "")], ["Denetim şirketi", d.get("denetimSirketi", "")],
             ["Denetçi / ekip", d.get("denetci", "")], ["Denetim tarihi", f'{d.get("tarih", "")} {d.get("saati", "")}'.strip()]] if x[1]] + [
             ["Denetim profili", (f"Hızlı check-up ({len(soru)} soru)" if d.get("profil") == "Hızlı" else f"Tam ({len(soru)} soru)")], ["Denetim türü", T_["ad"]], *([["Standart eşleme", "NIST CSF 2.0, ISO 27001:2022, CIS v8.1" if esl else "Yapılmadı"]] if any(q.get("nist") or q.get("iso") or q.get("cis") for q in soru) else []), ["Rapor durumu", d.get("durum", "Taslak") + (f' ({d["snap"]["tarih"]} itibarıyla soru seti sabit)' if d.get("durum") == "Onaylı" and d.get("snap") else "")]], [3000, 6638]),
          P("GİZLİDİR: Bu rapor yalnızca ilgili kuruluşun yetkilileriyle paylaşılmalıdır.", b=True, col="B3362C"), '<w:p><w:r><w:br w:type="page"/></w:r></w:p>']
    yt_ = lambda m: _yt(m, gen, lv, gk, gn, len(soru), d.get("firma", ""))
    bpk = {b.get("q"): b.get("paket", "") for b in d.get("bulgu", [])}
    r5 = ilk_riskler(c, soru)
    B += [P("Yönetim özeti (tek sayfa)", "Heading1"),
          KPI([("GENEL SKOR", gen if gen is not None else "–", "/ 100", lv[1]), ("SEVİYE", lv[0].split(" (")[0], f"olgunluk {olg(gen)} / 5", lv[1]), ("KRİTİK AÇIK", gk, "kritik kontrolde açık var", "B3362C" if gk else "2E7D32"), ("DOĞRULANAN", f"%{dp}", "belge, ekran veya teknik kanıt", "B26A00" if dp < 50 else "2E7D32")])]
    if (d.get("gorus") or "").strip(): B += [P("Genel değerlendirme", "Heading2"), P(kisalt(yt_(d.get("gorus")), 620))]
    if r5:
        B += [P("En önemli 5 risk", "Heading2"),
              T([["No", "Kontrol", "Durum", "Risk"]] + [[q["kod"], kisalt(q["metin"], 100) + (f" [{bpk[q['id']]}]" if bpk.get(q["id"]) else ""), a.get("cevap", ""), (f'{r["sv"]} ({r["r"]})', None, True, {"Yüksek": "B3362C", "Orta": "B26A00", "Düşük": "7A6A00"}[r["sv"]])] for q, a, r in r5], [800, 5638, 1500, 1700])]
    for f, t in (("plan90", "90 günde yapılacaklar"), ("kararlar", "Yönetimden beklenen kararlar")):
        if (d.get(f) or "").strip(): B += [P(t, "Heading2"), P(kisalt(yt_(d.get(f)), 520))]
    B += [P("1. Yönetici özeti", "Heading1").replace('<w:pStyle w:val="Heading1"/>', '<w:pStyle w:val="Heading1"/><w:pageBreakBefore/>', 1),
          P(f'Denetimde {gn} / {len(soru)} soru değerlendirilmiştir. Genel skor {gen if gen is not None else "–"} / 100, seviye: {lv[0]}. Genel olgunluk düzeyi: {olg(gen)} / 5. Kritik kontrollerde açık sayısı: {gk}.'
            + ("" if gn == len(soru) else " Sorular tamamlanmadığı için sonuç ön değerlendirmedir.")),
          KPI([("GENEL SKOR", gen if gen is not None else "–", "/ 100", lv[1]), ("OLGUNLUK", f"{olg(gen)} / 5", "1 başlangıç, 5 optimize", lv[1]), ("SEVİYE", lv[0].split(" (")[0], (lv[0].split(" (")[1].rstrip(")") if " (" in lv[0] else ""), lv[1]),
               ("KRİTİK AÇIK", gk, "kritik kontrolde açık var", "B3362C" if gk else "2E7D32"), ("CEVAPLANAN", f"{gn} / {len(soru)}", f"%{int(100 * gn / len(soru) + .5) if soru else 0} tamamlandı", "1F6F8B"), ("DOĞRULANAN", f"%{dp}", "belge, ekran veya teknik kanıt", "B26A00" if dp < 50 else "2E7D32")]),
          P(f"Cevapların %{dp}'i belge incelemesi veya teknik doğrulamayla desteklenmiştir; kalanı müşteri beyanına dayanır." + (" Doğrulama oranı düşük olduğundan skorlar ağırlıklı olarak beyana dayanmaktadır." if dp < 50 else ""))]
    rows = [["Başlık", "Cevaplanan", "Skor", "Grafik", "Ağırlık", "Seviye", "Kritik açık"]]
    for g, ad in GRP.items():
        Qg = [q for q in soru if q["kod"][0] == g]; sc, n, k = hesap(c, Qg); b, col = bar(sc, k)
        rows.append([f"{g}. {ad}", f"{n} / {len(Qg)}", str(sc if sc is not None else "–"), (b, None, False, col), f"%{ag.get(g, vag[g])}", (seviye(sc, k)[0], None, True, seviye(sc, k)[1]), str(k)])
    B += [T(rows, [2500, 1100, 650, 1700, 700, 2300, 688])]
    gl = [(f"{g}. {ad}", *hesap(c, [q for q in soru if q["kod"][0] == g])) for g, ad in GRP.items()]
    sy = {k: sum(1 for q in soru if c.get(str(q["id"]), {}).get("cevap") == k) for k in RENK}
    B += [gr(grafik_bar("Başlık skorları", [x[0] for x in gl], [x[1] or 0 for x in gl], [seviye(x[1], x[3])[1] for x in gl]), 16, 6)]
    if any(sy.values()): B += [gr(grafik_halka("Cevap dağılımı (soru sayısı)", [k for k in RENK if sy[k]], [sy[k] for k in RENK if sy[k]], [RENK[k] for k in RENK if sy[k]]), 14, 6.5)]
    B += [P("Konu ısı haritası", "Heading2"), ISI(c, soru, GRP)]
    kgw = [x for x in ks if x[1] is not None]
    if len(kgw) >= 3: B += [P("Olgunluk profili: konu skorları ve hedef (80)", "Heading2"), gr(grafik_radar_sl([x[0].partition(" · ")[0] for x in kgw], [x[1] for x in kgw]), 14, 10)]
    if puanli:
        B += [P("En yüksek skorlu 3 konu", "Heading2"), T([["Konu", "Skor"]] + [[k, str(s)] for k, s, *_ in puanli[::-1][:3]], [8000, 1638]),
              P("En zayıf 3 konu", "Heading2"), T([["Konu", "Skor"]] + [[k, str(s)] for k, s, *_ in puanli[:3]], [8000, 1638])]
    B += [P("2. Kapsam ve yöntem", "Heading1"), *[P(f"{ad}: {d[k]}", b=(k == "kapsam")) for ad, k in (("Kapsam", "kapsam"), ("Görüşülen kişiler", "gorusulen"), ("Çalışan / kullanıcı sayısı", "kullanici")) if d.get(k)], P("Yöntem ve puanlama", "Heading2"), P(yontem_olcek(d.get("yontem") or T_["yontem"] or yontem_genel(), ol_)),
          P("Sınırlamalar", "Heading2"), P(d.get("sinirlama") or SINIR), P("3. Başlık değerlendirmeleri", "Heading1")]
    for g, ad in GRP.items():
        Q = [q for q in soru if q["kod"][0] == g]; sc, n, k = hesap(c, Q); x = dg.get(g, {}); b, col = bar(sc, k)
        B += [P(f"{g}. {ad}", "Heading2"), P(f"Skor: {sc if sc is not None else '–'}  {b}  {seviye(sc, k)[0]}. {n} / {len(Q)} soru cevaplandı, kritik açık: {k}.", b=True, col=col)]
        B += [T([["Konu", "Ağırlık", "Skor", "Grafik", "Cevaplanan", "Kritik açık"]] + [[kn, str(next(q.get("kw", 3) for q in Q if q["konu"] == kn)), str(sk if sk is not None else "–"),
                (bar(sk, kk)[0], None, False, bar(sk, kk)[1]), f'{nn} / {sum(1 for q in Q if q["konu"] == kn)}', str(kk)] for kn, sk, nn, kk in ks if any(q["konu"] == kn for q in Q)], [3900, 800, 700, 1700, 1300, 1238])]
        kg = [(kn, sk, kk) for kn, sk, nn, kk in ks if any(q["konu"] == kn for q in Q) and sk is not None]
        kisa = lambda t: re.sub(r"^[A-Z]\d+ · ", "", t)[:44]
        if kg: B += [gr(grafik_bar(f"{g}. konu skorları", [kisa(x[0]) for x in kg], [x[1] for x in kg], [seviye(x[1], x[2])[1] for x in kg]), 16, max(4.5, 1.6 + .85 * len(kg)))]
        if g in rad and len(kg) >= 3: B += [gr(grafik_radar(f"{ad} profili", [x[0].split(" ")[0] + " " + kisa(x[0])[:18] for x in kg], [x[1] for x in kg]), 13, 8)]
        ac = [(q, c.get(str(q["id"]), {})) for q in Q if q["onem"] == "Kritik" and PU.get(c.get(str(q["id"]), {}).get("cevap"), 100) <= ESIK()]
        if ac:
            B += [P("Kritik açıklar", "Heading3"), T([["No", "Kontrol", "Durum", "Bulgu / öneri"]] +
                  [[q["kod"], q["metin"], (a["cevap"], None, True, "B3362C"), a.get("oneri") or a.get("aciklama") or ""] for q, a in ac], [900, 4200, 1300, 3238])]
        for f, t in (("gorus", "Denetçi değerlendirmesi"), ("risk", "Risk yorumu"), ("oneri", "Öneri")):
            if x.get(f): B += [P(t, "Heading3"), P(x[f])]
    acik = sorted([(AG[q["onem"]] * (100 - PU[a["cevap"]]), q, a) for q in soru for a in [c.get(str(q["id"]), {})] if a.get("cevap") in PU and PU[a["cevap"]] < 100], key=lambda x: -x[0])[:15]
    B += [P("4. En öncelikli açıklar", "Heading1"), (T([["No", "Kontrol", "Durum", "Önem", "Standart / Referans"]] + [[q["kod"], q["metin"], a["cevap"], q["onem"], std(q)] for _, q, a in acik], [800, 4100, 1400, 1000, 2338]) if kol
          else T([["No", "Kontrol", "Durum", "Önem"]] + [[q["kod"], q["metin"], a["cevap"], q["onem"]] for _, q, a in acik], [900, 5600, 1700, 1438]))]
    kr = [(q, c.get(str(q["id"]), {})) for q in soru if q["onem"] == "Kritik"]
    kd = lambda a: (a.get("cevap", "Cevaplanmadı"), None, True, "B3362C" if PU.get(a.get("cevap"), 100) <= ESIK() else None)
    kp = lambda a: str(PU[a["cevap"]]) if a.get("cevap") in PU else "–"
    B += [P("5. Kritik kontroller özeti", "Heading1"), (T([["No", "Kontrol", "Durum", "Puan %", "Standart / Referans"]] + [[q["kod"], q["metin"], kd(a), kp(a), std(q)] for q, a in kr], [800, 4300, 1400, 700, 2438]) if kol
          else T([["No", "Kontrol", "Durum", "Puan %"]] + [[q["kod"], q["metin"], kd(a), kp(a)] for q, a in kr], [900, 6000, 1700, 1038]))]
    on = ["Kritik", "Önemli", "Normal"]
    bl = sorted(d.get("bulgu", []), key=lambda b: on.index(b["oncelik"]) if b.get("oncelik") in on else 9)
    B += [P("6. Aksiyon planı", "Heading1")]
    if not bl: B += [P("Bu denetim için aksiyon planı henüz oluşturulmamıştır. Öncelikli açıklar 4. ve 5. bölümlerde listelenmiştir.")]
    def _aks(l): return T([["Öncelik", "Soru no", "Bulgu", "Aksiyon", "Sorumlu / tarih", "Durum"]] + [[b.get("oncelik", ""), b.get("soruNo", ""), f'{b.get("konu", "")}: {b.get("metin", "")}', b.get("oneri", ""),
                _sh(b), b.get("durum", "") + (f' (%{b["tamam"]})' if b.get("tamam") not in ("", None, 0, 100) else "")] for b in l], [900, 800, 2700, 2500, 1700, 1038])
    if bl and any(b.get("paket") for b in bl):
        gp = {}
        for b in bl: gp.setdefault(b.get("paket") or "Diğer aksiyonlar", []).append(b)
        sn = sorted(gp.items(), key=lambda kv: (kv[0] == "Diğer aksiyonlar", min(on.index(b["oncelik"]) if b.get("oncelik") in on else 9 for b in kv[1]), PAKET_SIRA.index(kv[0]) if kv[0] in PAKET_SIRA else 99, kv[0]))
        B += [P("Aynı kök nedene bağlı aksiyonlar paket olarak gruplanmıştır.")]
        B += [T([["Paket", "Aksiyon", "Öncelik", "Sorumlu", "En erken hedef"]] + [[k, str(len(v)), on[min(on.index(b["oncelik"]) if b.get("oncelik") in on else 2 for b in v)],
              next((b["sorumlu"] for b in v if b.get("sorumlu")), "Belirlenecek"), min((b["hedef"] for b in v if b.get("hedef")), default="Belirlenecek")] for k, v in sn], [3800, 900, 1200, 2100, 1638])]
        for k, v in sn: B += [P(k, "Heading2"), _aks(v)]
    elif bl: B += [_aks(bl)]
    B += [P("7. Genel değerlendirme ve yönetimden beklentiler", "Heading1")]
    for f, t in (("gorus", "Denetçi görüşü"), ("oneriler", "Ana öneriler"), ("plan90", "İlk 90 gün planı"), ("kararlar", "Yönetimden beklenen kararlar")):
        B += [P(t, "Heading2"), P(_yt(d.get(f, ""), gen, lv, gk, gn, len(soru), d.get("firma", "")))]
    so = standart_ozet(c, soru); eslesen = [q for q in soru if q.get("nist") or q.get("iso") or q.get("cis")]; dog = sum(1 for q in eslesen if q.get("eslemeDog"))
    if so and esl:
        B += [P("Ek A. Standart uyum görünümü", "Heading1"), P(f"Skorlar, kontrollerin NIST CSF 2.0, ISO 27001:2022 Ek A ve CIS Controls v8.1 maddelerine eşlenmesiyle, soru önem ağırlıklarıyla hesaplanmıştır. Eşlenen {len(eslesen)} kontrolün {dog} tanesi denetçi tarafından doğrulanmıştır."
              + ("" if dog == len(eslesen) else " Doğrulanmamış eşlemeler taslak niteliğindedir ve bilgi amaçlıdır; bir kontrol birden fazla maddeyi kapsayabilir.")),
              gr(grafik_bar("NIST CSF 2.0 fonksiyonları", [x[2] for x in so if x[0].startswith("NIST")], [x[5] or 0 for x in so if x[0].startswith("NIST")], [seviye(x[5])[1] for x in so if x[0].startswith("NIST")]), 16, 6)]
        B += [P("Standartlar kısaca", "Heading2"), T([["Standart", "Açılımı", "Kısaca"]] + [[x_["ad"], x_["acilim"], x_["ozet"]] for x_ in STANDARTLAR], [1700, 3300, 4638]), P(STANDART_NOT, sz=18, col="666666")]
        for cer in ("NIST CSF 2.0", "ISO 27001:2022 Ek A", "CIS Controls v8.1", "COBIT 2019 alanları", "Türk mevzuatı"):
            if not any(x[0] == cer for x in so): continue
            B += [P(cer, "Heading2"), T([["Grup", "Ad", "Soru", "Cevaplanan", "Skor", "Grafik"]] + [[x[1], x[2], str(x[3]), str(x[4]), str(x[5] if x[5] is not None else "–"), (bar(x[5])[0], None, False, bar(x[5])[1])] for x in so if x[0] == cer], [800, 3700, 700, 1100, 800, 2538])]
        B += [P("Ek B. Kontrol - standart eşleme tablosu", "Heading1"),
              T([["No", "Kontrol", "NIST CSF 2.0", "ISO 27001", "CIS", "COBIT / mevzuat", "Doğrulama"]] + [[q["kod"], q["metin"][:130] + ("…" if len(q["metin"]) > 130 else ""), q.get("nist", ""), q.get("iso", ""), q.get("cis", ""), q.get("refm", ""), "Doğrulandı" if q.get("eslemeDog") else "Taslak"] for q in soru if q.get("nist") or q.get("iso") or q.get("cis") or q.get("refm")], [700, 3000, 1000, 1200, 500, 2238, 1000])]
    B += [P(), P("Gizlilik notu: Bu rapor gizlidir ve yalnızca ilgili kuruluşun yetkilileriyle paylaşılmalıdır.", sz=16, col="666666")]
    PB = '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'
    bas = re.findall(r'<w:pStyle w:val="Heading1"/>(?:<w:pageBreakBefore/>)?</w:pPr><w:r><w:rPr></w:rPr><w:t xml:space="preserve">([^<]*)</w:t>', "".join(B)); ent = []
    for n_, t in enumerate(bas):
        on = '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> TOC \\o "1-1" \\h \\z \\u </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>' if n_ == 0 else ""
        so_ = '<w:r><w:fldChar w:fldCharType="end"/></w:r>' if n_ == len(bas) - 1 else ""
        ent.append(f'<w:p><w:pPr><w:pStyle w:val="TOC1"/></w:pPr>{on}<w:r><w:t xml:space="preserve">{t}</w:t></w:r>{so_}</w:p>')
    k0 = B.index(PB); B[k0 + 1:k0 + 1] = [P("İçindekiler", b=True, sz=32, col="12303C")] + ent + [PB]
    W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"; R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ns = f'xmlns:w="{W}" xmlns:r="{R}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"'
    doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {ns}><w:body>{"".join(B)}<w:sectPr><w:footerReference w:type="default" r:id="rIdFtr"/><w:pgSz w:w="11906" w:h="16838"/>'
           '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="708" w:footer="567" w:gutter="0"/><w:titlePg/></w:sectPr></w:body></w:document>')
    def hs(i, sz, col, n): return f'<w:style w:type="paragraph" w:styleId="{i}"><w:name w:val="{n}"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:pPr><w:keepNext/><w:spacing w:before="280" w:after="100"/><w:outlineLvl w:val="{max(0, int(i[-1]) - 1) if i[-1].isdigit() else 0}"/></w:pPr><w:rPr><w:b/><w:color w:val="{col}"/><w:sz w:val="{sz}"/></w:rPr></w:style>'
    sty = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="{W}"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="21"/><w:lang w:val="tr-TR"/></w:rPr></w:rPrDefault>'
           f'<w:pPrDefault><w:pPr><w:spacing w:after="100" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
           + hs("Title", 52, "12303C", "Title") + hs("Heading1", 32, "12303C", "heading 1") + hs("Heading2", 26, "0B6E79", "heading 2") + hs("Heading3", 22, "333333", "heading 3")
           + '<w:style w:type="paragraph" w:styleId="TOC1"><w:name w:val="toc 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:uiPriority w:val="39"/><w:pPr><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="9638"/></w:tabs><w:spacing w:after="80"/></w:pPr></w:style></w:styles>')
    ftr = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:ftr xmlns:w="{W}"><w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="4" w:color="BFBFBF"/></w:pBdr><w:jc w:val="center"/></w:pPr>'
           f'{_r("GİZLİDİR · " + d.get("firma", "") + " · " + T_["kisa"] + " Raporu · Sayfa ", sz=16, col="666666")}<w:fldSimple w:instr=" PAGE "><w:r><w:rPr><w:sz w:val="16"/><w:color w:val="666666"/></w:rPr><w:t>1</w:t></w:r></w:fldSimple>'
           f'{_r(" / ", sz=16, col="666666")}<w:fldSimple w:instr=" NUMPAGES "><w:r><w:rPr><w:sz w:val="16"/><w:color w:val="666666"/></w:rPr><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>')
    hd = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'; RT = f"{R}"
    ct = (hd + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
          '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/><Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
          + "".join(f'<Override PartName="/word/charts/chart{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>' for i in range(len(CH))) + "</Types>")
    rl = [("rId1", "styles", "styles.xml"), ("rIdSet", "settings", "settings.xml"), ("rIdFtr", "footer", "footer1.xml")] + [(f"rIdG{i + 1}", "chart", f"charts/chart{i + 1}.xml") for i in range(len(CH))]
    if logo_b: rl.append(("rIdLogo", "image", "media/logo." + meta_al("logo_tip", "png")))
    docrels = hd + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(f'<Relationship Id="{a}" Type="{RT}/{t}" Target="{g}"/>' for a, t, g in rl) + "</Relationships>"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", hd + f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{RT}/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml", doc); z.writestr("word/styles.xml", sty); z.writestr("word/footer1.xml", ftr); z.writestr("word/_rels/document.xml.rels", docrels)
        z.writestr("word/settings.xml", hd + f'<w:settings xmlns:w="{W}"><w:updateFields w:val="true"/></w:settings>')
        for i, x in enumerate(CH): z.writestr(f"word/charts/chart{i + 1}.xml", x)
        if logo_b: z.writestr("word/media/logo." + meta_al("logo_tip", "png"), logo_b)
    return buf.getvalue()



ROLLER = ("Denetçi", "Yönetici")
YONETICI = {"soru", "soru_sil", "konu", "konu_sil", "konu_aktif", "konu_agirlik", "baslik", "baslik_sil", "denetim_sil", "kullanici", "kullanici_sil", "birlestirme_geri", "tur", "tur_sil", "tur_kopya", "tur_ice_aktar", "ayar_logo", "ayar_logo_sil", "ayar_kaydet"}
DENEME = {}

def log(m): print(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {m}", flush=True)

def sifrele(parola, tuz=None):
    tuz = tuz or secrets.token_bytes(16)
    return tuz.hex(), hashlib.pbkdf2_hmac("sha256", parola.encode(), tuz, 200_000).hex()

def sifre_dogru(parola, tuz, h): return hmac.compare_digest(sifrele(parola, bytes.fromhex(tuz))[1], h)

def kullanici_say(): return calistir("SELECT COUNT(*) n FROM kullanici")[0][0]["n"]

def yonetici_say(): return calistir("SELECT COUNT(*) n FROM kullanici WHERE rol='Yönetici' AND aktif=1")[0][0]["n"]

def kullanicilar(): return calistir("SELECT id, ad, tam_ad, rol, aktif FROM kullanici ORDER BY ad")[0]

def sifre_ata(uid, parola, zorunlu=False):
    if len(parola or "") < 8: raise ValueError("Parola en az 8 karakter olmalı.")
    t, h = sifrele(parola); calistir("UPDATE kullanici SET tuz=?, hash=?, degistir=? WHERE id=?", (t, h, int(bool(zorunlu)), uid))

def kullanici_ekle(ad, tam, rol, parola, zorunlu=True):
    ad = (ad or "").strip()
    if not re.fullmatch(r"[\w.-]{3,32}", ad): raise ValueError("Kullanıcı adı 3-32 karakter olmalı; harf, rakam, nokta, tire veya alt çizgi kullanın.")
    if len(parola or "") < 8: raise ValueError("Parola en az 8 karakter olmalı.")
    if calistir("SELECT 1 FROM kullanici WHERE ad=?", (ad,))[0]: raise ValueError("Bu kullanıcı adı kullanılıyor.")
    t, h = sifrele(parola)
    return calistir("INSERT INTO kullanici(ad, tam_ad, rol, tuz, hash, degistir) VALUES(?,?,?,?,?,?)", (ad, (tam or ad).strip(), rol if rol in ROLLER else "Denetçi", t, h, int(bool(zorunlu))))[1]

def kullanici_guncelle(kid, d):
    r = calistir("SELECT * FROM kullanici WHERE id=?", (kid,))[0]
    if not r: raise ValueError("Kullanıcı bulunamadı.")
    r = r[0]; rol = d.get("rol", r["rol"]); aktif = int(bool(d.get("aktif", r["aktif"])))
    if rol not in ROLLER: raise ValueError("Geçersiz rol.")
    if r["rol"] == "Yönetici" and r["aktif"] and (rol != "Yönetici" or not aktif) and yonetici_say() <= 1:
        raise ValueError("Son aktif yönetici pasifleştirilemez veya yetkisi düşürülemez.")
    calistir("UPDATE kullanici SET tam_ad=?, rol=?, aktif=? WHERE id=?", ((d.get("tam_ad") or r["tam_ad"]).strip(), rol, aktif, kid))
    if d.get("parola"): sifre_ata(kid, d["parola"], True)
    if d.get("parola") or not aktif: calistir("DELETE FROM oturum WHERE kullanici=?", (kid,))

def kullanici_sil(kid, u):
    if kid == u["id"]: raise ValueError("Kendi hesabınızı silemezsiniz.")
    r = calistir("SELECT * FROM kullanici WHERE id=?", (kid,))[0]
    if r and r[0]["rol"] == "Yönetici" and r[0]["aktif"] and yonetici_say() <= 1: raise ValueError("Son aktif yönetici silinemez.")
    calistir("DELETE FROM oturum WHERE kullanici=?", (kid,)); calistir("DELETE FROM yetki WHERE kullanici=?", (kid,)); calistir("DELETE FROM kullanici WHERE id=?", (kid,))

def oturum_ac(uid):
    tok = secrets.token_urlsafe(32)
    calistir("DELETE FROM oturum WHERE bitis<?", (time.time(),))
    calistir("INSERT INTO oturum VALUES(?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), uid, time.time() + 12 * 3600))
    return tok

def oturum_kullanici(tok):
    if not tok: return None
    h = hashlib.sha256(tok.encode()).hexdigest()
    r = calistir("SELECT k.id, k.ad, k.tam_ad, k.rol, k.degistir, o.bitis FROM oturum o JOIN kullanici k ON k.id=o.kullanici WHERE o.h=? AND k.aktif=1 AND o.bitis>?", (h, time.time()))[0]
    if not r: return None
    if r[0]["bitis"] - time.time() < 11 * 3600: calistir("UPDATE oturum SET bitis=? WHERE h=?", (time.time() + 12 * 3600, h))
    return {k: r[0][k] for k in ("id", "ad", "tam_ad", "rol", "degistir")}


BIRLESTIR = {'A2.08': 'B5.04', 'A2.06': 'B2.05', 'A2.07': 'A2.01', 'A3.02': 'A3.01', 'A3.10': 'A3.03', 'A4.02': 'A1.10', 'A4.04': 'A4.03', 'A5.01': 'A2.02', 'A5.02': 'A2.01', 'A5.08': 'A5.07', 'A5.10': None, 'B1.03': 'B1.02', 'B1.07': 'B1.04', 'B1.08': 'B2.05', 'B1.09': 'B4.06', 'B1.10': 'A1.02', 'B3.04': 'B2.03', 'B3.05': 'B3.03', 'B3.08': 'A3.09', 'B3.10': 'B2.07', 'B4.04': 'B4.02', 'B4.10': 'B4.01', 'C1.05': 'C1.02', 'C1.08': 'C5.01', 'C1.10': 'B5.04', 'C2.10': 'C2.09', 'C3.02': 'C3.01', 'C3.09': 'A4.07', 'C3.10': 'C5.09', 'C4.06': 'D4.04', 'C4.08': 'D4.09', 'C4.09': 'D4.05', 'C5.04': 'A4.07', 'C5.07': 'D3.01', 'C5.10': 'D5.05', 'D1.06': 'D5.01', 'D1.07': 'D5.06', 'D1.08': 'D5.03', 'D1.09': 'C3.07', 'D2.03': 'C1.04', 'D2.08': 'C2.09', 'D2.10': 'D5.05', 'D3.04': 'C5.06', 'D3.05': 'D3.06', 'D3.07': 'D4.08', 'D3.08': 'B3.09', 'D3.09': None, 'D4.02': 'C2.02', 'D4.03': 'C4.03', 'D5.07': 'D1.10', 'D5.09': None}
YENI_METIN = {'A1.10': 'Ağ izleme (bant genişliği, port hatası, cihaz durumu, uplink ve internet hattı doygunluğu, QoS) merkezi araçla yapılıyor, tepe kullanım ve kapasite değerlendiriliyor, alarm üretiliyor mu?', 'A2.01': 'Tüm fiziksel, sanal ve bulut sunucuların envanteri (rol, OS ve sürüm, sahip, kritiklik, IP, lokasyon) güncel ve merkezi mi; VM yaşam döngüsü ve kullanılmayan VM temizliği yönetiliyor mu?', 'A2.02': 'Desteği bitmiş (EoL) işletim sistemi (Windows 10, Server 2012 vb.), sunucu donanımı veya yazılım var mı? Destek sonu takibi, risk kabulü, telafi kontrolü ve geçiş planı mevcut mu?', 'A3.01': 'Tüm uç cihazların (PC, laptop, mobil, tablet, yazıcı, el terminali, kiosk) merkezi ve güncel envanteri var mı; envanter otomatik keşif araçlarıyla (Intune/SCCM/Lansweeper vb.) besleniyor, sapmalar alarm üretiyor mu?', 'A3.03': 'Cihaz zimmet, iade, kayıp/çalıntı ve imha (NIST 800-88 veya eşdeğer veri silme + tutanak) süreçleri yazılı ve uygulanıyor mu?', 'A3.09': 'Mobil cihaz yönetimi (MDM/UEM – Intune vb.) kurumsal cihazlar için aktif; cihaz şifreleme (BitLocker/FileVault), ekran kilidi ve kayıp cihazda uzaktan silme çalışıyor mu?', 'A4.03': 'Tüm uzak lokasyonların (fabrika, şube, depo) bağlantı şeması, site-to-site VPN/SD-WAN ve tünel listesi güncel mi; bağlantılar güçlü şifreleme, yedekli hat ve izleme ile çalışıyor, kesinti alarmı üretiyor mu?', 'A4.07': 'Üretici, tedarikçi ve danışman uzaktan erişimleri (OT bakım, ERP, BT destek) kontrollü (onaylı, zaman kısıtlı, MFA, en az yetki, kayıtlı) ve SLA/güvenlik yükümlülükleri düzenli denetleniyor mu?', 'A5.07': 'Yazılım lisans envanteri (ürün, adet, tür, sözleşme, bitiş) merkezi ve güncel; Microsoft, ERP, CAD/CAM, EDR, yedekleme ve sanallaştırma lisansları belgeli, yenileme takvimi ve sorumlusu belli, kullanım-entitlement karşılaştırması yapılıyor mu?', 'B1.02': 'Kural seti en az yetki ilkesine uygun (any-any, kullanılmayan, süresi dolmuş, açıklamasız kural yok) mu; kurallar periyodik (en az yılda iki) gözden geçiriliyor, değişiklikler onay sürecine bağlı ve loglanıyor mu?', 'B2.05': 'Ayrıcalıklı hesaplar için ayrı yönetici hesapları, PIM/JIT veya eşdeğer PAM kontrolü var mı; hypervisor, firewall, ağ cihazı ve bulut yönetim arayüzleri MFA ile korunuyor mu?', 'B2.07': 'İşten çıkan veya görev değiştiren kullanıcıların yetkileri ve cihaz/veri erişimi zamanında (≤24-48 saat) kaldırılıyor, cihaz iadesi kontrol ediliyor mu?', 'B3.09': 'Siber güvenlik farkındalık eğitimi düzenli ve ölçülebilir mi; oltalama simülasyonu yapılıyor, sonuçlar raporlanıyor ve eğitimle destekleniyor mu?', 'B4.06': 'Merkezi log toplama (SIEM veya eşdeğer; firewall logları dahil, analiz ve alarm) ve 5651 sayılı kanun uyumlu log saklama (en az 1 yıl, tercihen 2 yıl) sağlanıyor mu?', 'B5.04': 'Geri yükleme testleri (sunucu/hypervisor, veritabanı, ERP, AD ve e-posta dahil) düzenli (en az yılda 2) yapılıyor, süre ve sonuçlar kayıtlı mı?', 'C1.02': 'Kullanılan modüller (finans, satın alma, stok, üretim, satış, İK, kalite, bakım) ve kullanım derinliği belgeli mi; lisanslı ama kullanılmayan modüller ve paralel (Excel/e-posta) süreçler tespit edilmiş, sadeleştirme planı var mı?', 'C2.09': 'Dokümante edilmemiş betik/RPA/tek kişiye bağlı entegrasyon yönetiliyor, azaltma planı var mı; RPA / düşük kodlu otomasyon için yönetim modeli, güvenlik ve bakım süreci tanımlı mı?', 'C3.01': 'ERP dışı tüm uygulamaların (CRM, MES, WMS, LIMS, bakım, EBYS, İK/bordro, e-ticaret, bayi portalı) envanteri var mı; her uygulama için iş sahibi, teknik sahip, kritiklik, kullanıcı sayısı, barındırma ve sözleşme bilgisi tutuluyor mu?', 'C5.01': 'ERP ve kritik uygulamalarda değişiklik talebi, onay, test ve yayın süreci (change management) yazılı ve uygulanıyor; test / kalite / canlı ortam ayrımı var mı?', 'C5.06': 'Kritik kişi bağımlılığı (tek kişi bilgisi) tespit edilmiş mi; BT ekibi yetkinlik matrisi, dokümantasyon, yedekleme ve çapraz eğitim planı var mı?', 'C5.09': 'ERP ve kritik uygulamalarda performans sorunları (yanıt süresi, kilitlenme) ölçülüyor, kök neden analizi yapılıyor ve iyileştirme aksiyonları takip ediliyor mu?', 'D1.10': 'Dijital dönüşüm başarı metrikleri (değer yaratımı, verimlilik, müşteri deneyimi) tanımlı mı; sonuçlar periyodik ölçülüyor ve yönetimle paylaşılıyor mu?', 'D3.01': 'Çalışanların dijital yetkinlikleri ölçülüyor, rol bazlı eğitim planı, bütçe ve yeni kullanıcı oryantasyonu var mı?', 'D3.06': 'Dijital araç (Teams, SharePoint, ERP vb.) benimseme (aktif kullanıcı oranı) ve iş birliği / hibrit çalışma yetkinliği ölçülüyor mu?', 'D5.01': 'Dijital inovasyon ve pilot denemeler için ayrılmış zaman, bütçe, alan (laboratuvar) ve başarısızlık toleransı (fail-fast) var mı?', 'D5.05': 'Sürekli iyileştirme döngüsü (PDCA / DMAIC, Lean / Six Sigma) dijital projelerde ve operasyonlarda kullanılıyor, kullanıcı geri bildirimi aksiyona bağlanıyor mu?', 'D5.06': 'Dış benchmarking (sektör, rakip, en iyi uygulamalar) ve pazar/teknoloji izleme yapılıyor, iç hedeflere yansıtılıyor mu?'}

def _ilk_metinler(): return {q["kod"]: q["metin"] for q in SORULAR}

def birlestirme():
    """Benzer soruları bir kez birleştirir: tekrarları pasif yapar, kalan soruların metnini genişletir. Cevaplar silinmez."""
    if calistir("SELECT 1 FROM meta WHERE k='birlestirme_v1'")[0]: return
    kaynak = _ilk_metinler(); ters = {m: k for k, m in kaynak.items()}; n = 0
    satirlar = tum_sorular()
    # Yapı hiç değişmemişse (numaralar ilk listeyle aynıysa) metni düzenlenmiş soruları numarasından eşleştir
    yapi_ayni = len(satirlar) == len(kaynak) and {v["kod"] for _, v in satirlar} == set(kaynak)
    for i, v in satirlar:
        if "ref" not in v: v["ref"] = ters.get(v["metin"]) or (v["kod"] if yapi_ayni else None)
        r = v.get("ref")
        if r in BIRLESTIR and v.get("aktif", True):
            v["aktif"] = False; n += 1
            v["pasifNot"] = ("Şu soruyla birleştirildi: ilk listedeki " + BIRLESTIR[r]) if BIRLESTIR[r] else "Düşük öncelikli olduğu için pasif yapıldı"
        if r in YENI_METIN and v["metin"] == kaynak[r]: v["metin"] = YENI_METIN[r]
        calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    calistir("INSERT INTO meta VALUES('birlestirme_v1', ?)", (str(n),)); log(f"Soru birleştirme uygulandı: {n} soru pasif yapıldı")

def birlestirme_geri():
    kaynak = _ilk_metinler()
    for i, v in tum_sorular():
        r = v.get("ref")
        if r in BIRLESTIR and not v.get("aktif", True): v["aktif"] = True; v.pop("pasifNot", None)
        if r in YENI_METIN and v["metin"] == YENI_METIN[r]: v["metin"] = kaynak[r]
        calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    duzenle()

KRITIK = ['A1.02', 'A1.06', 'A2.01', 'A2.02', 'A2.04', 'A4.01', 'A4.06', 'A4.07', 'A5.05', 'B1.01', 'B1.02', 'B1.05', 'B2.01', 'B2.02', 'B2.03', 'B2.04', 'B2.05', 'B2.07', 'B3.01', 'B3.03', 'B4.01', 'B4.03', 'B4.06', 'B4.07', 'B5.01', 'B5.02', 'B5.03', 'B5.04', 'B5.06', 'B5.07', 'B5.08', 'C1.01', 'C1.03', 'C2.01', 'C2.06', 'C2.07', 'C3.08', 'D4.06']
HIZLI = ['A1.02', 'A1.06', 'A2.01', 'A2.02', 'A2.04', 'A3.01', 'A3.03', 'A4.01', 'A4.06', 'A4.07', 'A5.04', 'A5.05', 'B1.01', 'B1.02', 'B1.05', 'B2.01', 'B2.02', 'B2.03', 'B2.04', 'B2.05', 'B2.07', 'B3.01', 'B3.03', 'B4.01', 'B4.03', 'B4.06', 'B4.07', 'B5.01', 'B5.02', 'B5.03', 'B5.04', 'B5.06', 'B5.07', 'B5.08', 'C1.01', 'C1.03', 'C2.01', 'C2.06', 'C2.07', 'C3.01', 'C3.08', 'C4.01', 'C4.03', 'C5.01', 'C5.02', 'D1.01', 'D2.01', 'D3.01', 'D4.06', 'D5.03']

def kritik_ayar():
    """Bir kez: kritik soru sayısını azaltır (38) ve hızlı check-up kapsamını işaretler."""
    if calistir("SELECT 1 FROM meta WHERE k='kritik_v1'")[0]: return
    n = 0
    for i, v in tum_sorular():
        r = v.get("ref")
        if not r: continue
        yeni = "Kritik" if r in KRITIK else ("Önemli" if v.get("onem") == "Kritik" else v.get("onem"))
        if yeni != v.get("onem"): v["onem"] = yeni; n += 1
        v["hizli"] = r in HIZLI
        calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    calistir("INSERT INTO meta VALUES('kritik_v1', ?)", (str(n),)); log(f"Kritik soru ayarı uygulandı: {n} soru kritik olmaktan çıkarıldı")

def dogrulama(c, soru):
    n = d = 0
    for q in soru:
        a = c.get(str(q["id"]), {})
        if a.get("cevap") in PU:
            n += 1; d += a.get("kaynak") in ("Belge incelendi", "Teknik doğrulama")
    return d, n

def kanit_meta(denetim): return calistir("SELECT id, soru, ad, tip, boyut, yukleyen, tarih FROM kanit WHERE denetim=? ORDER BY id", (denetim,))[0]

ESLEME = {'A1.01': ('ID.AM-03', 'A.5.9, A.8.20', '12'), 'A1.02': ('PR.IR-01', 'A.8.22', '12'), 'A1.03': ('ID.AM-03', 'A.8.20', '12'), 'A1.04': ('PR.IR-03', 'A.8.14', '12'), 'A1.05': ('ID.AM-01', 'A.5.9', '1'), 'A1.06': ('PR.AA-03', 'A.8.2, A.8.5', '6'), 'A1.07': ('PR.PS-01', 'A.8.9', '4'), 'A1.08': ('PR.IR-02', 'A.7.12', ''), 'A1.09': ('PR.IR-01', 'A.8.20, A.8.21', '12'), 'A1.10': ('DE.CM-01', 'A.8.16, A.8.6', '13'), 'A2.01': ('ID.AM-01', 'A.5.9', '1'), 'A2.02': ('ID.AM-08', 'A.8.8', '2'), 'A2.03': ('PR.IR-02', 'A.7.5, A.7.11', ''), 'A2.04': ('PR.IR-03', 'A.8.14', ''), 'A2.05': ('PR.IR-04', 'A.8.6, A.8.14', ''), 'A2.09': ('PR.IR-04', 'A.8.6', ''), 'A2.10': ('ID.AM-02', 'A.5.23', '2'), 'A3.01': ('ID.AM-01', 'A.5.9', '1'), 'A3.03': ('PR.PS-03', 'A.7.14, A.5.11', '3'), 'A3.04': ('ID.AM-08', 'A.7.13', '1'), 'A3.05': ('PR.PS-01', 'A.8.9', '4'), 'A3.06': ('PR.PS-01', 'A.8.9, A.7.10', '4'), 'A3.07': ('PR.PS-01', 'A.8.1, A.8.9', '4'), 'A3.08': ('PR.AA-03', 'A.8.1, A.6.7', '4'), 'A3.09': ('PR.DS-01', 'A.8.1, A.8.24', '3'), 'A4.01': ('PR.IR-03', 'A.8.14, A.5.30', '12'), 'A4.03': ('ID.AM-03', 'A.8.20, A.8.21', '12'), 'A4.05': ('ID.AM-01', 'A.5.9', '1'), 'A4.06': ('PR.IR-01', 'A.8.22', '12'), 'A4.07': ('PR.AA-05', 'A.5.19, A.5.22', '15'), 'A4.08': ('PR.PS-05', 'A.8.8, A.8.22', '4'), 'A4.09': ('PR.DS-11', 'A.8.13', '11'), 'A4.10': ('PR.IR-01', 'A.8.22, A.7.4', '4'), 'A5.03': ('PR.PS-05', 'A.8.19', '2'), 'A5.04': ('PR.PS-02', 'A.8.8', '7'), 'A5.05': ('PR.DS-11', 'A.8.13', '11'), 'A5.06': ('PR.AA-05', 'A.8.2, A.8.24', '5'), 'A5.07': ('ID.AM-02', 'A.5.32', '2'), 'A5.09': ('ID.AM-08', 'A.5.32', '2'), 'B1.01': ('PR.IR-01', 'A.8.20, A.8.14', '12'), 'B1.02': ('PR.IR-01', 'A.8.20, A.8.22', '13'), 'B1.04': ('DE.CM-01', 'A.8.16, A.8.23', '13'), 'B1.05': ('PR.IR-01', 'A.8.20, A.8.21', '12'), 'B1.06': ('DE.CM-01', 'A.8.23, A.8.24', '13'), 'B2.01': ('PR.AA-01', 'A.5.16, A.8.5', '5'), 'B2.02': ('PR.PS-01', 'A.8.9, A.8.5', '4'), 'B2.03': ('PR.AA-03', 'A.8.5', '6'), 'B2.04': ('PR.AA-01', 'A.5.17', '5'), 'B2.05': ('PR.AA-05', 'A.8.2', '5'), 'B2.06': ('PR.AA-05', 'A.5.15, A.8.3', '3'), 'B2.07': ('PR.AA-05', 'A.5.18, A.6.5, A.5.11', '6'), 'B2.08': ('PR.AA-05', 'A.5.18, A.5.3', '6'), 'B2.09': ('PR.AA-03', 'A.5.16, A.8.5', '6'), 'B2.10': ('PR.AA-01', 'A.5.16, A.5.17', '5'), 'B3.01': ('DE.CM-09', 'A.8.7', '10'), 'B3.02': ('PR.DS-02', 'A.5.14, A.8.21', '9'), 'B3.03': ('DE.CM-01', 'A.8.7, A.8.23', '9'), 'B3.06': ('PR.DS-01', 'A.8.12, A.5.12', '3'), 'B3.07': ('PR.DS-02', 'A.8.12, A.5.14', '3'), 'B3.09': ('PR.AT-01', 'A.6.3', '14'), 'B4.01': ('PR.PS-02', 'A.8.8', '7'), 'B4.02': ('PR.PS-02', 'A.8.8', '7'), 'B4.03': ('ID.RA-01', 'A.8.8', '7'), 'B4.05': ('ID.RA-07', 'A.8.8', '7'), 'B4.06': ('PR.PS-04', 'A.8.15, A.8.16, A.5.31', '8'), 'B4.07': ('RS.MA-01', 'A.5.24, A.5.26', '17'), 'B4.08': ('DE.CM-03', 'A.8.16', '8'), 'B4.09': ('PR.AA-03', 'A.8.1, A.8.20', '13'), 'B5.01': ('PR.DS-11', 'A.8.13', '11'), 'B5.02': ('PR.DS-11', 'A.8.13', '11'), 'B5.03': ('PR.DS-11', 'A.8.13, A.8.2', '11'), 'B5.04': ('PR.DS-11', 'A.8.13', '11'), 'B5.05': ('PR.DS-11', 'A.8.13', '11'), 'B5.06': ('ID.RA-05', 'A.5.30', ''), 'B5.07': ('RC.RP-01', 'A.5.30, A.5.29', '11'), 'B5.08': ('ID.IM-02', 'A.5.30, A.5.24', '11'), 'B5.09': ('RS.MA-01', 'A.5.24, A.5.26', '17'), 'B5.10': ('PR.IR-03', 'A.5.29, A.5.30', ''), 'C1.01': ('ID.AM-08', 'A.8.8', '2'), 'C1.03': ('PR.AA-05', 'A.5.3, A.5.15, A.5.18', '6'), 'C1.06': ('PR.PS-06', 'A.8.32, A.8.25', '16'), 'C1.07': ('ID.AM-03', 'A.8.27', ''), 'C1.09': ('PR.PS-04', 'A.8.15', '8'), 'C2.01': ('PR.IR-03', 'A.8.14, A.8.13', '11'), 'C2.03': ('ID.AM-03', 'A.5.9', ''), 'C2.04': ('PR.AA-01', 'A.5.17, A.8.24', '5'), 'C2.05': ('PR.DS-02', 'A.8.24', '3'), 'C2.06': ('GV.OC-03', 'A.5.31', ''), 'C2.07': ('GV.OC-03', 'A.5.31, A.8.24', ''), 'C2.08': ('GV.OC-03', 'A.5.31', ''), 'C2.09': ('ID.AM-02', 'A.5.37', '2'), 'C3.01': ('ID.AM-02', 'A.5.9', '2'), 'C3.03': ('GV.SC-07', 'A.5.22', '15'), 'C3.04': ('ID.AM-08', 'A.5.9', '2'), 'C3.05': ('ID.AM-02', 'A.5.23, A.5.19', '2'), 'C3.06': ('PR.DS-11', 'A.5.12, A.8.13, A.5.15', '3'), 'C3.07': ('GV.SC-06', 'A.5.19, A.5.21', '15'), 'C3.08': ('PR.AA-05', 'A.5.23, A.8.2', '6'), 'C4.04': ('PR.AA-05', 'A.5.15, A.8.3', '6'), 'C4.10': ('GV.OC-03', 'A.5.31', ''), 'C5.01': ('PR.PS-01', 'A.8.32', ''), 'C5.02': ('PR.DS-01', 'A.8.33, A.8.31', '3'), 'C5.03': ('PR.PS-06', 'A.8.29', '16'), 'C5.08': ('ID.RA-07', 'A.8.32', ''), 'C5.09': ('PR.IR-04', 'A.8.6', ''), 'D1.02': ('GV.RR-01', 'A.5.4', ''), 'D3.01': ('PR.AT-02', 'A.6.3', '14'), 'D4.01': ('ID.AM-07', 'A.5.12, A.5.9', '3'), 'D4.06': ('PR.DS-01', 'A.5.34, A.8.3', '3'), 'D4.07': ('GV.PO-01', 'A.5.10', '3'), 'D4.10': ('PR.DS-01', 'A.8.10, A.5.33', '3'), 'D5.03': ('ID.RA-05', '6.1.2', ''), 'D5.04': ('ID.IM-03', 'A.5.27', '17'), 'D5.05': ('ID.IM-03', '10.1', ''), 'D5.08': ('GV.OC-03', 'A.5.31, A.5.36', ''), 'D5.10': ('ID.IM-01', '9.1', ''), 'A2.08': ('PR.DS-11', 'A.8.13', '11'), 'A2.06': ('PR.AA-05', 'A.8.2', '5'), 'A2.07': ('ID.AM-01', 'A.5.9', '1'), 'A3.02': ('ID.AM-01', 'A.5.9', '1'), 'A3.10': ('PR.PS-03', 'A.7.14, A.5.11', '3'), 'A4.02': ('DE.CM-01', 'A.8.16, A.8.6', '13'), 'A4.04': ('ID.AM-03', 'A.8.20, A.8.21', '12'), 'A5.01': ('ID.AM-08', 'A.8.8', '2'), 'A5.02': ('ID.AM-01', 'A.5.9', '1'), 'A5.08': ('ID.AM-02', 'A.5.32', '2'), 'B1.03': ('PR.IR-01', 'A.8.20, A.8.22', '13'), 'B1.07': ('DE.CM-01', 'A.8.16, A.8.23', '13'), 'B1.08': ('PR.AA-05', 'A.8.2', '5'), 'B1.09': ('PR.PS-04', 'A.8.15, A.8.16, A.5.31', '8'), 'B1.10': ('PR.IR-01', 'A.8.22', '12'), 'B3.04': ('PR.AA-03', 'A.8.5', '6'), 'B3.05': ('DE.CM-01', 'A.8.7, A.8.23', '9'), 'B3.08': ('PR.DS-01', 'A.8.1, A.8.24', '3'), 'B3.10': ('PR.AA-05', 'A.5.18, A.6.5, A.5.11', '6'), 'B4.04': ('PR.PS-02', 'A.8.8', '7'), 'B4.10': ('PR.PS-02', 'A.8.8', '7'), 'C1.08': ('PR.PS-01', 'A.8.32', ''), 'C1.10': ('PR.DS-11', 'A.8.13', '11'), 'C2.10': ('ID.AM-02', 'A.5.37', '2'), 'C3.02': ('ID.AM-02', 'A.5.9', '2'), 'C3.09': ('PR.AA-05', 'A.5.19, A.5.22', '15'), 'C3.10': ('PR.IR-04', 'A.8.6', ''), 'C5.04': ('PR.AA-05', 'A.5.19, A.5.22', '15'), 'C5.07': ('PR.AT-02', 'A.6.3', '14'), 'C5.10': ('ID.IM-03', '10.1', ''), 'D1.08': ('ID.RA-05', '6.1.2', ''), 'D1.09': ('GV.SC-06', 'A.5.19, A.5.21', '15'), 'D2.08': ('ID.AM-02', 'A.5.37', '2'), 'D2.10': ('ID.IM-03', '10.1', ''), 'D3.08': ('PR.AT-01', 'A.6.3', '14')}
NIST_F = {"GV": "Yönetişim (Govern)", "ID": "Tanımla (Identify)", "PR": "Koru (Protect)", "DE": "Tespit Et (Detect)", "RS": "Müdahale Et (Respond)", "RC": "Kurtar (Recover)"}
ISO_T = {"5": "Organizasyonel kontroller (A.5)", "6": "İnsan kontrolleri (A.6)", "7": "Fiziksel kontroller (A.7)", "8": "Teknolojik kontroller (A.8)"}
CIS_N = {1: "Varlık envanteri", 2: "Yazılım envanteri", 3: "Veri koruma", 4: "Güvenli yapılandırma", 5: "Hesap yönetimi", 6: "Erişim kontrolü yönetimi", 7: "Zafiyet yönetimi", 8: "Denetim kaydı yönetimi",
         9: "E-posta ve web koruması", 10: "Kötü amaçlı yazılımdan korunma", 11: "Veri kurtarma", 12: "Ağ altyapısı yönetimi", 13: "Ağ izleme ve savunma", 14: "Güvenlik farkındalığı ve eğitim",
         15: "Hizmet sağlayıcı yönetimi", 16: "Uygulama yazılımı güvenliği", 17: "Olay müdahale yönetimi", 18: "Sızma testi"}

def meta_al(k, d=""):
    r = calistir("SELECT v FROM meta WHERE k=?", (k,))[0]
    return r[0]["v"] if r else d

def meta_yaz(k, v): calistir("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))

def esleme_ayar():
    """Bir kez: kontrol sorularına NIST CSF 2.0, ISO 27001:2022 ve CIS v8.1 eşleme taslağını yazar (doğrulanmadı olarak)."""
    if calistir("SELECT 1 FROM meta WHERE k='esleme_v1'")[0]: return
    n = 0
    for i, v in tum_sorular():
        e = ESLEME.get(v.get("ref"))
        if e and not (v.get("nist") or v.get("iso") or v.get("cis")):
            v["nist"], v["iso"], v["cis"] = e; v["eslemeDog"] = False; n += 1
            calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    meta_yaz("esleme_v1", str(n)); log(f"Standart eşleme taslağı yazıldı: {n} soru")

# --- C ve D bölümleri: ISO 27001 / COBIT 2019 / Türk mevzuatı eleştirisi (bir kez uygulanır) ---
# a: mevcut sorunun metin başlangıcı (benzerlikle eşleşir); r: referans (COBIT, mevzuat); iso: Ek A (yalnız boşsa yazılır)
# y: açıklayıcı yeni metin (kapsam aynı kalır); o: yeni önem; p: pasif nedeni
CD_AYAR = [
 ("Kullanılan ERP sürümü üretici/partner desteğinde", "COBIT 2019: BAI09, APO10", "A.5.9, A.5.22", None, None, None),
 ("ERP temel modülleri (finans, satın alma", "COBIT 2019: APO05, BAI09", "A.5.9", None, None, None),
 ("ERP rol ve yetkileri iş gereğine göre", "COBIT 2019: DSS05.04, DSS06.03", "A.5.15, A.5.18", None, None, None),
 ("Satıştan tahsilata, satın almadan ödemeye", "COBIT 2019: DSS06.01, DSS06.02 · Mevzuat: VUK ve TTK kayıt düzeni", "", None, None, None),
 ("ERP'de kritik işlemlerde görevler ayrılığı", "COBIT 2019: DSS06.03, APO01.02 · ISO 27001: Ek A.5.3", "A.5.3", None, "Kritik", None),
 ("ERP'ye yapılan özel geliştirmeler kayıtlı", "COBIT 2019: BAI03, BAI06", "A.8.32, A.8.28", None, None, None),
 ("ERP'de kimin, ne zaman, hangi kaydı değiştirdiği", "COBIT 2019: DSS06.05, DSS05.07 · Mevzuat: VUK ve TTK kayıt ve izlenebilirlik", "A.8.15", None, None, None),
 ("Ana verilerde (müşteri, tedarikçi, malzeme", "COBIT 2019: APO14, DSS06.02", "A.5.9", None, None, None),
 ("ERP ile diğer sistemler arasındaki veri akışlarını", "COBIT 2019: APO03, BAI10", "A.5.9, A.8.9", None, None, None),
 ("ERP ile diğer sistemler arasında, veri aktarımı hata", "COBIT 2019: DSS01, DSS06.01", "A.8.15, A.8.16", None, None, None),
 ("E-Fatura, e-Arşiv, e-İrsaliye ve e-Defter süreçleri", "COBIT 2019: MEA03, DSS06 · Mevzuat: VUK Genel Tebliğleri (e-Fatura, e-Arşiv, e-İrsaliye, e-Defter), GİB düzenlemeleri", "A.5.31", None, None, None),
 ("Mali mühür ve elektronik imzaların geçerlilik", "COBIT 2019: DSS05, APO10 · Mevzuat: 5070 sayılı Elektronik İmza Kanunu, mali mühür düzenlemeleri", "A.8.24, A.5.16", None, None, None),
 ("E-Fatura ve e-Defter işlemlerindeki hata ve ret", "COBIT 2019: MEA03, DSS06 · Mevzuat: VUK e-Defter berat süreleri ve usulsüzlük hükümleri", "A.5.31, A.8.15", None, None, None),
 ("RPA (Robotik Süreç Otomasyonu), otomatik betik", "COBIT 2019: BAI06, BAI09", "A.8.32, A.5.9", None, None, None),
 ("Manuel yapılan veri girişi ve aktarım adımları", "COBIT 2019: DSS06.02", "", None, None, None),
 ("ERP dışında, CRM, MES, İK, bordro", "COBIT 2019: BAI09, APO03", "A.5.9", None, None, None),
 ("Her uygulama için iş birimi sorumlusu", "COBIT 2019: BAI09.01, APO01", "A.5.9, A.5.2", None, None, None),
 ("Kullanılan yazılımların tedarikçi desteği", "COBIT 2019: APO10, APO09 · Mevzuat: KVKK m.12 (veri işleyen)", "A.5.19, A.5.20, A.5.22", None, None, None),
 ("Çalışanların BT biriminin bilgisi dışında", "COBIT 2019: APO10, DSS05 · Mevzuat: KVKK m.9 ve m.12", "A.5.23, A.5.10", None, None, None),
 ("ERP ve kritik iş uygulamalarında yedekleme, kullanıcı", "COBIT 2019: DSS04, DSS05", "A.8.13, A.5.15, A.5.12", None, None, None),
 ("Yeni bir yazılım satın alınmadan veya devreye", "COBIT 2019: BAI02, BAI03, APO10 · Mevzuat: KVKK m.12", "A.5.8, A.8.26", None, None, None),
 ("Bulut tabanlı uygulamaların (örn; e-devlet", "COBIT 2019: DSS05.04", "A.5.23, A.8.2, A.8.5", None, None, None),
 ("Dış hizmet sağlayıcıların ERP ve iş uygulamalarına", "COBIT 2019: APO10, DSS05.04", "A.5.19, A.5.22, A.8.2", None, None, None),
 ("Yönetim ve operasyon raporlarının envanteri", "COBIT 2019: APO14, MEA01", "A.5.9", None, None, None),
 ("Standart raporlar ERP/BI içinde mi", "COBIT 2019: DSS06, MEA01", "", None, None, None),
 ("KPI tanımları (formül, kaynak, sahip)", "COBIT 2019: MEA01, APO14", "", None, None, None),
 ("Finans, insan kaynakları ve üretim raporlarına erişim", "COBIT 2019: DSS05.04, DSS06.03 · Mevzuat: KVKK m.12", "A.5.15, A.8.3", None, None, None),
 ("BI platformu (Power BI, Qlik, Tableau", "COBIT 2019: APO14, APO10", "A.5.9, A.8.3", None, None, None),
 ("Yönetim panoları (satış, üretim, stok, finans)", "COBIT 2019: MEA01, EDM05", "", None, None, None),
 ("Yönetim raporlarındaki veriler kaynak sistemlerle", "COBIT 2019: DSS06.01, DSS06.05, MEA02 · Mevzuat: TTK ve VUK (mali tabloların doğruluğu)", "A.5.33", None, None, None),
 ("İşletme verileri yalnızca geçmiş performansı", "COBIT 2019: APO14, EDM02", "", None, None, None),
 ("Mali tablolar, stok, maliyet ve yasal raporlar", "COBIT 2019: MEA03, DSS06 · Mevzuat: VUK, TTK (yasal raporlar)", "A.5.31", None, None, None),
 ("ERP ve kritik uygulamalarda, test ve canlı ortamlar", "COBIT 2019: BAI07, BAI06", "A.8.31", None, "Kritik", None),
 ("Test ortamında gerçek müşteri, personel veya finans", "COBIT 2019: BAI07 · Mevzuat: KVKK m.12", "A.8.33, A.8.11", None, None, None),
 ("ERP geliştirme ve bakım hizmeti veren dış firmaların", "COBIT 2019: APO10, BAI03 · Mevzuat: KVKK m.12 (veri işleyen)", "A.5.19, A.5.20, A.5.22", None, None, None),
 ("Destek süreci (talep kaydı, öncelik", "COBIT 2019: DSS02, APO08, APO09", "", None, None, None),
 ("Kritik kişi bağımlılığı (tek kişi bilgisi)", "COBIT 2019: APO07, BAI08", "A.5.2, A.6.3", None, None, None),
 ("Kullanıcı eğitim planı, rol bazlı eğitim materyali", "COBIT 2019: BAI05, APO07", "A.6.3", None, None, "D3 konusundaki dijital yetkinlik ve oryantasyon sorusuyla birleştirildi (tekrar)"),
 ("ERP ve kritik uygulamalarda değişiklikler talep, onay", "COBIT 2019: BAI06, BAI07", "A.8.32", None, "Kritik", None),
 ("ERP ve kritik uygulamaların yanıt süreleri izleniyor", "COBIT 2019: BAI04, DSS01", "A.8.6", None, None, None),
 ("İş stratejisiyle uyumlu, yazılı bir dijital dönüşüm", "COBIT 2019: APO02, EDM01 · ISO 27001: md. 4.1, 5.1", "", None, None, None),
 ("Üst yönetim dijital dönüşüme sponsorluk", "COBIT 2019: EDM01, APO01 · ISO 27001: md. 5.1", "", None, None, None),
 ("Dijital projeler için ayrılmış bütçe, öncelik kriteri", "COBIT 2019: APO05, APO06, EDM02", "", None, None, None),
 ("Dijital dönüşüm kurulu/komitesi düzenli toplanıp", "COBIT 2019: EDM01, APO01.01 · ISO 27001: md. 5.3", "", None, None, None),
 ("Kritik iş süreçleri haritalanmış, net sürece sahibine", "COBIT 2019: APO01, DSS06", "", None, "Önemli", None),
 ("Kâğıtsız iş akışı (EBYS, e-imza, dijital onay)", "COBIT 2019: APO03, BAI03 · Mevzuat: 5070 sayılı Elektronik İmza Kanunu, VUK e-belge düzenlemeleri", "", None, None, None),
 ("Süreç performansı (süre, hata oranı, yeniden iş, istisnalar)", "COBIT 2019: MEA01, APO11", "", None, None, None),
 ("Müşteri, tedarikçi ve iş ortaklarıyla dijital kanallar", "COBIT 2019: APO08, APO03", "", None, None, None),
 ("Üretim ve saha verileri (makine durumu, kalite", "COBIT 2019: APO03, DSS01", "", None, None, None),
 ("Süreç istisnaları ve manuel müdahaleler ölçülüyor", "COBIT 2019: MEA01", "", None, None, "Aynı konudaki süreç performansı sorusuyla birleştirildi (istisna ve kök neden orada da soruluyor)"),
 ("Çalışanların dijital yetkinlikleri değerlendiriliyor", "COBIT 2019: APO07, BAI05 · ISO 27001: md. 7.2", "A.6.3", None, None, None),
 ("Dönüşüm projelerinde iletişim, eğitim ve değişime direnç", "COBIT 2019: BAI05", "", None, None, None),
 ("Dijital dönüşüm lideri ve iş birimlerinde", "COBIT 2019: BAI05", "", None, None, None),
 ("Dijital araçların aktif kullanımı ve özellik", "COBIT 2019: BAI05, BAI07", "", None, None, None),
 ("Çalışan geri bildirimi (dijital araçlar, süreçler)", "COBIT 2019: APO08, DSS02", "", None, None, None),
 ("Veri sahibi / sorumlusu atanmış, veri politikası", "COBIT 2019: APO14 · Mevzuat: KVKK m.4, m.10", "A.5.12, A.5.13", None, None, None),
 ("Veri mimarisi (veri ambarı, veri aktarım", "COBIT 2019: APO03, APO14", "", None, None, None),
 ("Çalışanlarda, self-servis işlemleri, BI", "COBIT 2019: APO14, EDM04", "", None, None, None),
 ("KVKK/GDPR yükümlülükleri (aydınlatma, VERBİS", "COBIT 2019: MEA03, APO14 · Mevzuat: 6698 sayılı KVKK m.10 (aydınlatma), m.5-6 (işleme şartları), m.16 (VERBİS)", "A.5.34",
  "KVKK temel yükümlülükleri yerine getiriliyor mu: kişisel veri envanteri, aydınlatma metinleri, açık rıza süreçleri, ilgili kişi başvuru süreci ve (yükümlüyse) VERBİS kaydı? Yönetim onayı ve sorumlu atanmış mı?", None, None),
 ("Çalışanların yapay zekâ araçlarını hangi amaçla", "COBIT 2019: APO01, APO12 · Mevzuat: KVKK m.12", "A.5.10, A.8.12", None, None, None),
 ("Verinin iş kararlarındaki etkisi", "COBIT 2019: EDM02, APO14", "", None, None, None),
 ("Veri kalitesi metrikleri (tamlık, doğruluk", "COBIT 2019: APO14, DSS06", "", None, None, None),
 ("Veri yaşam döngüsü (oluşturma, saklama, arşiv, imha)", "COBIT 2019: APO14 · Mevzuat: KVKK m.7, Kişisel Verileri Silme, Yok Etme veya Anonim Hale Getirme Yönetmeliği, TTK m.82 saklama süreleri", "A.8.10, A.5.33",
  "Veri yaşam döngüsü (oluşturma, saklama, arşiv, imha) politikası uygulanıyor mu? Kişisel veriler için saklama ve imha politikası, periyodik imha (en geç 6 ayda bir) ve imha kayıtları, ticari defter/belgeler için yasal saklama süreleri tanımlı mı?", "Önemli", None),
 ("Dijital inovasyon ve pilot çalışmalar için", "COBIT 2019: APO04", "", None, None, None),
 ("Yeni teknoloji (AI, IoT, RPA, low-code)", "COBIT 2019: APO04, BAI03", "", None, None, None),
 ("Dijital dönüşüm riskleri (siber, operasyonel", "COBIT 2019: APO12, EDM03 · ISO 27001: md. 6.1, 8.2", "", None, None, None),
 ("Sürekli iyileştirme yöntemleri (ör. PDCA", "COBIT 2019: APO11, MEA01 · ISO 27001: md. 10.1", "", None, None, None),
 ("Sektör, rakip, en iyi uygulama kıyaslaması", "COBIT 2019: APO04, MEA01", "", None, None, None),
 ("Regülasyon ve standart değişiklikleri", "COBIT 2019: MEA03 · ISO 27001: md. 4.2 · Mevzuat: KVKK, 5651, 7545 sayılı Siber Güvenlik Kanunu, e-dönüşüm düzenlemeleri", "A.5.31, A.5.36",
  "İlgili mevzuat ve standartlar (KVKK, 5651, e-Fatura/e-Defter ve diğer e-dönüşüm düzenlemeleri, Siber Güvenlik Kanunu, sektörel yükümlülükler) belirlenmiş, sorumlusu atanmış, değişiklikler takip ediliyor ve uyum durumu yılda en az bir kez gözden geçiriliyor mu?", None, None),
 ("Bu check-up gibi bir olgunluk ölçümü", "COBIT 2019: MEA01 · ISO 27001: md. 9.1, 10.1", "", None, None, None),
]

# Yeni sorular: (başlık, konu adı, metin, önem, referans, ISO Ek A, NIST, CIS)
CD_YENI = [
 ("C", "ERP Sistemi ve Teknik Altyapı", "ERP ve kritik iş uygulamalarında ortak/genel kullanıcı, atıl hesap ve işten ayrılanların hesapları periyodik tespit edilip kapatılıyor mu?", "Önemli",
  "COBIT 2019: DSS05.04, DSS06.03", "A.5.16, A.5.18", "PR.AA-01", "5"),
 ("C", "Veri Yönetimi, Entegrasyonlar ve e-Devlet", "e-Defter, berat, e-Fatura ve e-Arşiv kayıtları yasal saklama süresi boyunca (TTK ve VUK; en az 10 yıl esas alınmalı) erişilebilir ve yedekli saklanıyor; entegratör değişirse belgeler geri alınabiliyor mu?", "Önemli",
  "COBIT 2019: MEA03, DSS04 · Mevzuat: TTK m.82, VUK saklama hükümleri, e-Defter Genel Tebliği", "A.5.33, A.5.31", "PR.DS-11", "11"),
 ("C", "Veri Yönetimi, Entegrasyonlar ve e-Devlet", "Entegratör veya GİB servisi kesildiğinde e-Fatura, e-Arşiv ve e-İrsaliye (sevkiyat) işlemlerinin sürmesi için alternatif prosedür tanımlı ve denenmiş mi?", "Önemli",
  "COBIT 2019: DSS04, APO10 · Mevzuat: VUK e-İrsaliye ve e-Fatura düzenlemeleri", "A.5.30, A.5.22", "RC.RP-01", "11"),
 ("C", "Veri Yönetimi, Entegrasyonlar ve e-Devlet", "Dönem kapanışından sonra geçmiş dönem kayıtlarına müdahale (geriye dönük kayıt, fiş iptali/düzeltme) kilitli veya yetkiye bağlı mı; yapılanlar raporlanıyor mu?", "Önemli",
  "COBIT 2019: DSS06.03, DSS06.05, MEA02 · Mevzuat: TTK m.64, VUK kayıt düzeni", "A.8.3, A.8.15", "PR.AA-05", "6"),
 ("C", "Veri Yönetimi, Entegrasyonlar ve e-Devlet", "Fiziki stok sayımı ile ERP stok kayıtları periyodik karşılaştırılıyor, sayım farkları ölçülüp nedenleri çözülüyor mu?", "Önemli",
  "COBIT 2019: DSS06.01, DSS06.02 · Mevzuat: VUK envanter ve sayım hükümleri", "", "", ""),
 ("C", "Diğer İş Uygulamaları ve SaaS", "Bulut/SaaS ve yazılım tedarikçilerinde verinin işlendiği ülke biliniyor mu; yurt dışına kişisel veri aktarımı için KVKK m.9 şartları ve veri işleyen sözleşmesi var mı?", "Önemli",
  "COBIT 2019: APO10, MEA03 · Mevzuat: KVKK m.9 (yurt dışına aktarım), m.12 (veri işleyen)", "A.5.23, A.5.34", "GV.SC-05", "15"),
 ("C", "Raporlama, BI ve Analitik", "Maliyet, finansal ve yönetim raporlarını üreten kritik Excel dosyaları (kullanıcı geliştirmesi) envanterde, sahipli, korumalı ve yedekli mi?", "Önemli",
  "COBIT 2019: DSS06.02, MEA02", "A.5.9, A.8.13", "ID.AM-02", "2"),
 ("D", "Strateji, Liderlik ve Yönetişim", "Bilgi güvenliği ve BT politikaları (bilgi güvenliği, kabul edilebilir kullanım, erişim, yedekleme, kişisel veri) yazılı, üst yönetimce onaylı, çalışanlara duyurulmuş ve yılda en az bir kez gözden geçiriliyor mu?", "Önemli",
  "COBIT 2019: APO01, EDM01 · ISO 27001: md. 5.2", "A.5.1, A.5.4", "GV.PO-01", ""),
 ("D", "Strateji, Liderlik ve Yönetişim", "Dijital ve ERP projeleri için proje yönetim yöntemi (kapsam, takvim, bütçe, sorumlu, kabul ölçütü) ve portföy izleme var mı; proje sonunda hedeflenen fayda ile gerçekleşen karşılaştırılıyor mu?", "Önemli",
  "COBIT 2019: BAI01, BAI11, APO05 · ISO 27001: Ek A.5.8", "A.5.8", "", ""),
 ("D", "Strateji, Liderlik ve Yönetişim", "BT ve bilgi güvenliği performansı (olay, kesinti, açık sayısı, proje durumu) yönetime periyodik raporlanıyor ve yönetim gözden geçirmesinde karara bağlanıyor mu?", "Önemli",
  "COBIT 2019: MEA01, EDM05 · ISO 27001: md. 9.1, 9.3", "", "GV.OV-03", ""),
 ("D", "Veri Yönetişimi ve Analitik Olgunluk", "Kişisel veri ihlali halinde ilgili kişilere ve Kurul'a en kısa sürede (Kurul kararına göre 72 saat içinde) bildirim yapılacağı, sorumluların ve ihlal kayıt defterinin tanımlı olduğu bir süreç var mı?", "Önemli",
  "COBIT 2019: DSS02, MEA03 · Mevzuat: KVKK m.12/5, KVKK Kurulu ihlal bildirim kararı", "A.5.24, A.5.26, A.5.34", "RS.CO-02", "17"),
 ("D", "İnovasyon, Risk ve Sürekli İyileştirme", "BT ve bilgi güvenliği riskleri yılda en az bir kez değerlendirilip risk kaydında (risk sahibi, işlem planı, yönetimce kabul edilen riskler) tutuluyor mu?", "Önemli",
  "COBIT 2019: APO12, EDM03 · ISO 27001: md. 6.1.2, 8.2", "", "ID.RA-05", ""),
 ("D", "İnovasyon, Risk ve Sürekli İyileştirme", "BT ve bilgi güvenliği kontrolleri bağımsız olarak (iç denetim, dış denetim veya danışman) yılda en az bir kez gözden geçiriliyor, bulgular takip edilip kapatılıyor mu?", "Önemli",
  "COBIT 2019: MEA04, MEA02 · ISO 27001: md. 9.2, Ek A.5.35", "A.5.35", "ID.IM-01", ""),
]

def _benzer(a, b):
    import difflib
    a = re.sub(r"\s+", " ", a.lower()); b = re.sub(r"\s+", " ", b.lower())
    return difflib.SequenceMatcher(None, a, b[:len(a) + 4]).ratio()

def cd_ayar():
    """Bir kez: C ve D sorularına COBIT/mevzuat referansı yazar, kapsam değiştirmeyen açıklamaları ve önem ayarlarını uygular,
    tekrar eden iki soruyu pasif yapar ve ISO 27001 / COBIT / mevzuat eleştirisinden çıkan yeni soruları ekler."""
    if calistir("SELECT 1 FROM meta WHERE k='cd_v1'")[0]: return
    rows = [(i, v) for i, v in tum_sorular() if v.get("tur", 1) == 1 and v.get("g") in ("C", "D")]
    kullanilan = set(); n_g = n_p = n_y = 0; eslesmeyen = 0
    for a, r, iso, yeni, onem, pasif in CD_AYAR:
        en = None; ensk = 0.0
        for i, v in rows:
            if i in kullanilan: continue
            sk = _benzer(a, v["metin"])
            if sk > ensk: en, ensk = (i, v), sk
        if not en or ensk < 0.85: eslesmeyen += 1; continue
        i, v = en; kullanilan.add(i)
        if not v.get("refm"): v["refm"] = r
        if iso and not v.get("iso"): v["iso"] = iso; v["eslemeDog"] = False
        if yeni: v["metin"] = yeni
        if onem and v.get("onem") != onem:
            v["onem"] = onem
            if onem == "Kritik": v["hizli"] = True
        if pasif and v.get("aktif", True): v["aktif"] = False; v["pasifNot"] = pasif; n_p += 1
        n_g += 1
        calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i))
    duzenle()
    mevcut = {re.sub(r"\W+", "", v["metin"].lower()) for i, v in tum_sorular() if v.get("tur", 1) == 1}
    for g, konu, metin, onem, r, iso, nist, cis in CD_YENI:
        if re.sub(r"\W+", "", metin.lower()) in mevcut: continue
        rows = tum_sorular()
        v = {"tur": 1, "g": g, "konu": konu, "onem": onem, "metin": metin, "aktif": True, "hizli": False, "refm": r,
             "ref": f"Y-{g}{n_y + 1:02d}", "kod": f"{g}9.{n_y + 1:02d}"}
        if iso or nist or cis: v["iso"], v["nist"], v["cis"], v["eslemeDog"] = iso, nist, cis, False
        yerles(v, rows)
        calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),)); n_y += 1
        duzenle()
    meta_yaz("cd_v1", f"{n_g}/{n_p}/{n_y}")
    log(f"C/D eleştirisi uygulandı: {n_g} soruya referans, {n_p} soru pasif, {n_y} yeni soru, eşleşmeyen: {eslesmeyen}")

SORU_V2 = [
[
"Kullanılan bulut hizmetleri (ör. Microsoft 365, Azure, AWS) envanterde mi; maliyet ve güvenlik ayarları düzenli kontrol ediliyor mu?",
"Kullanılan bulut hizmetleri envanterde kayıtlı mı ve güvenlik ile maliyet ayarları düzenli kontrol ediliyor mu?",
"Örn. Microsoft 365, Azure, AWS abonelik listesi; Secure Score veya maliyet raporu; son kontrol tarihi."
],
[
"Fabrika, şube ve depo bağlantıları (VPN, SD-WAN vb.) güncel bir şemada ve listede mi; bağlantılar şifreli ve izleniyor mu?",
"Uzak lokasyon (fabrika, şube, depo) bağlantıları güncel şemada belgelenmiş, şifreli ve izleniyor mu?",
"VPN/SD-WAN tünel listesi, bağlantı şeması ve tünel izleme/alarm çıktısı."
],
[
"Veritabanı sistemleri (ör. SQL Server, Oracle, PostgreSQL) envanterde; sürümleri destekli ve güvenlik yamaları güncel mi?",
"Veritabanı sistemleri envanterde kayıtlı, destekli sürümde ve güvenlik yamaları güncel mi?",
"SQL Server, Oracle, PostgreSQL vb.; sürüm, üretici destek bitiş tarihi ve yama durumu."
],
[
"Güvenlik olayları için yazılı olay müdahale planı, sorumlu ekip ve iletişim listesi var; son 12 ayda tatbikat yapıldı mı?",
"Güvenlik olayları için yazılı olay müdahale planı (sorumlu ekip ve iletişim listesiyle) var ve son 12 ayda denendi mi?",
"Plan dokümanı, ekip ve iletişim listesi, son tatbikat veya masa başı egzersiz kaydı."
],
[
"Felaket kurtarma planı yazılı, güncel ve onaylı mı; alternatif ortam (ikinci lokasyon, bulut veya replikasyon) tanımlı mı?",
"Yazılı, güncel ve onaylı bir felaket kurtarma planı ile alternatif ortam (ikinci lokasyon, bulut veya replikasyon) tanımlı mı?",
"DR planı, RTO/RPO hedefleri, alternatif ortam kanıtı ve son DR testi."
],
[
"RPA (Robotik Süreç Otomasyonu), otomatik betik ve özel entegrasyonların envanteri, teknik dokümantasyonu ve sorumluları belli mi? Bu çözümlerin bakım ve değişiklik süreçleri yönetiliyor mu?",
"RPA, otomatik betik ve özel entegrasyonların envanteri, dokümantasyonu ve sorumluları belli ve bakım/değişiklikleri yönetiliyor mu?",
"Envanter listesi, sorumlu kişi, değişiklik kaydı."
],
[
"e-Defter, berat, e-Fatura ve e-Arşiv kayıtları yasal saklama süresi boyunca (TTK ve VUK; en az 10 yıl esas alınmalı) erişilebilir ve yedekli saklanıyor; entegratör değişirse belgeler geri alınabiliyor mu?",
"e-Defter, e-Fatura ve e-Arşiv kayıtları yasal saklama süresi boyunca erişilebilir ve yedekli saklanıyor mu; entegratör değişirse belgeler geri alınabiliyor mu?",
"VUK ve TTK kapsamında en az 10 yıl esas alınır. Entegratör sözleşmesinde veri iadesi maddesi ve geri alma testi aranır."
],
[
"Dönem kapanışından sonra geçmiş dönem kayıtlarına müdahale (geriye dönük kayıt, fiş iptali/düzeltme) kilitli veya yetkiye bağlı mı; yapılanlar raporlanıyor mu?",
"Kapanmış dönem kayıtlarına müdahale (geriye dönük kayıt, fiş iptali) kilitli veya yetkiye bağlı mı; yapılanlar raporlanıyor mu?",
"Dönem kilidi ayarı, müdahale raporu."
],
[
"Bulut tabanlı uygulamaların (örn; e-devlet Entegratör) yönetici hesapları MFA ile korunuyor mu? Yönetici yetkileri sınırlandırılıyor ve güvenlik ayarları düzenli kontrol ediliyor mu?",
"Bulut tabanlı kritik uygulamaların yönetici hesapları MFA ile korunuyor, yetkileri sınırlı ve düzenli gözden geçiriliyor mu?",
"Örn. e-Devlet entegratör portalı, Microsoft 365 yönetici hesapları; MFA durum raporu ve yönetici listesi."
],
[
"Bulut/SaaS ve yazılım tedarikçilerinde verinin işlendiği ülke biliniyor mu; yurt dışına kişisel veri aktarımı için KVKK m.9 şartları ve veri işleyen sözleşmesi var mı?",
"Bulut/SaaS ve yazılım tedarikçilerinde verinin işlendiği ülke biliniyor ve yurt dışı aktarım için KVKK şartları ile veri işleyen sözleşmesi sağlanmış mı?",
"KVKK m.9 şartları, veri işleyen sözleşmesi, tedarikçi veri merkezi bilgisi."
],
[
"Kritik kişi bağımlılığı (tek kişi bilgisi) tespit edilmiş mi; BT ekibi yetkinlik matrisi, dokümantasyon, yedekleme ve çapraz eğitim planı var mı?",
"Kritik kişi bağımlılığı (tek kişinin bildiği iş) tespit edilmiş ve yedekleme veya çapraz eğitim planı var mı?",
"BT yetkinlik matrisi, süreç dokümantasyonu, yedek görevli."
],
[
"ERP ve kritik uygulamalarda değişiklikler talep, onay, test ve canlıya geçiş adımlarıyla yönetiliyor; büyük değişiklik öncesi etki analizi ve geri dönüş planı hazırlanıyor mu?",
"ERP ve kritik uygulamalarda değişiklikler talep, onay, test ve canlıya geçiş adımlarıyla yönetiliyor ve geri dönüş planı hazırlanıyor mu?",
"Büyük değişiklik öncesi etki analizi, değişiklik kayıtları, test ve canlı ortam ayrımı."
],
[
"ERP ve kritik uygulamaların yanıt süreleri izleniyor; performans sorunlarında kök neden analizi yapılıp aksiyon alınıyor mu?",
"ERP ve kritik uygulamaların yanıt süreleri izleniyor ve performans sorunlarında kök neden analiziyle aksiyon alınıyor mu?",
"İzleme aracı çıktısı, hizmet süresi raporu, sorun kayıtları."
],
[
"Bilgi güvenliği ve BT politikaları (bilgi güvenliği, kabul edilebilir kullanım, erişim, yedekleme, kişisel veri) yazılı, üst yönetimce onaylı, çalışanlara duyurulmuş ve yılda en az bir kez gözden geçiriliyor mu?",
"Bilgi güvenliği politika seti yazılı, üst yönetimce onaylı, çalışanlara duyurulmuş ve yılda bir gözden geçiriliyor mu?",
"Kapsam: bilgi güvenliği, kabul edilebilir kullanım, erişim, yedekleme, kişisel veri. Onay tarihi, duyuru kaydı, son gözden geçirme tarihi."
],
[
"Dijital ve ERP projeleri için proje yönetim yöntemi (kapsam, takvim, bütçe, sorumlu, kabul ölçütü) ve portföy izleme var mı; proje sonunda hedeflenen fayda ile gerçekleşen karşılaştırılıyor mu?",
"Dijital ve ERP projeleri için proje yönetim yöntemi (kapsam, takvim, bütçe, sorumlu) tanımlı ve proje portföyü izleniyor mu?",
"Kabul ölçütü, proje takip raporu."
],
[
"BT ve bilgi güvenliği performansı (olay, kesinti, açık sayısı, proje durumu) yönetime periyodik raporlanıyor ve yönetim gözden geçirmesinde karara bağlanıyor mu?",
"BT ve bilgi güvenliği performansı yönetime periyodik raporlanıyor ve yönetim gözden geçirmesinde karara bağlanıyor mu?",
"Olay, kesinti, açık sayısı ve proje durumu; toplantı tutanağı."
],
[
"Çalışanların dijital yetkinlikleri değerlendiriliyor; rol bazlı eğitim planı, bütçesi ve yeni kullanıcı oryantasyonu var mı?",
"Çalışanların dijital yetkinlikleri değerlendiriliyor ve rol bazlı eğitim planı ile bütçesi var mı?",
"Yeni kullanıcı oryantasyonu, eğitim planı ve bütçe kalemi."
],
[
"KVKK temel yükümlülükleri yerine getiriliyor mu: kişisel veri envanteri, aydınlatma metinleri, açık rıza süreçleri, ilgili kişi başvuru süreci ve (yükümlüyse) VERBİS kaydı? Yönetim onayı ve sorumlu atanmış mı?",
"KVKK temel yükümlülükleri (veri envanteri, aydınlatma, açık rıza, başvuru süreci, gerekiyorsa VERBİS) yerine getiriliyor mu?",
"Yönetim onayı ve sorumlu atanmış olmalı. VERBİS yükümlülüğü hukuk müşavirliğiyle teyit edilmelidir."
],
[
"Çalışanların yapay zekâ araçlarını hangi amaçla ve hangi verilerle kullanabileceğini belirleyen bir politika var mı; müşteri, finans ve ticari sır gibi veriler izinsiz paylaşılamıyor mu?",
"Çalışanların yapay zekâ araçlarını hangi amaç ve verilerle kullanabileceğini belirleyen politika var ve hassas veri paylaşımı engelleniyor mu?",
"Müşteri, finans, kişisel veri ve ticari sır; politika dokümanı, DLP veya engelleme ayarı."
],
[
"Veri yaşam döngüsü (oluşturma, saklama, arşiv, imha) politikası uygulanıyor mu? Kişisel veriler için saklama ve imha politikası, periyodik imha (en geç 6 ayda bir) ve imha kayıtları, ticari defter/belgeler için yasal saklama süreleri tanımlı mı?",
"Verinin saklama, arşivleme ve imha süreci yazılı bir politikayla tanımlı ve uygulanıyor mu; imha kayıtları tutuluyor mu?",
"Kişisel veriler için saklama ve imha politikası, periyodik imha (en geç 6 ayda bir) ve imha kayıtları. Ticari defter ve belgeler için yasal saklama süreleri."
],
[
"Sürekli iyileştirme yöntemleri (ör. PDCA, Lean, Six Sigma) dijital projelerde ve operasyonlarda kullanılıyor, kullanıcı geri bildirimi aksiyona bağlanıyor mu?",
"Sürekli iyileştirme yöntemi (PDCA, Lean vb.) dijital projelerde ve operasyonlarda kullanılıyor ve kullanıcı geri bildirimi aksiyona bağlanıyor mu?",
"Yöntem dokümanı, iyileştirme kayıtları."
],
[
"İlgili mevzuat ve standartlar (KVKK, 5651, e-Fatura/e-Defter ve diğer e-dönüşüm düzenlemeleri, Siber Güvenlik Kanunu, sektörel yükümlülükler) belirlenmiş, sorumlusu atanmış, değişiklikler takip ediliyor ve uyum durumu yılda en az bir kez gözden geçiriliyor mu?",
"Uyulması gereken mevzuat ve standartlar (KVKK, 5651, e-Defter/e-Fatura, Siber Güvenlik Kanunu vb.) belirlenmiş, sorumlusu atanmış ve değişiklikleri takip ediliyor mu?",
"Uyum durumu yılda en az bir kez gözden geçirilmelidir. Mevzuat listesi, sorumlu, son gözden geçirme tarihi."
],
[
"OT/IoT cihazlarının (PLC, SCADA, HMI, sensör, tartı, RFID) envanteri ve haritası var mı?",
None,
"Tesiste PLC, SCADA, sensör gibi OT/IoT yoksa Uygulanamaz seçin ve gerekçeyi (saha gözlemi) yazın."
],
[
"IT ve OT ağları ayrılmış ve kontrollü geçiş (DMZ/firewall) üzerinden mi haberleşiyor?",
None,
"OT ağı yoksa Uygulanamaz seçin ve gerekçeyi (saha gözlemi) yazın."
],
[
"PLC/HMI/SCADA program ve ayar yedekleri düzenli alınıyor ve ayrı yerde saklanıyor mu?",
None,
"PLC/HMI/SCADA yoksa Uygulanamaz seçin ve gerekçeyi (saha gözlemi) yazın."
],
[
"Test ortamında gerçek müşteri, personel veya finans verisi kullanılıyorsa maskeleniyor mu?",
None,
"Test ortamı hiç yoksa Uygulanamaz seçilebilir; gerekçeye C5.01 sonucunu yazın. Test ortamı varsa gerçek veri maskeleniyor mu diye bakın."
]
]
SORU_V2_YENI = ["Dijital projeler tamamlandığında hedeflenen fayda ile gerçekleşen karşılaştırılıyor mu?", "Normal", "Kapanış değerlendirmesi, fayda takip tablosu."]

def soru_v2():
    """Bir kez: uzun/birleşik soru metinlerini sadeleştirir, ayrıntıyı 'kontrol ipucu' alanına taşır. Elle düzenlenmiş sorulara dokunmaz."""
    if calistir("SELECT 1 FROM meta WHERE k='soru_v2'")[0]: return
    rows = [(i, v) for i, v in tum_sorular() if v.get("tur", 1) == 1]
    kullanilan = set(); n = 0; es = 0; d106 = None
    for eski, yeni, ip in SORU_V2:
        en = None; ensk = 0.0
        for i, v in rows:
            if i in kullanilan: continue
            sk = _benzer(eski, v["metin"])
            if sk > ensk: en, ensk = (i, v), sk
        if not en or ensk < 0.85: es += 1; continue
        i, v = en; kullanilan.add(i)
        if yeni: v["metin"] = yeni
        if ip and not v.get("ipucu"): v["ipucu"] = ip
        if eski.startswith("Dijital ve ERP projeleri için proje yönetim"): d106 = v
        calistir("UPDATE soru SET veri=? WHERE id=?", (json.dumps(v), i)); n += 1
    ny = 0
    if d106:
        ymt, onem, ip = SORU_V2_YENI
        if not any(re.sub(r"\W+", "", v["metin"].lower()) == re.sub(r"\W+", "", ymt.lower()) for i, v in tum_sorular()):
            v = {"tur": 1, "g": d106["g"], "konu": d106["konu"], "onem": onem, "metin": ymt, "aktif": True, "hizli": False, "refm": d106.get("refm", ""),
                 "ref": "Y-D-FAYDA", "kod": d106["g"] + "9.90", "ipucu": ip}
            if d106.get("kw"): v["kw"] = d106["kw"]
            yerles(v, tum_sorular())
            calistir("INSERT INTO soru(veri) VALUES(?)", (json.dumps(v),)); ny = 1
            duzenle()
    meta_yaz("soru_v2", f"{n}/{ny}")
    log(f"Soru metinleri sadeleştirildi: {n} soru güncellendi, {ny} yeni soru, eşleşmeyen: {es}")

def _anahtarlar(q):
    nf = (q.get("nist") or "")[:2]; nf = nf if nf in NIST_F else None
    m = re.search(r"A\.(\d)", q.get("iso") or ""); it = m.group(1) if m else None
    m = re.match(r"\s*(\d+)", q.get("cis") or ""); cn = int(m.group(1)) if m else None
    return nf, it, (cn if cn and 1 <= cn <= 18 else None)

CB_AD = {"EDM": "Değerlendir, yönlendir ve izle (EDM)", "APO": "Hizala, planla ve organize et (APO)", "BAI": "Oluştur, edin ve uygula (BAI)", "DSS": "Hizmet ver, işlet ve destekle (DSS)", "MEA": "İzle, değerlendir ve ölç (MEA)"}
MV_AD = {"KVKK": "KVKK (6698 sayılı Kanun)", "5651": "5651 sayılı Kanun (internet kayıtları)", "VUK": "VUK, TTK ve e-belge düzenlemeleri", "5070": "5070 sayılı E-İmza Kanunu", "7545": "7545 sayılı Siber Güvenlik Kanunu", "DIG": "Diğer mevzuat"}
MV_KURAL = (("KVKK", r"KVKK|6698"), ("5651", r"5651"), ("VUK", r"VUK|TTK|e-?Fatura|e-?Defter|e-?Arşiv|e-?İrsaliye|Türk Ticaret|Vergi Usul"), ("5070", r"5070|e-?imza|mali mühür"), ("7545", r"7545|Siber Güvenlik Kanunu"))

def _ref_gruplar(q):
    cb, mv = [], []
    for x in re.split(r"\s*·\s*", q.get("refm") or ""):
        if re.match(r"COBIT", x, re.I):
            for m in re.findall(r"\b(EDM|APO|BAI|DSS|MEA)\d", x):
                if m not in cb: cb.append(m)
        elif re.match(r"Mevzuat", x, re.I):
            bulundu = False
            for k, rx in MV_KURAL:
                if re.search(rx, x, re.I):
                    bulundu = True
                    if k not in mv: mv.append(k)
            if not bulundu and "DIG" not in mv: mv.append("DIG")
    return cb, mv

def sade(c, qs):
    t = w = n = 0
    for q in qs:
        cv = c.get(str(q["id"]), {}).get("cevap")
        if not cv: continue
        n += 1
        if cv in PU: a = AG[q["onem"]]; t += PU[cv] * a; w += a
    return (int(t / w + .5) if w else None), n

def standart_ozet(c, soru):
    out = []
    for ad, idx, adlar in (("NIST CSF 2.0", 0, NIST_F), ("ISO 27001:2022 Ek A", 1, ISO_T), ("CIS Controls v8.1", 2, CIS_N)):
        g = {}
        for q in soru:
            k = _anahtarlar(q)[idx]
            if k is not None: g.setdefault(k, []).append(q)
        for k in ([x for x in NIST_F if x in g] if idx == 0 else sorted(g)):
            sc, n = sade(c, g[k]); out.append((ad, str(k), adlar.get(k, ""), len(g[k]), n, sc))
    for ad, idx, adlar in (("COBIT 2019 alanları", 0, CB_AD), ("Türk mevzuatı", 1, MV_AD)):
        g = {}
        for q in soru:
            for k in _ref_gruplar(q)[idx]: g.setdefault(k, []).append(q)
        for k in adlar:
            if k in g:
                sc, n = sade(c, g[k]); out.append((ad, k if idx == 0 else "", adlar[k], len(g[k]), n, sc))
    return out

STANDARTLAR = [
 {"ad": "NIST CSF 2.0", "acilim": "NIST Siber Güvenlik Çerçevesi 2.0 (ABD Ulusal Standartlar ve Teknoloji Enstitüsü, 2024)",
  "ozet": "Siber güvenliği altı başlıkta ele alan, sektörden bağımsız bir rehberdir. Belgelendirilmez; kurumun güvenlik olgunluğunu ölçmek ve yönetime anlatmak için kullanılır.",
  "parcalar": ["Yönetişim (GV): güvenliğin yönetimdeki yeri, roller, politikalar, tedarikçi riski", "Tanımla (ID): neye sahip olunduğunu ve hangi risklerin olduğunu bilmek", "Koru (PR): erişim, veri, yama ve altyapı korumaları",
               "Tespit Et (DE): izleme ve saldırıyı fark etme", "Müdahale Et (RS): olay yönetimi ve iletişim", "Kurtar (RC): olay sonrası normale dönme"],
  "okuma": "Kod örneği: PR.DS-11 = Koru (PR) > Veri güvenliği (DS) > 11. madde (yedeklerin alınması ve test edilmesi)."},
 {"ad": "ISO/IEC 27001:2022", "acilim": "Uluslararası Standardizasyon Örgütü Bilgi Güvenliği Yönetim Sistemi standardı (2022 sürümü)",
  "ozet": "Kurumun bilgi güvenliğini sistemli ve sürekli yönetmesi için gerekenleri tanımlar. Bu üç çerçeve arasında bağımsız kuruluşlarca belgelendirilebilen tek standarttır. Ek A bölümünde 93 önlem vardır.",
  "parcalar": ["A.5 Organizasyonel: politikalar, roller, tedarikçiler, olay yönetimi, süreklilik", "A.6 İnsan: eğitim, işe giriş ve işten çıkış süreçleri", "A.7 Fiziksel: bina, oda ve ekipman güvenliği", "A.8 Teknolojik: erişim, yama, yedekleme, kayıt (log), ağ güvenliği"],
  "okuma": "Kod örneği: A.8.13 = Ek A > Teknolojik önlemler > 13. madde (bilgi yedekleme). 6.1.2 veya 9.1 gibi kodlar standardın ana maddeleridir (risk değerlendirmesi, izleme ve ölçme)."},
 {"ad": "CIS Controls v8.1", "acilim": "İnternet Güvenliği Merkezi (Center for Internet Security) Kritik Güvenlik Kontrolleri, sürüm 8.1",
  "ozet": "En sık görülen saldırılara karşı öncelik sırasına konmuş 18 uygulamalı kontrol listesidir. Nereden başlanacağını gösteren pratik bir yol haritasıdır; özellikle küçük ve orta ölçekli BT ekipleri için uygundur.",
  "parcalar": ["1-2: donanım ve yazılım envanteri", "3: veri koruma", "4-6: güvenli yapılandırma, hesap ve erişim yönetimi", "7-10: zafiyet yönetimi, kayıt (log), e-posta/web ve kötü amaçlı yazılımdan korunma", "11: veri kurtarma (yedekleme)",
               "12-13: ağ yönetimi, izleme ve savunma", "14-18: farkındalık, tedarikçi yönetimi, uygulama güvenliği, olay müdahalesi, sızma testi"],
  "okuma": "Numara kontrol grubunu gösterir. Örnek: 11 = Veri kurtarma."},
 {"ad": "COBIT 2019", "acilim": "Bilgi ve İlgili Teknolojiler için Kontrol Hedefleri (ISACA, 2018-2019 sürümü)",
  "ozet": "BT yönetişimi ve yönetimi çerçevesidir. BT'nin iş hedeflerine hizmet etmesini, riskin yönetilmesini ve değer üretmesini hedefler. C ve D bölümlerindeki ERP, süreç, veri ve yönetişim sorularının dayanağıdır.",
  "parcalar": ["EDM: yönetim kurulunun yönlendirme, değerlendirme ve izlemesi", "APO: strateji, mimari, bütçe, risk, tedarikçi ve veri yönetimi (örn. APO10 tedarikçiler, APO12 risk, APO14 veri)", "BAI: proje, değişiklik ve varlık yönetimi (örn. BAI06 değişiklikler, BAI09 varlıklar)",
               "DSS: işletme, olay, süreklilik ve güvenlik hizmetleri (örn. DSS04 süreklilik, DSS05 güvenlik, DSS06 iş süreci kontrolleri)", "MEA: performans, iç kontrol ve mevzuat uyumunun izlenmesi (örn. MEA03 dış gereksinimlere uyum)"],
  "okuma": "Kod örneği: BAI06 = Oluştur, Edin, Uygula (BAI) alanında 6. süreç: BT değişikliklerinin yönetimi."},
 {"ad": "Türk mevzuatı (örnekler)", "acilim": "Check-up sorularında referans verilen başlıca Türk mevzuatı",
  "ozet": "Soruların hangi yasal yükümlülükle ilişkili olduğunu gösterir. Hukuki görüş yerine geçmez; yükümlülüğün şirketinize uygulanıp uygulanmadığı hukuk müşavirliğince teyit edilmelidir.",
  "parcalar": ["6698 sayılı KVKK: kişisel verilerin işlenmesi, aydınlatma, güvenlik tedbirleri (m.12), yurt dışına aktarım (m.9), VERBİS", "5651 sayılı Kanun: internet erişim kayıtlarının tutulması", "6102 sayılı TTK ve 213 sayılı VUK: ticari defter, kayıt düzeni ve saklama süreleri; e-Fatura, e-Arşiv, e-İrsaliye ve e-Defter tebliğleri",
               "5070 sayılı Elektronik İmza Kanunu ve mali mühür düzenlemeleri", "7545 sayılı Siber Güvenlik Kanunu (2025): siber olay bildirimi ve kurumlara yükümlülükler"],
  "okuma": "Kod örneği: KVKK m.12 = veri güvenliğine ilişkin teknik ve idari tedbirler."}]
STANDART_NOT = "Eşleme, bu check-up sorularının hangi standart maddelerine karşılık geldiğini gösterir. Sertifikasyon veya resmi uyum denetimi yerine geçmez; bir soru birden fazla maddeyi kapsayabilir."

def radar_kodlari(d):
    if d.get("durum") == "Onaylı" and d.get("snap"): return {b["kod"] for b in d["snap"]["gruplar"] if b.get("radar")}
    return {b["kod"] for b in gruplar(int(d.get("tur", 1))) if b.get("radar")}

def baglam(d, soru):
    """Onaylı denetimde onay anındaki soru seti ve başlıklar kullanılır."""
    if d.get("durum") == "Onaylı" and d.get("snap"):
        sn = d["snap"]; soru = sorted(sn["sorular"], key=lambda q: q.get("sira", 0)); gr = sn["gruplar"]
    else:
        soru = sorted([q for q in soru if q.get("aktif", True) and q.get("tur", 1) == int(d.get("tur", 1))], key=lambda q: q.get("sira", 0)); gr = gruplar(int(d.get("tur", 1)))
    if d.get("profil") == "Hızlı": soru = [q for q in soru if q.get("hizli")]
    return soru, {b["kod"]: b["ad"] for b in gr}, {b["kod"]: b["agirlik"] for b in gr}

# ---------------------------------------------------------------- PowerPoint (yönetim sunumu)
_EMU = 914400
def _e(i): return int(round(i * _EMU))
_PX_NS = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
_PX_NAVY, _PX_TEAL, _PX_GRI, _PX_KART, _PX_CIZGI = "12303C", "1F6F8B", "5B6B76", "F3F6F8", "D5DCE2"

def _px_par(p):
    if isinstance(p, str): p = {"t": p}
    sz = int(float(p.get("sz", 14)) * 100); al = {"l": "l", "c": "ctr", "r": "r"}[p.get("al", "l")]; bu = p.get("bu")
    pr = (f'<a:pPr algn="{al}"' + (' marL="228600" indent="-228600"' if bu else "") + '>'
          f'<a:lnSpc><a:spcPct val="{int(p.get("ls", 100) * 1000)}"/></a:lnSpc><a:spcBef><a:spcPts val="0"/></a:spcBef><a:spcAft><a:spcPts val="{int(float(p.get("sa", 4)) * 100)}"/></a:spcAft>'
          + ('<a:buClr><a:srgbClr val="' + _PX_TEAL + '"/></a:buClr><a:buFont typeface="Arial"/><a:buChar char="•"/>' if bu else '<a:buNone/>') + '</a:pPr>')
    runs = p["t"] if isinstance(p["t"], list) else [(p["t"], {})]
    out = ""
    for t, o in runs:
        b = o.get("b", p.get("b", False)); c = o.get("c", p.get("c", "222222")); z = int(float(o.get("sz", p.get("sz", 14))) * 100)
        if t == "": continue
        out += (f'<a:r><a:rPr lang="tr-TR" sz="{z}" b="{1 if b else 0}" dirty="0"><a:solidFill><a:srgbClr val="{c}"/></a:solidFill><a:latin typeface="Calibri"/><a:cs typeface="Calibri"/></a:rPr><a:t>{xe(str(t))}</a:t></a:r>')
    return f'<a:p>{pr}{out}<a:endParaRPr lang="tr-TR" sz="{sz}" dirty="0"/></a:p>'

class _Slayt:
    def __init__(s, arka=None): s.sh = []; s.n = 1; s.arka = arka; s.rel = []; s.ch = []; s.baslik = ""; s.notlar = ""
    def grafik(s, x, y, w, h, xml_):
        i = s.id(); s.ch.append(_pc(xml_)); rid = f"rIdC{len(s.ch)}"
        s.sh.append(f'<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{i}" name="Grafik {i}"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr><p:xfrm><a:off x="{_e(x)}" y="{_e(y)}"/><a:ext cx="{_e(w)}" cy="{_e(h)}"/></p:xfrm>'
                    f'<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:id="{rid}"/></a:graphicData></a:graphic></p:graphicFrame>')
    def id(s): s.n += 1; return s.n
    def kutu(s, x, y, w, h, paras=(), fill=None, line=None, geo="rect", anchor="t", ins=(0.1, 0.06, 0.1, 0.06), rad=None):
        i = s.id()
        g = f'<a:prstGeom prst="{geo}"><a:avLst>' + (f'<a:gd name="adj" fmla="val {rad}"/>' if rad is not None and geo == "roundRect" else "") + '</a:avLst></a:prstGeom>'
        fl = f'<a:solidFill><a:srgbClr val="{fill}"/></a:solidFill>' if fill else "<a:noFill/>"
        ln = f'<a:ln w="9525"><a:solidFill><a:srgbClr val="{line}"/></a:solidFill></a:ln>' if line else "<a:ln><a:noFill/></a:ln>"
        tx = "".join(_px_par(p) for p in paras) or '<a:p><a:endParaRPr lang="tr-TR"/></a:p>'
        s.sh.append(f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="Şekil {i}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="{_e(x)}" y="{_e(y)}"/><a:ext cx="{_e(w)}" cy="{_e(h)}"/></a:xfrm>{g}{fl}{ln}</p:spPr>'
                    f'<p:txBody><a:bodyPr wrap="square" lIns="{_e(ins[0])}" tIns="{_e(ins[1])}" rIns="{_e(ins[2])}" bIns="{_e(ins[3])}" anchor="{anchor}" rtlCol="0"><a:noAutofit/></a:bodyPr><a:lstStyle/>{tx}</p:txBody></p:sp>')
    def resim(s, x, y, w, h, rid):
        i = s.id()
        s.sh.append(f'<p:pic><p:nvPicPr><p:cNvPr id="{i}" name="Logo"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></p:blipFill>'
                    f'<p:spPr><a:xfrm><a:off x="{_e(x)}" y="{_e(y)}"/><a:ext cx="{_e(w)}" cy="{_e(h)}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>')
    def tablo(s, x, y, kolonlar, satirlar, baslik_fill=_PX_NAVY, satir_h=0.5, sz=11):
        i = s.id(); grid = "".join(f'<a:gridCol w="{_e(w)}"/>' for w in kolonlar); tr = ""
        for ri, row in enumerate(satirlar):
            tc = ""
            for ci, cell in enumerate(row):
                if not isinstance(cell, dict): cell = {"t": cell}
                ps = cell.get("p") or [{"t": cell.get("t", ""), "sz": sz, "b": cell.get("b", ri == 0), "c": cell.get("c", "FFFFFF" if ri == 0 else "222222"), "al": cell.get("al", "l"), "sa": 0}]
                fill = baslik_fill if ri == 0 else cell.get("fill")
                fl = f'<a:solidFill><a:srgbClr val="{fill}"/></a:solidFill>' if fill else "<a:noFill/>"
                tc += (f'<a:tc><a:txBody><a:bodyPr/><a:lstStyle/>{"".join(_px_par(p) for p in ps)}</a:txBody><a:tcPr marL="{_e(0.08)}" marR="{_e(0.08)}" marT="{_e(0.04)}" marB="{_e(0.04)}" anchor="ctr">'
                       f'<a:lnL w="0"><a:noFill/></a:lnL><a:lnR w="0"><a:noFill/></a:lnR><a:lnT w="0"><a:noFill/></a:lnT><a:lnB w="9525"><a:solidFill><a:srgbClr val="{_PX_CIZGI}"/></a:solidFill></a:lnB>{fl}</a:tcPr></a:tc>')
            tr += f'<a:tr h="{_e(satir_h)}">{tc}</a:tr>'
        s.sh.append(f'<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{i}" name="Tablo {i}"/><p:cNvGraphicFramePr><a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr>'
                    f'<p:xfrm><a:off x="{_e(x)}" y="{_e(y)}"/><a:ext cx="{_e(sum(kolonlar))}" cy="{_e(satir_h * len(satirlar))}"/></p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr firstRow="1"/><a:tblGrid>{grid}</a:tblGrid>{tr}</a:tbl></a:graphicData></a:graphic></p:graphicFrame>')
    def cubuk(s, x, y, etiket_w, cubuk_w, etiket, deger, renk, yazi=None, h=0.22, sz=12):
        s.kutu(x, y - 0.06, etiket_w, h + 0.12, [{"t": etiket, "sz": sz, "c": "222222", "sa": 0}], anchor="ctr", ins=(0, 0, 0.1, 0))
        s.kutu(x + etiket_w, y, cubuk_w, h, fill="E3E8EC", geo="roundRect", rad=50000)
        if deger: s.kutu(x + etiket_w, y, max(0.08, cubuk_w * max(0, min(100, deger)) / 100), h, fill=renk, geo="roundRect", rad=50000)
        s.kutu(x + etiket_w + cubuk_w + 0.05, y - 0.06, 0.7, h + 0.12, [{"t": str(yazi if yazi is not None else (deger if deger is not None else "–")), "sz": sz, "b": True, "c": "222222", "sa": 0}], anchor="ctr", ins=(0.05, 0, 0, 0))
    def xml(s):
        bg = f'<p:bg><p:bgPr><a:solidFill><a:srgbClr val="{s.arka}"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>' if s.arka else ""
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld {_PX_NS}><p:cSld>{bg}<p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
                '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>' + "".join(s.sh) + '</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>')

def _pc(x, yz=1200):
    """Slayt için grafik yazı boyutlarını büyüt."""
    return x.replace('sz="800"', f'sz="{yz}"').replace('sz="1100"', f'sz="{yz + 200}"')

_LJ = '<c:legend><c:legendPos val="{p}"/><c:overlay val="0"/><c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1200"/></a:pPr><a:endParaRPr lang="tr-TR"/></a:p></c:txPr></c:legend>'
_DL0 = '<c:dLbls><c:showLegendKey val="0"/><c:showVal val="0"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/></c:dLbls>'

def grafik_gosterge(deger, renk):
    """Skoru gösteren halka (gösterge)."""
    deger = max(0, min(100, deger or 0))
    ser = (f'<c:ser><c:idx val="0"/><c:order val="0"/><c:tx><c:v>Skor</c:v></c:tx>{_dpt([renk, "E3E8EC"], True)}{_DL0}{_kat(["Skor", "Kalan"])}{_deg([deger, 100 - deger])}</c:ser>')
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><c:chartSpace {_NS}><c:roundedCorners val="0"/><c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:layout/>'
            f'<c:doughnutChart><c:varyColors val="1"/>{ser}<c:firstSliceAng val="0"/><c:holeSize val="74"/></c:doughnutChart></c:plotArea><c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart></c:chartSpace>')

def grafik_halka_sl(kat, deger, renk):
    ser = (f'<c:ser><c:idx val="0"/><c:order val="0"/><c:tx><c:v>Soru</c:v></c:tx>{_dpt(renk, True)}<c:dLbls><c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1300" b="1"><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:defRPr></a:pPr><a:endParaRPr lang="tr-TR"/></a:p></c:txPr>'
           f'<c:showLegendKey val="0"/><c:showVal val="1"/><c:showCatName val="0"/><c:showSerName val="0"/><c:showPercent val="0"/><c:showBubbleSize val="0"/></c:dLbls>{_kat(kat)}{_deg(deger)}</c:ser>')
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><c:chartSpace {_NS}><c:roundedCorners val="0"/><c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:layout/>'
            f'<c:doughnutChart><c:varyColors val="1"/>{ser}<c:firstSliceAng val="0"/><c:holeSize val="52"/></c:doughnutChart></c:plotArea>{_LJ.format(p="r")}<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart></c:chartSpace>')

def grafik_radar_sl(kat, mevcut):
    def ser(i, ad, v, renk, kesik=False, isaret=True):
        ln = f'<a:ln w="{28575 if not kesik else 19050}"><a:solidFill><a:srgbClr val="{renk}"/></a:solidFill>' + ('<a:prstDash val="dash"/>' if kesik else '') + '</a:ln>'
        mk = f'<c:marker><c:symbol val="circle"/><c:size val="7"/><c:spPr><a:solidFill><a:srgbClr val="{renk}"/></a:solidFill></c:spPr></c:marker>' if isaret else '<c:marker><c:symbol val="none"/></c:marker>'
        return f'<c:ser><c:idx val="{i}"/><c:order val="{i}"/><c:tx><c:v>{xe(ad)}</c:v></c:tx><c:spPr>{ln}</c:spPr>{mk}{_kat(kat)}{_deg(v)}</c:ser>'
    govde = (f'<c:radarChart><c:radarStyle val="marker"/><c:varyColors val="0"/>{ser(0, "Mevcut skor", mevcut, "1F6F8B")}{ser(1, "Hedef (80)", [80] * len(kat), "2FBF71", True, False)}<c:axId val="111"/><c:axId val="222"/></c:radarChart>' + _eksen("radar"))
    return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><c:chartSpace {_NS}><c:roundedCorners val="0"/><c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:layout/>{govde}</c:plotArea>{_LJ.format(p="b")}<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart></c:chartSpace>')

def _px_satirlar(m, yt, plan=False):
    out = []; t_ = (yt(m) or "").replace("\r", "")
    if plan: t_ = re.sub(r"(?<=[.;])[ \t]+(?=\d+\s*[–-]\s*\d+\s*(?:gün|ay)\s*:)", "\n", t_)
    for l in t_.split("\n"):
        l = re.sub(r"^\s*\d+\s*(?:\.|\)|-\))\s+", "", l).strip()
        if l: out.append(l)
    return out

def _px_bol(t):
    p, d, a = [], 0, ""
    for ch in t:
        if ch in "([": d += 1
        elif ch in ")]": d = max(0, d - 1)
        if ch in ",;" and d == 0: p.append(a.strip()); a = ""
        else: a += ch
    p.append(a.strip()); return [x.rstrip(".") for x in p if x]

def pptx_rapor(d, soru):
    soru, GRP, vag = baglam(d, soru)
    ol_ = olcek_al(d); olcek_ayarla(ol_)
    T_ = tur_al(int(d.get("tur", 1)))
    esl = d.get("esleme", "Evet") == "Evet" and any(q.get("nist") or q.get("iso") or q.get("cis") for q in soru)
    kol = esl or any(q.get("refm") for q in soru)
    c = d.get("c", {}); ag = d.get("agirlik", {})
    ge, gn, gk = hesap(c, soru)
    tw = sum(float(ag.get(g, vag[g])) for g in GRP if hesap(c, [q for q in soru if q["kod"][0] == g])[0] is not None)
    gen = int(sum(hesap(c, [q for q in soru if q["kod"][0] == g])[0] * float(ag.get(g, vag[g])) for g in GRP if hesap(c, [q for q in soru if q["kod"][0] == g])[0] is not None) / tw + .5) if tw else None
    lv = seviye(gen, gk); dv, dn = dogrulama(c, soru); dp = int(100 * dv / dn + .5) if dn else 0
    firma = d.get("firma", ""); yt_ = lambda m: _yt(m, gen, lv, gk, gn, len(soru), firma)
    konular = list(dict.fromkeys(q["konu"] for q in soru))
    ks = [(k, *hesap(c, [q for q in soru if q["konu"] == k])) for k in konular]
    puanli = sorted([x for x in ks if x[1] is not None], key=lambda x: x[1])
    bpk = {b.get("q"): b.get("paket", "") for b in d.get("bulgu", [])}
    on = ["Kritik", "Önemli", "Normal"]
    S = []; medya = None
    ysol = 0.6; gen_w = 12.1
    r5 = ilk_riskler(c, soru)
    hs_ = [(g, ad, hesap(c, [q for q in soru if q["kod"][0] == g])[0]) for g, ad in GRP.items()]
    hs_ = [x for x in hs_ if x[2] is not None]
    nk_ = [sum(1 for x in puanli if lo <= x[1] < hi) for lo, hi in ((0, 40), (40, 60), (60, 80), (80, 101))]

    def sayfa(baslik, alt=None):
        s = _Slayt(); S.append(s); s.baslik = baslik
        s.kutu(ysol, 0.32, gen_w, 0.75, [{"t": baslik, "sz": 26, "b": True, "c": _PX_NAVY, "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
        s.kutu(ysol, 1.07, 0.9, 0.06, fill=_PX_TEAL)
        if alt: s.kutu(ysol + 1.05, 0.95, gen_w - 1.05, 0.3, [{"t": alt, "sz": 11, "c": _PX_GRI, "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
        s.kutu(ysol, 7.03, 9.5, 0.3, [{"t": f"GİZLİDİR · {firma} · {T_['ad']}", "sz": 9, "c": "8A97A1", "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
        s.kutu(11.9, 7.03, 0.8, 0.3, [{"t": str(len(S)), "sz": 9, "c": "8A97A1", "al": "r", "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
        return s

    # 1 kapak
    s = _Slayt(_PX_NAVY); S.append(s); s.baslik = "Kapak"
    s.kutu(0, 0, 0.35, 7.5, fill=_PX_TEAL)
    if meta_al("logo"):
        lb = base64.b64decode(meta_al("logo")); lt = meta_al("logo_tip", "png").lower().replace("jpg", "jpeg")
        if lt in ("png", "jpeg"):
            lw, lh = _boyut(lb, "png" if lt == "png" else "jpg")
            if lw and lh:
                h_ = min(0.9, 3.0 * lh / lw); w_ = h_ * lw / lh
                s.kutu(0.9, 0.55, w_ + 0.3, h_ + 0.3, fill="FFFFFF", geo="roundRect", rad=8000)
                s.resim(1.05, 0.7, w_, h_, "rIdLogo"); medya = (lb, "png" if lt == "png" else "jpeg")
    s.kutu(0.9, 2.2, 11.5, 1.6, [{"t": T_["ad"], "sz": 36, "b": True, "c": "FFFFFF", "sa": 6}, {"t": "Yönetici Özeti", "sz": 22, "c": "9FD3E6", "sa": 0}], ins=(0, 0, 0, 0))
    s.kutu(0.9, 4.15, 11.5, 0.7, [{"t": firma, "sz": 28, "b": True, "c": "FFFFFF", "sa": 0}], ins=(0, 0, 0, 0))
    alt = " · ".join(x for x in (("Denetim şirketi: " + d["denetimSirketi"]) if d.get("denetimSirketi") else "", ("Denetçi: " + d["denetci"]) if d.get("denetci") else "", ((d.get("tarih") or "") + " " + (d.get("saati") or "")).strip()) if x)
    s.kutu(0.9, 4.9, 11.5, 0.5, [{"t": alt, "sz": 14, "c": "C9D6DD", "sa": 0}], ins=(0, 0, 0, 0))
    s.kutu(0.9, 6.7, 11.5, 0.4, [{"t": "GİZLİDİR: Bu sunum yalnızca ilgili kuruluşun yetkilileriyle paylaşılmalıdır.", "sz": 11, "c": "9FB2BD", "sa": 0}], ins=(0, 0, 0, 0))

    # 1b yönetim için tek sayfa
    s = sayfa("Yönetim için tek sayfa", f"Skor {gen if gen is not None else '–'} / 100, seviye {lv[0].split(' (')[0]}: {gk} kritik kontrolde açık var, karar bekleyen konular sağda")
    rkc = lv[1] if lv[1] != "E0BD3A" else "B08B00"
    s.kutu(ysol, 1.45, 3.4, 4.7, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000)
    s.kutu(ysol, 1.45, 3.4, 0.08, fill=lv[1])
    s.kutu(ysol, 1.65, 3.4, 4.4, [{"t": "GENEL SKOR", "sz": 11, "b": True, "c": _PX_GRI, "al": "c", "sa": 4},
        {"t": [(str(gen if gen is not None else "–"), {"sz": 60, "b": True, "c": rkc}), (" / 100", {"sz": 16, "b": False, "c": _PX_GRI})], "sz": 60, "al": "c", "sa": 2},
        {"t": lv[0].split(" (")[0], "sz": 20, "b": True, "c": "333333", "al": "c", "sa": 14},
        {"t": [("Olgunluk  ", {"c": _PX_GRI}), (f"{olg(gen)} / 5", {"b": True})], "sz": 14, "al": "c", "sa": 4},
        {"t": [("Kritik açık  ", {"c": _PX_GRI}), (str(gk), {"b": True, "c": "B3362C" if gk else "2E7D32"})], "sz": 14, "al": "c", "sa": 4},
        {"t": [("Doğrulanan  ", {"c": _PX_GRI}), (f"%{dp}", {"b": True})], "sz": 14, "al": "c", "sa": 14},
        {"t": "  ".join(f"{g}: {sc}" for g, _a, sc in hs_), "sz": 12, "c": "444444", "al": "c", "sa": 0}], anchor="ctr")
    s.kutu(ysol + 3.6, 1.45, 4.3, 4.7, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000)
    s.kutu(ysol + 3.6, 1.45, 4.3, 0.08, fill="B3362C")
    ps_ = [{"t": "En kritik 3 bulgu", "sz": 15, "b": True, "c": "B3362C", "sa": 8}]
    for q_, a_, r_ in r5[:3]:
        ps_ += [{"t": [(q_["kod"] + "  ", {"b": True, "c": _PX_NAVY}), (kisalt(q_["metin"], 120), {})], "sz": 13, "c": "222222", "sa": 2},
                {"t": f"Durum: {a_.get('cevap', '')} · Risk: {r_['sv']}", "sz": 10, "c": _PX_GRI, "sa": 10}]
    s.kutu(ysol + 3.6, 1.65, 4.3, 4.4, ps_, ins=(0.25, 0.1, 0.2, 0.1))
    s.kutu(ysol + 8.1, 1.45, 4.0, 4.7, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000)
    s.kutu(ysol + 8.1, 1.45, 4.0, 0.08, fill="C4621A")
    kr_ = _px_satirlar(d.get("kararlar"), yt_)[:3]
    ps_ = [{"t": "Yönetimden beklenen kararlar", "sz": 15, "b": True, "c": "C4621A", "sa": 8}]
    for i_, t_ in enumerate(kr_): ps_.append({"t": [(f"{i_ + 1}.  ", {"b": True, "c": "C4621A"}), (kisalt(t_, 130), {})], "sz": 13, "c": "222222", "sa": 10})
    if not kr_: ps_.append({"t": "Karar maddeleri henüz girilmemiş.", "sz": 12, "c": _PX_GRI, "sa": 0})
    s.kutu(ysol + 8.1, 1.65, 4.0, 4.4, ps_, ins=(0.25, 0.1, 0.2, 0.1))

    # 2 genel sonuç
    s = sayfa("Genel sonuç", f"{gn} / {len(soru)} soru değerlendirildi")
    kart = [("GENEL SKOR", str(gen if gen is not None else "–"), "/ 100", lv[1]), ("SEVİYE", lv[0].split(" (")[0], (lv[0].split(" (")[1].rstrip(")") if " (" in lv[0] else ""), lv[1]),
            ("OLGUNLUK", f"{olg(gen)} / 5", "1 başlangıç, 5 optimize", lv[1]), ("KRİTİK AÇIK", str(gk), "kritik kontrolde açık var", "E5484D" if gk else "2FBF71"), ("DOĞRULANAN", f"%{dp}", "belge, ekran veya teknik kanıt", _PX_TEAL)]
    for i, (a, b, cc, rk) in enumerate(kart):
        x = ysol + i * 2.45
        s.kutu(x, 1.45, 2.3, 1.6, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=6000); s.kutu(x, 1.45, 2.3, 0.08, fill=rk)
        s.kutu(x, 1.58, 2.3, 1.45, [{"t": a, "sz": 10, "c": _PX_GRI, "b": True, "al": "c", "sa": 2}, {"t": b, "sz": 32, "b": True, "c": rk if rk not in ("E0BD3A",) else "B08B00", "al": "c", "sa": 2}, {"t": cc, "sz": 10, "c": _PX_GRI, "al": "c", "sa": 0}], anchor="ctr")
    gm = yt_(d.get("gorus")).strip() or f"{firma} için genel skor {gen if gen is not None else '–'} / 100, seviye: {lv[0]}. Kritik kontrollerde {gk} açık tespit edilmiştir."
    z = 16 if len(gm) <= 520 else 14 if len(gm) <= 760 else 12
    s.kutu(ysol, 3.35, 3.75, 3.5, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000)
    s.kutu(ysol, 3.45, 3.75, 0.35, [{"t": "Genel skor", "sz": 13, "b": True, "c": _PX_TEAL, "al": "c", "sa": 0}], ins=(0, 0, 0, 0))
    s.grafik(ysol + 0.1, 3.8, 3.55, 3.0, grafik_gosterge(gen, lv[1]))
    s.kutu(ysol + 0.6, 4.75, 2.55, 1.1, [{"t": [(str(gen if gen is not None else "–"), {"sz": 46, "b": True, "c": lv[1] if lv[1] != "E0BD3A" else "B08B00"}), (" / 100", {"sz": 14, "b": False, "c": _PX_GRI})], "sz": 46, "al": "c", "sa": 0},
                                         {"t": lv[0].split(" (")[0], "sz": 14, "b": True, "c": "333333", "al": "c", "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
    s.kutu(ysol + 3.95, 3.35, gen_w - 3.95, 3.5, [{"t": "Denetçi görüşü", "sz": 14, "b": True, "c": _PX_TEAL, "sa": 6}, {"t": kisalt(gm, 1000), "sz": z, "c": "222222", "ls": 105, "sa": 0}], fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000, ins=(0.3, 0.2, 0.3, 0.2))

    # 3 başlık skorları ve cevap dağılımı
    _mn = min(hs_, key=lambda x: x[2]) if hs_ else None; _mx = max(hs_, key=lambda x: x[2]) if hs_ else None
    s = sayfa("Başlık skorları ve cevap dağılımı", (f"En zayıf başlık {_mn[0]}. {_mn[1]} ({_mn[2]}), en güçlü {_mx[0]}. {_mx[1]} ({_mx[2]}); hedef 80" if _mn else None))
    s.kutu(ysol, 1.35, 5.9, 0.4, [{"t": "Başlık skorları", "sz": 15, "b": True, "c": _PX_TEAL, "sa": 0}], ins=(0, 0, 0, 0))
    adm_ = min(0.95, 4.75 / max(1, len(GRP)))
    for i, (g, ad) in enumerate(GRP.items()):
        sc, n, k = hesap(c, [q for q in soru if q["kod"][0] == g])
        s.cubuk(ysol, 2.0 + i * adm_, 2.6, 2.6, f"{g}. {ad}", sc, seviye(sc, k)[1], yazi=(sc if sc is not None else "–"), h=0.3, sz=12)
        s.kutu(ysol, 2.0 + i * adm_ + 0.34, 5.9, 0.3, [{"t": f"{n} / {len([q for q in soru if q['kod'][0] == g])} soru · {seviye(sc, k)[0].split(' (')[0]} · kritik açık {k}", "sz": 10, "c": _PX_GRI, "sa": 0}], ins=(0, 0, 0, 0))
    s.kutu(7.0, 1.35, 5.7, 0.4, [{"t": "Cevap dağılımı (soru sayısı)", "sz": 15, "b": True, "c": _PX_TEAL, "sa": 0}], ins=(0, 0, 0, 0))
    cev = [(o["ad"], sum(1 for q in soru if c.get(str(q["id"]), {}).get("cevap") == o["ad"]), o["renk"].lstrip("#").upper()) for o in ol_]
    cev.append(("Cevaplanmadı", len(soru) - sum(x[1] for x in cev), "B8C2CA")); cev = [x for x in cev if x[1] or x[0] in [o["ad"] for o in ol_][:5]]
    cg = [x for x in cev if x[1]]
    if cg: s.grafik(6.9, 1.8, 5.9, 4.9, grafik_halka_sl([x[0] for x in cg], [x[1] for x in cg], [x[2] for x in cg]))

    # 4 ısı haritası
    s = sayfa("Konu ısı haritası", f"{nk_[0]} konu kırmızı, {nk_[1]} turuncu, {nk_[2]} sarı, {nk_[3]} yeşil · yeşil 80+, sarı 60–79, turuncu 40–59, kırmızı 40 altı · ▲ kritik açık")
    gl = list(GRP.items()); mx = max([len([k for k in konular if k[0] == g]) for g, _ in gl] + [1]); mx = min(mx, 8)
    sik = len(gl) > 4
    blk = min(1.45, (5.55 if sik else 5.45) / max(1, len(gl))); tw_ = (gen_w - 0.1 * (mx - 1)) / mx
    for gi, (g, ad) in enumerate(gl):
        y0 = (1.3 if sik else 1.35) + gi * blk
        gs_, _gn, gk_ = hesap(c, [q for q in soru if q["kod"][0] == g])
        s.kutu(ysol, y0, gen_w, 0.26 if sik else 0.3, [{"t": [(f"{g}. {ad}", {"b": True, "c": _PX_NAVY}), (f"   Başlık skoru: {gs_ if gs_ is not None else '–'} / 100 · {seviye(gs_, gk_)[0].split(' (')[0]}", {"b": False, "c": _PX_GRI, "sz": 11})], "sz": 12, "sa": 0}], ins=(0, 0, 0, 0))
        for ti, kn in enumerate([k for k in konular if k[0] == g][:mx]):
            sc, n, k = hesap(c, [q for q in soru if q["konu"] == kn]); rk = seviye(sc, k)[1]
            if sik:
                s.kutu(ysol + ti * (tw_ + 0.1), y0 + 0.29, tw_, blk - 0.34, [{"t": [(str(sc if sc is not None else "–"), {"sz": 16, "b": True}), (" / 100", {"sz": 9, "b": False, "c": "333333"})] + ([(f"   ▲ {k} kritik", {"sz": 9, "b": True})] if k else []), "sz": 16, "c": "1B1B1B", "sa": 0},
                       {"t": kisalt(kn, 60), "sz": 8.5, "c": "1B1B1B", "sa": 0}], fill=rk, geo="roundRect", rad=6000, ins=(0.08, 0.03, 0.06, 0.02))
                continue
            s.kutu(ysol + ti * (tw_ + 0.1), y0 + 0.33, tw_, blk - 0.42, [{"t": [(str(sc if sc is not None else "–"), {"sz": 20, "b": True}), (" / 100", {"sz": 10, "b": False, "c": "333333"})], "sz": 20, "c": "1B1B1B", "sa": 0},
                   {"t": kn, "sz": 10, "c": "1B1B1B", "sa": 0}] + ([{"t": f"▲ {k} kritik açık", "sz": 10, "b": True, "c": "1B1B1B", "sa": 0}] if k else []), fill=rk, geo="roundRect", rad=6000, ins=(0.1, 0.05, 0.08, 0.03))

    # 4b olgunluk profili (radar + hedef karşılaştırma)
    kg_ = [x for x in ks if x[1] is not None]
    if len(kg_) >= 3:
        s = sayfa("Olgunluk profili", "Konu skorları ile hedef seviye (80) karşılaştırması")
        s.grafik(ysol - 0.1, 1.35, 6.3, 5.55, grafik_radar_sl([x[0].partition(" · ")[0] for x in kg_], [x[1] for x in kg_]))
        rows = [["Başlık", "Skor", "Hedef", "Fark"]]
        for g, ad in GRP.items():
            sc, n, k = hesap(c, [q for q in soru if q["kod"][0] == g])
            if sc is None: continue
            fk = sc - 80; rows.append([{"t": f"{g}. {ad}", "sz": 12}, {"t": str(sc), "b": True, "sz": 12, "c": "222222"}, {"t": "80", "sz": 12}, {"t": f"{fk:+d}".replace("-", "−"), "b": True, "sz": 12, "c": "B3362C" if fk < 0 else "2E7D32"}])
        rh_ = 0.42 if len(rows) <= 5 else 0.34
        s.tablo(7.0, 1.45, [2.9, 0.9, 0.9, 1.0], rows, satir_h=rh_, sz=12 if rh_ > 0.4 else 11)
        yb = 1.45 + rh_ * len(rows) + 0.25
        yarim = (len(kg_) + 1) // 2; lz_ = 9.5 if len(kg_) <= 20 else 8.5
        for ci, parca in enumerate((kg_[:yarim], kg_[yarim:])):
            s.kutu(7.0 + ci * 2.9, yb, 2.85, 6.85 - yb, [{"t": [(x[0].partition(" · ")[0] + " ", {"b": True, "c": _PX_TEAL}), (x[0].partition(" · ")[2] or x[0], {}), (f"  {x[1]}", {"b": True, "c": "222222"})], "sz": lz_, "c": "444444", "sa": 3 if len(kg_) <= 20 else 1} for x in parca], ins=(0, 0, 0.05, 0))
    # 5 riskler
    if r5:
        s = sayfa("En önemli 5 risk", f"{sum(1 for _q, _a, _r in r5 if _r['sv'] == 'Yüksek')} / {len(r5)} risk yüksek düzeyde · risk = etki × olasılık (1–9)")
        for i_, (q, a, r) in enumerate(r5):
            y_ = 1.42 + i_ * 1.07; rk = {"Yüksek": "B3362C", "Orta": "B06A00", "Düşük": "2E7D32"}[r["sv"]]
            ob_ = next((b_ for b_ in d.get("bulgu", []) if b_.get("q") == q["id"]), None)
            s.kutu(ysol, y_, gen_w, 0.98, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=6000)
            s.kutu(ysol, y_, 1.05, 0.98, [{"t": q["kod"], "sz": 17, "b": True, "c": "FFFFFF", "al": "c", "sa": 0}], fill=rk, geo="roundRect", rad=12000, anchor="ctr", ins=(0, 0, 0, 0))
            ps_ = [{"t": kisalt(q["metin"], 150), "sz": 13, "b": True, "c": "222222", "sa": 2}]
            if ob_ and ob_.get("oneri"): ps_.append({"t": [("Aksiyon: ", {"b": True, "c": _PX_TEAL}), (kisalt(ob_["oneri"], 130), {})], "sz": 11, "c": "444444", "sa": 0})
            elif bpk.get(q["id"]): ps_.append({"t": "Paket: " + bpk[q["id"]], "sz": 11, "c": _PX_GRI, "sa": 0})
            s.kutu(ysol + 1.2, y_, 8.2, 0.98, ps_, anchor="ctr", ins=(0.05, 0.03, 0.1, 0.03))
            s.kutu(ysol + 9.5, y_, 2.5, 0.98, [{"t": "Mevcut durum: " + a.get("cevap", ""), "sz": 11, "c": _PX_GRI, "al": "r", "sa": 2}, {"t": f'{r["sv"]} risk ({r["r"]} / 9)', "sz": 15, "b": True, "c": rk, "al": "r", "sa": 0}], anchor="ctr", ins=(0, 0.03, 0.15, 0.03))

    # 6 güçlü / zayıf
    if len(puanli) >= 2:
        s = sayfa("Güçlü ve zayıf alanlar", f"En zayıf konu {puanli[0][0].partition(' · ')[0]} ({puanli[0][1]}), en güçlü {puanli[-1][0].partition(' · ')[0]} ({puanli[-1][1]}); fark {puanli[-1][1] - puanli[0][1]} puan")
        for xo, bsl, lst in ((ysol, "En yüksek skorlu konular", list(reversed(puanli[-4:]))), (7.0, "En zayıf konular", puanli[:4])):
            s.kutu(xo, 1.35, 5.7, 0.4, [{"t": bsl, "sz": 15, "b": True, "c": _PX_TEAL, "sa": 0}], ins=(0, 0, 0, 0))
            for i, (kn, sc, n, k) in enumerate(lst):
                s.cubuk(xo, 2.05 + i * 1.1, 3.3, 1.8, kisalt(kn, 52), sc, seviye(sc, k)[1], h=0.28, sz=12)
                s.kutu(xo, 2.05 + i * 1.1 + 0.34, 5.5, 0.28, [{"t": f"{n} soru cevaplandı" + (f" · kritik açık {k}" if k else ""), "sz": 10, "c": _PX_GRI, "sa": 0}], ins=(0, 0, 0, 0))

    # 7 standart uyum
    if kol:
        so = standart_ozet(c, soru)
        sol = [x for x in so if x[0] == "NIST CSF 2.0"]; sag = [x for x in so if x[0] == "COBIT 2019 alanları"] or [x for x in so if x[0] == "ISO 27001:2022 Ek A"]
        if sol or sag:
            s = sayfa("Standart uyum görünümü", "Skorlar, eşlenen kontrollerin önem ağırlıklı ortalamasıdır; eşlemeler bilgi amaçlıdır")
            for xo, lst in ((ysol, sol), (7.0, sag)):
                if not lst: continue
                s.kutu(xo, 1.35, 5.7, 0.4, [{"t": lst[0][0], "sz": 15, "b": True, "c": _PX_TEAL, "sa": 0}], ins=(0, 0, 0, 0))
                for i, x in enumerate(lst[:8]): s.cubuk(xo, 2.0 + i * 0.62, 3.6, 1.6, f"{kisalt(x[2], 50)}", x[5], seviye(x[5])[1], yazi=(x[5] if x[5] is not None else "–"), h=0.24, sz=11)

    # 8 aksiyon paketleri
    bl = [b for b in d.get("bulgu", []) if b.get("durum") != "İptal"]
    if bl:
        gp = {}
        for b in bl: gp.setdefault(b.get("paket") or "Diğer aksiyonlar", []).append(b)
        sn = sorted(gp.items(), key=lambda kv: (kv[0] == "Diğer aksiyonlar", min(on.index(b["oncelik"]) if b.get("oncelik") in on else 9 for b in kv[1]), PAKET_SIRA.index(kv[0]) if kv[0] in PAKET_SIRA else 99, kv[0]))
        s = sayfa("Aksiyon paketleri", f"{len(bl)} aksiyon, {len(sn)} pakette gruplanmıştır")
        var_so = any(b.get("sorumlu") for b in bl); var_he = any(b.get("hedef") for b in bl)
        sure = {"Kritik": "0–90 gün", "Önemli": "3–6 ay", "Normal": "6–12 ay"}
        bas = ["Paket", "Kapsadığı kontroller", "Aksiyon", "Öncelik"] + (["Sorumlu"] if var_so else []) + (["En erken hedef"] if var_he else ["Önerilen süre"])
        rows = [bas]
        for k, v in sn[:9]:
            pr = on[min(on.index(b["oncelik"]) if b.get("oncelik") in on else 2 for b in v)]
            kd = ", ".join(dict.fromkeys(b.get("soruNo", "") for b in v if b.get("soruNo")))
            satir = [{"t": k, "b": True}, {"t": kisalt(kd, 46), "sz": 10, "c": "555555"}, {"t": str(len(v)), "al": "c"}, {"t": pr, "c": {"Kritik": "B3362C", "Önemli": "B06A00"}.get(pr, "222222"), "b": True}]
            if var_so: satir.append(next((b["sorumlu"] for b in v if b.get("sorumlu")), "Belirlenecek"))
            satir.append(min((b["hedef"] for b in v if b.get("hedef")), default="Belirlenecek") if var_he else sure[pr])
            rows.append(satir)
        gnl = [4.1, 3.0, 1.0, 1.3] + ([2.0] if var_so else []) + [1.7]
        sc_ = gen_w / sum(gnl); gnl = [x * sc_ for x in gnl]
        s.tablo(ysol, 1.45, gnl, rows, satir_h=min(0.6, 5.0 / len(rows)), sz=12)
        if not (var_so and var_he):
            s.kutu(ysol, 6.55, gen_w, 0.4, [{"t": "Sorumlu ve hedef tarihler yönetim toplantısında atanacaktır; süreler önceliğe göre önerilmiştir (Kritik 0–90 gün, Önemli 3–6 ay, Normal 6–12 ay).", "sz": 11, "c": _PX_GRI, "sa": 0}], ins=(0, 0, 0, 0))

    # 9-11 metin slaytları
    def madde_slayt(baslik, satirlar, renk):
        if not satirlar: return
        s = sayfa(baslik); n = len(satirlar); rh = min(0.95, 5.4 / n); z = 16 if rh >= .85 else 15 if rh >= .7 else 13 if rh >= .55 else 12
        for i, t in enumerate(satirlar[:8]):
            y = 1.4 + i * (rh + 0.04)
            s.kutu(ysol, y, gen_w, rh, fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=8000)
            s.kutu(ysol + 0.12, y + (rh - 0.5) / 2, 0.5, 0.5, [{"t": str(i + 1), "sz": 16, "b": True, "c": "FFFFFF", "al": "c", "sa": 0}], fill=renk, geo="ellipse", anchor="ctr", ins=(0, 0, 0, 0))
            s.kutu(ysol + 0.8, y, gen_w - 0.95, rh, [{"t": kisalt(t, 260), "sz": z, "c": "222222", "sa": 0}], anchor="ctr", ins=(0.05, 0.03, 0.1, 0.03))
    madde_slayt("Ana öneriler", _px_satirlar(d.get("oneriler"), yt_), _PX_TEAL)
    pl = _px_satirlar(d.get("plan90"), yt_, True)
    if pl:
        eş = [re.match(r"^(.{1,28}?):\s*(.+)$", x) for x in pl]
        if all(eş) and 2 <= len(pl) <= 5:
            s = sayfa("Yol haritası"); n = len(pl); w = (gen_w - 0.2 * (n - 1)) / n
            rk_ = [_PX_TEAL, "2A8AA8", "3C6E9C", _PX_NAVY, "4A5A66"]
            for i, m in enumerate(eş):
                x = ysol + i * (w + 0.2)
                s.kutu(x, 1.45, w, 0.7, [{"t": m.group(1), "sz": 16, "b": True, "c": "FFFFFF", "al": "c", "sa": 0}], fill=rk_[i % 5], geo="roundRect", rad=12000, anchor="ctr")
                it = _px_bol(m.group(2)); z = 16 if sum(len(t) for t in it) < 170 else 14 if sum(len(t) for t in it) < 260 else 12
                s.kutu(x, 2.25, w, 4.6, [{"t": t, "sz": z, "c": "222222", "bu": True, "sa": 7} for t in it[:9]], fill=_PX_KART, line=_PX_CIZGI, geo="roundRect", rad=3000, ins=(0.18, 0.18, 0.15, 0.1))
            def _ay(e):
                v = [float(x) for x in re.findall(r"\d+", e)]
                if not v: return None
                ay_ = "ay" in e.lower() and "gün" not in e.lower()
                bs_, bt_ = (v[0], v[1]) if len(v) > 1 else (0.0, v[0])
                return (bs_, bt_) if ay_ else (bs_ / 30.0, bt_ / 30.0)
            rg_ = [_ay(m.group(1)) for m in eş]
            if all(rg_):
                s = sayfa("Yol haritası: zaman çizelgesi", "Faaliyetler, planlanan başlangıç ve bitiş aralıklarına göre gösterilir")
                satirlar_ = []
                for i, m in enumerate(eş):
                    for t_ in _px_bol(m.group(2))[:4]: satirlar_.append((t_, i))
                satirlar_ = satirlar_[:14]; mxay = max(12.0, max(x[1] for x in rg_)); mxay = 12.0 if mxay <= 12 else float(int(mxay) + 1)
                lw_ = 4.4; x0 = ysol + lw_ + 0.2; tw2 = gen_w - lw_ - 0.2; rh2 = min(0.38, 4.55 / max(1, len(satirlar_))); y0 = 1.95
                for tk in range(0, int(mxay) + 1, 3):
                    xx = x0 + tw2 * tk / mxay
                    s.kutu(xx - 0.4, 1.45, 0.8, 0.35, [{"t": "Başlangıç" if tk == 0 else f"{tk}. ay", "sz": 10, "b": True, "c": _PX_GRI, "al": "c", "sa": 0}], ins=(0, 0, 0, 0), anchor="ctr")
                    s.kutu(xx - 0.005, y0 - 0.05, 0.01, rh2 * len(satirlar_) + 0.1, fill="D5DCE1")
                for ri, (t_, pi_) in enumerate(satirlar_):
                    yy = y0 + ri * rh2
                    if ri % 2 == 0: s.kutu(ysol, yy, gen_w, rh2, fill="F4F7F9")
                    s.kutu(ysol, yy, lw_, rh2, [{"t": kisalt(t_, 62), "sz": 11, "c": "222222", "sa": 0}], anchor="ctr", ins=(0.08, 0, 0.05, 0))
                    bs_, bt_ = rg_[pi_]
                    s.kutu(x0 + tw2 * bs_ / mxay, yy + rh2 * 0.17, max(0.15, tw2 * (bt_ - bs_) / mxay), rh2 * 0.66, fill=rk_[pi_ % 5], geo="roundRect", rad=30000)
                for i, m in enumerate(eş):
                    lx = ysol + i * 2.9
                    s.kutu(lx, 6.75, 0.2, 0.2, fill=rk_[i % 5], geo="roundRect", rad=30000)
                    s.kutu(lx + 0.28, 6.7, 2.5, 0.3, [{"t": m.group(1), "sz": 10, "c": _PX_GRI, "sa": 0}], anchor="ctr", ins=(0, 0, 0, 0))
        else: madde_slayt("İlk 90 gün planı", pl, _PX_TEAL)
    madde_slayt("Yönetimden beklenen kararlar", _px_satirlar(d.get("kararlar"), yt_), "C4621A")

    # konuşmacı notları
    ad_ = lv[0].split(" (")[0]
    NOT = {
        "Kapak": f"Açılış: Bu çalışma {firma} için {T_['ad']} kapsamındaki durum tespitidir. Amaç suçlamak değil, riskleri ve öncelikleri ortak görmektir. Sunum yaklaşık 20 dakika sürer, karar maddeleri sonda.",
        "Yönetim için tek sayfa": f"Süre çok kısıtlıysa yalnız bu slayt anlatılabilir. Genel skor {gen} / 100, seviye {ad_}. {gk} kritik kontrolde açık var. Sağdaki kararlar toplantıda netleşmezse aksiyonlar başlayamaz.",
        "Genel sonuç": f"Skor, {len(GRP)} başlığın ağırlıklı ortalamasıdır (kritik sorular daha ağır sayılır). Kritik açık, 'kritik' işaretli bir kontrolde durumun en düşük düzeylerde (puan eşiği altında) kalması demektir. Doğrulanan oran (%{dp}), cevabın belge, ekran veya teknik kanıtla desteklendiği oranı gösterir; kalanı beyana dayanır.",
        "Başlık skorları ve cevap dağılımı": "Başlıkları birbiriyle kıyaslayın; hedef 80'dir. Halka grafik, soruların hangi durumda olduğunu gösterir: en düşük puanlı (kırmızı ve turuncu) dilimler ilk aksiyonların kaynağıdır.",
        "Konu ısı haritası": f"Kırmızı konular ({nk_[0]} adet) ilk 90 günde ele alınmalı. ▲ işareti o konuda kritik açık olduğunu gösterir. Kutudaki sayı, konunun 100 üzerinden skorudur.",
        "Olgunluk profili": "Mavi çizgi mevcut durumu, yeşil kesikli çizgi hedefi (80) gösterir. Hedefe uzak kollar öncelikli konulardır. Hedef, kurumun kendi kararıyla değiştirilebilir.",
        "En önemli 5 risk": "Risk, etki ile olasılığın çarpımıdır (1–9). Her kartta mevcut durum ve önerilen aksiyon yer alır. Bu beş madde kapanmadan skor anlamlı artmaz.",
        "Güçlü ve zayıf alanlar": "Güçlü alanlar korunmalı ve örnek alınmalı; zayıf alanlar kaynak ayrılması gereken yerlerdir.",
        "Standart uyum görünümü": "Bu görünüm NIST CSF ve COBIT'e göre bilgi amaçlıdır; sertifikasyon veya resmi uyum beyanı değildir. Eşlemeler denetçi tarafından gözden geçirilmelidir.",
        "Aksiyon paketleri": f"{len(bl)} aksiyon, benzer konular birlikte yürütülebilsin diye paketlenmiştir. Sorumlu ve tarihler toplantıda atanacaktır; süreler önceliğe göre öneridir.",
        "Ana öneriler": "Öneriler önem sırasına göredir. Her biri aksiyon planındaki paketlere bağlıdır.",
        "Yol haritası": "Dönemler birbirini izler; önce hızlı ve ucuz kazanımlar, sonra yatırım gerektirenler gelir.",
        "Yol haritası: zaman çizelgesi": "Çubuklar her faaliyetin planlanan dönemini gösterir. Kaynak ve bütçe onayı gecikirse sonraki dönemler kayar.",
        "Yönetimden beklenen kararlar": "Her karar için sorumlu ve tarih toplantıda netleşmeli. Karar çıkmayan konuda aksiyon planı ilerlemez; bunu açıkça belirtin.",
    }
    for sl_ in S: sl_.notlar = NOT.get(sl_.baslik, "")

    # paketle
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
          '<Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
          '<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/><Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>'
          '<Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          + "".join(f'<Override PartName="/ppt/slides/slide{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>' for i in range(len(S)))
          + "".join(f'<Override PartName="/ppt/charts/chart{j + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/>' for j in range(sum(len(x.ch) for x in S)))
          + '<Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/><Override PartName="/ppt/theme/theme2.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>'
          + "".join(f'<Override PartName="/ppt/notesSlides/notesSlide{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>' for i, x in enumerate(S) if x.notlar) + '</Types>')
    rel = lambda i, t, tg: f'<Relationship Id="{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{t}" Target="{tg}"/>'
    R = lambda body: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + body + "</Relationships>"
    pres = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation {_PX_NS}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:notesMasterIdLst><p:notesMasterId r:id="rIdNM"/></p:notesMasterIdLst><p:sldIdLst>'
            + "".join(f'<p:sldId id="{256 + i}" r:id="rId{i + 3}"/>' for i in range(len(S))) + '</p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>')
    tema = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="BT Denetim"><a:themeElements><a:clrScheme name="BT"><a:dk1><a:srgbClr val="222222"/></a:dk1><a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>'
            f'<a:dk2><a:srgbClr val="{_PX_NAVY}"/></a:dk2><a:lt2><a:srgbClr val="{_PX_KART}"/></a:lt2><a:accent1><a:srgbClr val="{_PX_TEAL}"/></a:accent1><a:accent2><a:srgbClr val="E8893A"/></a:accent2><a:accent3><a:srgbClr val="2FBF71"/></a:accent3><a:accent4><a:srgbClr val="E0BD3A"/></a:accent4>'
            '<a:accent5><a:srgbClr val="E5484D"/></a:accent5><a:accent6><a:srgbClr val="7D8B96"/></a:accent6><a:hlink><a:srgbClr val="1F6F8B"/></a:hlink><a:folHlink><a:srgbClr val="5B6B76"/></a:folHlink></a:clrScheme>'
            '<a:fontScheme name="BT"><a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont><a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont></a:fontScheme>'
            '<a:fmtScheme name="BT"><a:fillStyleLst>' + '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>' * 3 + '</a:fillStyleLst><a:lnStyleLst>' + '<a:ln w="6350"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln>' * 3
            + '</a:lnStyleLst><a:effectStyleLst>' + '<a:effectStyle><a:effectLst/></a:effectStyle>' * 3 + '</a:effectStyleLst><a:bgFillStyleLst>' + '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>' * 3 + '</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>')
    grp = '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
    master = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sldMaster {_PX_NS}><p:cSld><p:bg><p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef></p:bg><p:spTree>{grp}</p:spTree></p:cSld>'
              '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
              '<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst><p:txStyles><p:titleStyle><a:lvl1pPr><a:defRPr sz="2800"/></a:lvl1pPr></p:titleStyle><p:bodyStyle><a:lvl1pPr><a:defRPr sz="1800"/></a:lvl1pPr></p:bodyStyle><p:otherStyle><a:lvl1pPr><a:defRPr sz="1800"/></a:lvl1pPr></p:otherStyle></p:txStyles></p:sldMaster>')
    layout = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sldLayout {_PX_NS} type="blank" preserve="1"><p:cSld name="Boş"><p:spTree>{grp}</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>'
    simdi = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    core = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<dc:title>{xe(T_["ad"] + " - " + firma)}</dc:title><dc:creator>{xe(d.get("denetimSirketi") or "BT Denetim Paneli")}</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">{simdi}</dcterms:created></cp:coreProperties>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", R(rel("rId1", "officeDocument", "ppt/presentation.xml") + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'))
        z.writestr("docProps/core.xml", core)
        z.writestr("ppt/presentation.xml", pres)
        z.writestr("ppt/_rels/presentation.xml.rels", R(rel("rId1", "slideMaster", "slideMasters/slideMaster1.xml") + rel("rId2", "theme", "theme/theme1.xml") + rel("rIdNM", "notesMaster", "notesMasters/notesMaster1.xml") + "".join(rel(f"rId{i + 3}", "slide", f"slides/slide{i + 1}.xml") for i in range(len(S)))))
        z.writestr("ppt/theme/theme1.xml", tema); z.writestr("ppt/theme/theme2.xml", tema)
        kilit = ' noRot="1" noChangeAspect="1"'  # f-string içinde ters bölü Python 3.12 öncesinde geçersiz
        nm_sp = lambda i, ad, ph, xf, ek="": (f'<p:sp><p:nvSpPr><p:cNvPr id="{i}" name="{ad}"/><p:cNvSpPr><a:spLocks noGrp="1"{kilit if "sldImg" in ph else ""}/></p:cNvSpPr><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr>{xf}</p:spPr>{ek}</p:sp>')
        xf_img = '<a:xfrm><a:off x="685800" y="1143000"/><a:ext cx="5486400" cy="3086100"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        xf_body = '<a:xfrm><a:off x="685800" y="4400550"/><a:ext cx="5486400" cy="3600450"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        nmast = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:notesMaster {_PX_NS}><p:cSld><p:bg><p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef></p:bg><p:spTree>{grp}'
                 + nm_sp(2, "Slayt Resmi", '<p:ph type="sldImg" idx="2"/>', xf_img + '<a:noFill/><a:ln w="12700"><a:solidFill><a:srgbClr val="888888"/></a:solidFill></a:ln>')
                 + nm_sp(3, "Notlar", '<p:ph type="body" sz="quarter" idx="3"/>', xf_body, '<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:endParaRPr lang="tr-TR"/></a:p></p:txBody>')
                 + '</p:spTree></p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
                 '<p:notesStyle><a:lvl1pPr marL="0" algn="l"><a:defRPr sz="1200"><a:solidFill><a:schemeClr val="tx1"/></a:solidFill></a:defRPr></a:lvl1pPr></p:notesStyle></p:notesMaster>')
        z.writestr("ppt/notesMasters/notesMaster1.xml", nmast)
        z.writestr("ppt/notesMasters/_rels/notesMaster1.xml.rels", R(rel("rId1", "theme", "../theme/theme2.xml")))
        z.writestr("ppt/slideMasters/slideMaster1.xml", master)
        z.writestr("ppt/slideMasters/_rels/slideMaster1.xml.rels", R(rel("rId1", "slideLayout", "../slideLayouts/slideLayout1.xml") + rel("rId2", "theme", "../theme/theme1.xml")))
        z.writestr("ppt/slideLayouts/slideLayout1.xml", layout)
        z.writestr("ppt/slideLayouts/_rels/slideLayout1.xml.rels", R(rel("rId1", "slideMaster", "../slideMasters/slideMaster1.xml")))
        gc = 0
        for i, sl in enumerate(S):
            z.writestr(f"ppt/slides/slide{i + 1}.xml", sl.xml()); cr = ""
            for j, cx_ in enumerate(sl.ch):
                gc += 1; z.writestr(f"ppt/charts/chart{gc}.xml", cx_); cr += rel(f"rIdC{j + 1}", "chart", f"../charts/chart{gc}.xml")
            if sl.notlar:
                ns_ = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:notes {_PX_NS}><p:cSld><p:spTree>{grp}'
                       + nm_sp(2, "Slayt Resmi", '<p:ph type="sldImg" idx="2"/>', "")
                       + nm_sp(3, "Notlar", '<p:ph type="body" idx="3"/>', "", f'<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="tr-TR" dirty="0"/><a:t>{xe(sl.notlar)}</a:t></a:r></a:p></p:txBody>')
                       + '</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:notes>')
                z.writestr(f"ppt/notesSlides/notesSlide{i + 1}.xml", ns_)
                z.writestr(f"ppt/notesSlides/_rels/notesSlide{i + 1}.xml.rels", R(rel("rId1", "notesMaster", "../notesMasters/notesMaster1.xml") + rel("rId2", "slide", f"../slides/slide{i + 1}.xml")))
                cr += rel("rIdNS", "notesSlide", f"../notesSlides/notesSlide{i + 1}.xml")
            z.writestr(f"ppt/slides/_rels/slide{i + 1}.xml.rels", R(rel("rId1", "slideLayout", "../slideLayouts/slideLayout1.xml") + (rel("rIdLogo", "image", "../media/logo." + medya[1]) if (i == 0 and medya) else "") + cr))
        if medya: z.writestr("ppt/media/logo." + medya[1], medya[0])
    return buf.getvalue()


def yedek_bytes():
    fd, yol = tempfile.mkstemp(suffix=".db"); os.close(fd)
    try:
        k = sqlite3.connect(DB); h = sqlite3.connect(yol); k.backup(h); h.close(); k.close()
        with open(yol, "rb") as f: return f.read()
    finally:
        os.remove(yol)

def yedek_kopya_klasoru(): return arg("--yedek-kopya") or os.environ.get("BT_YEDEK_KOPYA")


def otomatik_yedek():
    kl = os.path.join(os.path.dirname(DB), "yedekler"); os.makedirs(kl, exist_ok=True)
    while True:
        try:
            ad = os.path.join(kl, "bt_denetim_" + datetime.date.today().strftime("%Y%m%d") + ".db")
            if not os.path.exists(ad):
                with open(ad, "wb") as f: f.write(yedek_bytes())
            for f in sorted(os.listdir(kl))[:-14]: os.remove(os.path.join(kl, f))
        except Exception as e:
            print("Yedek hatası:", e)
        kk = yedek_kopya_klasoru()
        if kk:
            try:
                os.makedirs(kk, exist_ok=True)
                for f in sorted(os.listdir(kl)):
                    hedef = os.path.join(kk, f)
                    if not os.path.exists(hedef): shutil.copyfile(os.path.join(kl, f), hedef + ".tmp"); os.replace(hedef + ".tmp", hedef); log(f"Yedek kopyalandı: {hedef}")
                for f in sorted(x for x in os.listdir(kk) if x.startswith("bt_denetim_") and x.endswith(".db"))[:-14]: os.remove(os.path.join(kk, f))
            except Exception as e:
                log(f"Yedek kopyası alınamadı ({kk}): {e}")
        time.sleep(6 * 3600)

def _hucre(r, c, v, st=0):
    ref = chr(65 + c) + str(r); a = f' s="{int(st)}"' if st else ""
    if isinstance(v, (int, float)) and not isinstance(v, bool): return f'<c r="{ref}"{a}><v>{v}</v></c>'
    return f'<c r="{ref}"{a} t="inlineStr"><is><t xml:space="preserve">{xe(str(v if v is not None else ""))}</t></is></c>'

def _sayfa(rows, w, opt=None):
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{x}" customWidth="1"/>' for i, x in enumerate(w))
    dvx = (f'<dataValidations count="{len(opt["dv"])}">' + "".join(f'<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="{a_}"><formula1>{xe(f_)}</formula1></dataValidation>' for a_, f_ in opt["dv"]) + '</dataValidations>') if opt and opt.get("dv") else ""
    sd = "".join(f'<row r="{i + 1}">' + "".join(_hucre(i + 1, j, v, ((2 if opt and j in opt.get("h2", ()) else 1) if i == 0 else 0)) for j, v in enumerate(r)) + "</row>" for i, r in enumerate(rows))
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0">'
            f'<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>{cols}</cols><sheetData>{sd}</sheetData>{dvx}</worksheet>')

# ---------------------------------------------------------------- Aksiyon takip (Excel dışa/içe aktarma, önizleme, uygulama, geri alma)
AK_DURUM = ["Planlandı", "Devam ediyor", "Tamamlandı", "Ertelendi", "İptal"]
AK_ALANAD = {"paket": "Paket", "sorumlu": "Sorumlu", "hedef": "Termin", "durum": "Durum", "tamam": "Tamamlanma %", "tamTarih": "Tamamlanma tarihi",
             "yapilan": "Yapılan iş / not", "kanitAk": "Kanıt / doküman", "hedefCevap": "Tamamlanınca cevap", "uyg": "Cevaba işlendi"}
AK_BASLIK = ["Aksiyon No", "Soru No", "Başlık", "Konu", "Kontrol (soru)", "Mevcut cevap", "Bulgu / risk", "Önerilen aksiyon", "Öncelik",
             "Paket", "Sorumlu", "Termin (YYYY-AA-GG)", "Durum", "Tamamlanma % (0-100)", "Tamamlanma tarihi (YYYY-AA-GG)", "Yapılan iş / not", "Kanıt / doküman", "Tamamlanınca cevap (hedef)"]
AK_YONERGE = [
 "AKSİYON TAKİP DOSYASI: Bu dosya uygulamadan alınmıştır. Turkuaz başlıklı sütunlar (J-R) doldurulabilir; gri başlıklı sütunlar bilgi amaçlıdır, değiştirseniz de içe aktarmada dikkate alınmaz.",
 "Aksiyon No sütunu satırı tanıttığı için değiştirmeyin ve satır silip yeniden eklemeyin. Yeni aksiyonu uygulamadan ekleyin.",
 "Sorumlu: 'Listeler' sayfasındaki kişilerden seçebilir veya serbest yazabilirsiniz. Termin ve tamamlanma tarihi: 2026-12-31 veya 31.12.2026 biçiminde yazın (Excel tarihi de kabul edilir).",
 "Durum: Planlandı, Devam ediyor, Tamamlandı, Ertelendi, İptal. Durum 'Tamamlandı' olursa ve tamamlanma % boşsa 100, tamamlanma tarihi boşsa içe aktarma günü yazılır.",
 "Tamamlanınca cevap (hedef): Aksiyon 'Tamamlandı' olduğunda ilgili sorunun cevabı bu değere çekilir. Dosya, her satıra ölçeğin en yüksek cevabını öneri olarak yazar; gerçekte ulaşılan düzeyi seçin. Kısmen çözüldüyse daha düşük bir cevap seçin.",
 "Mevcut cevap hedef cevaptan daha iyi veya eşitse cevap değiştirilmez; cevaplar yalnızca iyileştirme yönünde değişir.",
 "İçe aktarma: Uygulamada Aksiyon takip ekranından dosyayı seçin. Önce bir ÖNİZLEME gösterilir (hangi aksiyonlar ve hangi soru cevapları değişecek, skor ne olacak); siz onaylamadan hiçbir şey kaydedilmez.",
 "Onaydan sonra Geri al ile aynı ekrandan son içe aktarma geri alınabilir (cevaplar ve aksiyonlar önceki haline döner). Dosyada hata varsa hiçbir şey uygulanmaz ve hatalı satırlar bildirilir."]

def ak_tarih(v):
    v = str(v or "").strip()
    if not v: return ""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v): s = v
    elif re.fullmatch(r"\d{1,2}[./]\d{1,2}[./]\d{4}", v):
        g, a, y = re.split(r"[./]", v); s = f"{y}-{int(a):02d}-{int(g):02d}"
    elif re.fullmatch(r"\d+(\.\d+)?", v) and 20000 < float(v) < 80000: s = (datetime.date(1899, 12, 30) + datetime.timedelta(days=int(float(v)))).isoformat()
    else: raise ValueError(f"Tarih anlaşılamadı: '{v}' (2026-12-31 biçiminde yazın)")
    try: datetime.date.fromisoformat(s)
    except ValueError: raise ValueError(f"Geçersiz tarih: '{v}'")
    return s

def ak_en_iyi(ol):
    p = [o for o in ol if o.get("puan") is not None]
    return max(p, key=lambda o: o["puan"])["ad"] if p else ""

def ak_kisi_listesi():
    return [r["tam_ad"] for r in calistir("SELECT tam_ad FROM kullanici WHERE aktif=1 ORDER BY tam_ad")[0] if r["tam_ad"]]

def ak_skor(d, sorular):
    s, GRP, vag = baglam(d, sorular); olcek_ayarla(olcek_al(d)); c = d.get("c", {}) or {}; ag = d.get("agirlik", {}) or {}
    pr = {g: hesap(c, [q for q in s if q["kod"][0] == g]) for g in GRP}
    tw = sum(float(ag.get(g, vag[g])) for g in GRP if pr[g][0] is not None)
    gen = int(sum(pr[g][0] * float(ag.get(g, vag[g])) for g in GRP if pr[g][0] is not None) / tw + .5) if tw else None
    return gen, {g: pr[g][0] for g in GRP}, sum(x[2] for x in pr.values())

def aksiyon_excel(d, sorular):
    ol = olcek_al(d); hedef0 = ak_en_iyi(ol); qm = {str(q["id"]): q for q in sorular}; c = d.get("c", {}) or {}
    bas = {b["kod"]: b["ad"] for b in gruplar(int(d.get("tur", 1)))}
    if any(not b.get("aid") for b in d.get("bulgu", [])): raise ValueError("Aksiyonlara numara verilmemiş. Önce Aksiyon takip ekranını açın, sonra dosyayı alın.")
    rows = [AK_BASLIK]
    for b in d.get("bulgu", []):
        q = qm.get(str(b.get("q"))); a = c.get(str(b.get("q")), {}) if q else {}
        rows.append([b["aid"], b.get("soruNo") or (q["kod"] if q else ""), bas.get(q["kod"][0], "") if q else "", (q["konu"] if q else b.get("konu", "")), q["metin"] if q else "", a.get("cevap", ""),
                     b.get("metin", ""), b.get("oneri", ""), b.get("oncelik", ""), b.get("paket", ""), b.get("sorumlu", ""), b.get("hedef", ""), b.get("durum", "Planlandı"),
                     b.get("tamam", "") if b.get("tamam") not in (None, "") else "", b.get("tamTarih", ""), b.get("yapilan", ""), b.get("kanitAk", ""),
                     (b.get("hedefCevap") or hedef0) if q else ""])
    kisiler = sorted(set(ak_kisi_listesi()) | {b.get("sorumlu") for b in d.get("bulgu", []) if b.get("sorumlu")})
    cevaplar = [o["ad"] for o in ol if o.get("puan") is not None]
    L = max(len(AK_DURUM), len(cevaplar), len(kisiler), 1)
    lst = [["Durum", "Cevap (hedef)", "Kişiler"]] + [[AK_DURUM[i] if i < len(AK_DURUM) else "", cevaplar[i] if i < len(cevaplar) else "", kisiler[i] if i < len(kisiler) else ""] for i in range(L)]
    son = max(len(rows) + 100, 300)
    dv = [(f"M2:M{son}", f"Listeler!$A$2:$A${1 + len(AK_DURUM)}"), (f"R2:R{son}", f"Listeler!$B$2:$B${1 + max(len(cevaplar), 1)}")]
    if kisiler: dv.append((f"K2:K{son}", f"Listeler!$C$2:$C${1 + len(kisiler)}"))
    return xlsx_yaz([("Aksiyonlar", rows, [11, 8, 22, 26, 44, 16, 40, 40, 10, 24, 18, 14, 14, 12, 14, 36, 28, 20], {"h2": set(range(9, 18)), "dv": dv}),
                     ("Listeler", lst, [18, 24, 28]), ("Yönerge", [["Yönerge"]] + [[x] for x in AK_YONERGE], [140])])

def ak_oku(b):
    if len(b) > 5 * 2**20: raise ValueError("Dosya en fazla 5 MB olabilir.")
    try: s = xlsx_oku(b)
    except (zipfile.BadZipFile, KeyError, ET.ParseError): raise ValueError("Dosya geçerli bir Excel (.xlsx) dosyası değil.")
    r = s.get("Aksiyonlar")
    if not r or len(r) < 2: raise ValueError("'Aksiyonlar' sayfası bulunamadı veya boş. Uygulamadan aldığınız dosyayı kullanın.")
    idx = _sutunlar(r[0], ["aksiyon no", "paket", "sorumlu", "termin", "durum", "tamamlanma %", "tamamlanma tarihi", "yapilan", "kanit", "tamamlaninca"])
    if "aksiyon no" not in idx or "durum" not in idx: raise ValueError("Başlık satırı tanınmadı (Aksiyon No ve Durum sütunları gerekli). Uygulamadan aldığınız dosyayı kullanın.")
    out = []
    for n, row in enumerate(r[1:], start=2):
        g = lambda k: (row[idx[k]] if k in idx and idx[k] < len(row) else "").strip()
        if not g("aksiyon no") and not any(row): continue
        out.append({"satir": n, "aid": g("aksiyon no"), "paket": g("paket"), "sorumlu": g("sorumlu"), "hedef": g("termin"), "durum": g("durum"), "tamam": g("tamamlanma %"),
                    "tamTarih": g("tamamlanma tarihi"), "yapilan": g("yapilan"), "kanitAk": g("kanit"), "hedefCevap": g("tamamlaninca"), "var": set(idx)})
    if len(out) > 5000: raise ValueError("Dosyada çok fazla satır var.")
    return out

def ak_hesapla(d, sorular, satirlar):
    """d kayıtlı denetim. (yeni_d, rapor) döner; d değiştirilmez. Hata varsa rapor['hatalar'] dolu olur ve yeni_d uygulanmamalıdır."""
    yeni = json.loads(json.dumps(d)); ol = olcek_al(d); PUm = {o["ad"]: o["puan"] for o in ol if o.get("puan") is not None}; adlar = {_n(o["ad"]): o["ad"] for o in ol}
    qm = {str(q["id"]): q for q in sorular if int(q.get("tur", 1)) == int(d.get("tur", 1))}; c = yeni.setdefault("c", {})
    hata, uyari, akdeg, cevdeg, gor = [], [], [], [], set()
    rapor = {"hatalar": hata, "uyarilar": uyari, "degisimler": [], "cevaplar": [], "skor": {}, "toplamSatir": len(satirlar), "degisenAksiyon": 0}
    if d.get("durum") == "Onaylı": hata.append({"satir": 0, "aid": "", "mesaj": "Onaylı denetimde değişiklik yapılamaz. Önce rapor durumunu değiştirin."}); return yeni, rapor
    ba = {b.get("aid"): b for b in yeni.get("bulgu", []) if b.get("aid")}; bugun = datetime.date.today().isoformat()
    skor_once = ak_skor(d, sorular)
    for s in satirlar:
        aid = s["aid"]; E = lambda m: hata.append({"satir": s["satir"], "aid": aid, "mesaj": m})
        if not aid or aid not in ba: uyari.append(f"Satır {s['satir']}: '{aid or 'boş'}' numaralı aksiyon bu denetimde yok, atlandı."); continue
        if aid in gor: E("Aynı Aksiyon No dosyada birden fazla satırda."); continue
        gor.add(aid); b = ba[aid]; v = {}
        try:
            dr = _n(s["durum"])
            if s["durum"]:
                m_ = next((x for x in AK_DURUM if _n(x) == dr), None)
                if not m_: raise ValueError(f"Durum geçersiz: '{s['durum']}' (Planlandı, Devam ediyor, Tamamlandı, Ertelendi, İptal)")
                v["durum"] = m_
            if "termin" in s["var"]: v["hedef"] = ak_tarih(s["hedef"])
            if "tamamlanma tarihi" in s["var"]: v["tamTarih"] = ak_tarih(s["tamTarih"])
            if "tamamlanma %" in s["var"]:
                t = s["tamam"].replace("%", "").replace(",", ".").strip()
                if t == "": v["tamam"] = ""
                else:
                    try: f = float(t)
                    except ValueError: raise ValueError(f"Tamamlanma % sayı olmalı: '{s['tamam']}'")
                    if 0 < f < 1 and "." in t: f *= 100
                    if not 0 <= f <= 100: raise ValueError("Tamamlanma % 0 ile 100 arasında olmalı.")
                    v["tamam"] = int(round(f))
            for k, kk in (("paket", "paket"), ("sorumlu", "sorumlu"), ("yapilan", "yapilan"), ("kanitAk", "kanit")):
                if kk in s["var"] or k in s["var"]: v[k] = s[k][:900]
            if "tamamlaninca" in s["var"]:
                if s["hedefCevap"]:
                    h_ = adlar.get(_n(s["hedefCevap"]))
                    if not h_: raise ValueError(f"Hedef cevap ölçekte yok: '{s['hedefCevap']}'")
                    v["hedefCevap"] = h_
                else: v["hedefCevap"] = ""
        except ValueError as e: E(str(e)); continue
        if v.get("durum") == "Tamamlandı":
            if b.get("durum") != "Tamamlandı" or v.get("tamam", b.get("tamam", "")) in ("", None): v["tamam"] = 100
            if not v.get("tamTarih", b.get("tamTarih", "")): v["tamTarih"] = bugun
        eski_durum = b.get("durum"); hedef0 = ak_en_iyi(ol)
        for k, nv in v.items():
            ov = b.get(k, "")
            if (ov if ov is not None else "") == nv: continue
            if k == "hedefCevap" and not ov and (nv == hedef0 and v.get("durum", eski_durum) != "Tamamlandı"): continue
            akdeg.append({"aid": aid, "alan": k, "eski": ov if ov is not None else "", "yeni": nv}); b[k] = nv
        if b.get("uyg") and b.get("durum") != "Tamamlandı" and eski_durum == "Tamamlandı":
            uyari.append(f"{aid}: Bu aksiyonun sonucu daha önce soru cevabına işlenmişti; durum değiştiği için cevap kendiliğinden geri alınmaz (gerekirse son içe aktarmayı Geri al ile geri alın).")
        if b.get("durum") == "Tamamlandı" and b.get("q") is not None and (b.get("hedefCevap") or hedef0):
            qid = str(b["q"]); q = qm.get(qid)
            if not q: uyari.append(f"{aid}: İlgili soru bu denetim türünde bulunamadı, cevap değiştirilmedi."); continue
            a = c.setdefault(qid, {}); cur = a.get("cevap", ""); hc = b.get("hedefCevap") or hedef0
            if cur == hc:
                if b.get("uyg") != hc: akdeg.append({"aid": aid, "alan": "uyg", "eski": b.get("uyg", ""), "yeni": hc}); b["uyg"] = hc
                continue
            if cur in PUm and PUm[cur] >= PUm[hc]:
                uyari.append(f"{aid} / {q['kod']}: Mevcut cevap ({cur}) hedeften ({hc}) iyi veya eşit; cevap değiştirilmedi."); continue
            once = {k: a.get(k, "") for k in ("cevap", "aciklama", "kanit")}
            not_ = f"[{aid} tamamlandı {b.get('tamTarih') or bugun}]" + (f" {b['yapilan']}" if b.get("yapilan") else "")
            a["cevap"] = hc; a["aciklama"] = ((a.get("aciklama", "") + "\n") if a.get("aciklama") else "") + not_
            if b.get("kanitAk") and b["kanitAk"] not in (a.get("kanit") or ""): a["kanit"] = ((a.get("kanit", "") + "; ") if a.get("kanit") else "") + b["kanitAk"]
            sonra = {k: a.get(k, "") for k in ("cevap", "aciklama", "kanit")}
            cevdeg.append({"q": b["q"], "kod": q["kod"], "konu": q["konu"], "aid": aid, "eski": once, "yeni": sonra})
            akdeg.append({"aid": aid, "alan": "uyg", "eski": b.get("uyg", ""), "yeni": hc}); b["uyg"] = hc
    skor_sonra = ak_skor(yeni, sorular)
    rapor["degisimler"] = [{"aid": x["aid"], "soru": (ba[x["aid"]].get("soruNo") or ""), "alan": AK_ALANAD.get(x["alan"], x["alan"]), "eski": x["eski"], "yeni": x["yeni"]} for x in akdeg if x["alan"] != "uyg"]
    rapor["degisenAksiyon"] = len({x["aid"] for x in akdeg})
    rapor["cevaplar"] = [{"kod": x["kod"], "konu": x["konu"], "aid": x["aid"], "eski": x["eski"]["cevap"], "yeni": x["yeni"]["cevap"], "pe": PUm.get(x["eski"]["cevap"]), "py": PUm.get(x["yeni"]["cevap"])} for x in cevdeg]
    rapor["skor"] = {"once": skor_once[0], "sonra": skor_sonra[0], "kritikOnce": skor_once[2], "kritikSonra": skor_sonra[2],
                     "baslik": {g: [skor_once[1].get(g), skor_sonra[1].get(g)] for g in skor_once[1]}}
    rapor["_akdeg"] = akdeg; rapor["_cevdeg"] = cevdeg
    return yeni, rapor

def ak_denetim_oku(kimlik):
    r = calistir("SELECT veri, surum FROM denetim WHERE id=?", (kimlik,))[0]
    if not r: raise ValueError("Denetim bulunamadı.")
    return json.loads(r[0]["veri"]), r[0]["surum"]

def ak_tum_sorular(): return [dict(v, id=i) for i, v in tum_sorular()]

def ak_onizle(d_, u):
    d, _ = ak_denetim_oku(int(d_["denetim"])); sat = ak_oku(base64.b64decode(d_["dosya"]))
    _, rp = ak_hesapla(d, ak_tum_sorular(), sat); rp.pop("_akdeg"); rp.pop("_cevdeg"); return rp

def _ak_kaydet(kimlik, yeni, surum, u):
    yeni["guncelleyen"] = u["tam_ad"] if u else ""
    n = calistir("UPDATE denetim SET veri=?,surum=surum+1,guncelleme=datetime('now','localtime') WHERE id=? AND surum=?", (json.dumps(yeni), kimlik, surum))[2]
    return n

def ak_uygula(d_, u):
    kimlik = int(d_["denetim"]); d, sv = ak_denetim_oku(kimlik)
    if int(d_.get("surum", -1)) != sv: return {"cakisma": True}
    sat = ak_oku(base64.b64decode(d_["dosya"])); yeni, rp = ak_hesapla(d, ak_tum_sorular(), sat)
    if rp["hatalar"]: raise ValueError("Dosyada hata var, hiçbir şey uygulanmadı.")
    akdeg, cevdeg = rp.pop("_akdeg"), rp.pop("_cevdeg")
    if not akdeg: raise ValueError("Dosyada uygulanacak değişiklik yok.")
    gec = yeni.setdefault("aksGecmis", []); bid = max([x.get("bid", 0) for x in gec] + [0]) + 1
    gec.append({"bid": bid, "zaman": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "kullanici": u["tam_ad"] if u else "", "dosya": str(d_.get("ad", ""))[:120], "durum": "Uygulandı",
                "akDeg": akdeg, "cevapDeg": cevdeg, "skorOnce": rp["skor"]["once"], "skorSonra": rp["skor"]["sonra"], "nAk": rp["degisenAksiyon"], "nCevap": len(cevdeg)})
    if not _ak_kaydet(kimlik, yeni, sv, u): return {"cakisma": True}
    ayr = ["Aksiyon takip dosyası uygulandı (parti %d): %d aksiyon, %d soru cevabı değişti, skor %s → %s" % (bid, rp["degisenAksiyon"], len(cevdeg), rp["skor"]["once"], rp["skor"]["sonra"])]
    ayr += [f"{x['kod']} · Durum: “{x['eski']}” → “{x['yeni']}” ({x['aid']})" for x in rp["cevaplar"][:25]]
    iz_yaz(u, kimlik, "Aksiyon içe aktarma", {"ak": ayr, "dosya": str(d_.get("ad", ""))[:120]})
    return {"surum": sv + 1, "rapor": rp, "bid": bid}

def ak_geri(d_, u):
    kimlik = int(d_["denetim"]); d, sv = ak_denetim_oku(kimlik)
    if int(d_.get("surum", -1)) != sv: return {"cakisma": True}
    if d.get("durum") == "Onaylı": raise ValueError("Onaylı denetimde geri alma yapılamaz. Önce rapor durumunu değiştirin.")
    gec = d.get("aksGecmis", []); acik = [x for x in gec if x.get("durum") == "Uygulandı"]
    if not acik: raise ValueError("Geri alınacak işlem yok.")
    p = acik[-1]
    if p["bid"] != int(d_["bid"]): raise ValueError("Yalnızca en son uygulanan işlem geri alınabilir. Önce daha yeni olanı geri alın.")
    ba = {b.get("aid"): b for b in d.get("bulgu", [])}; c = d.setdefault("c", {}); cak = cc = ca = ck = 0
    for x in p["akDeg"]:
        b = ba.get(x["aid"])
        if b is None: ck += 1; continue
        if (b.get(x["alan"], "") if b.get(x["alan"]) is not None else "") == x["yeni"]:
            if x["eski"] in ("", None): b.pop(x["alan"], None)
            else: b[x["alan"]] = x["eski"]
            ca += 1
        else: ck += 1
    for x in p["cevapDeg"]:
        a = c.get(str(x["q"]))
        if a is None: ck += 1; continue
        for k in ("cevap", "aciklama", "kanit"):
            if a.get(k, "") == x["yeni"][k]:
                if x["eski"][k] == "": a.pop(k, None)
                else: a[k] = x["eski"][k]
                cc += 1
            else: ck += 1
    p["durum"] = "Geri alındı"; p["geriZaman"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M"); p["geriKullanici"] = u["tam_ad"] if u else ""
    if not _ak_kaydet(kimlik, d, sv, u): return {"cakisma": True}
    iz_yaz(u, kimlik, "Aksiyon içe aktarma geri alındı", {"ak": [f"Parti {p['bid']} geri alındı: {ca} aksiyon alanı, {cc} cevap alanı eski haline döndü" + (f"; {ck} alan sonradan değiştiği için dokunulmadı" if ck else "")]})
    return {"surum": sv + 1, "uyusmayan": ck}


# ---------------------------------------------------------------- Güncelleme (GitHub Releases)
def _surum_t(v):
    return tuple(int(x) for x in (re.findall(r"\d+", str(v).split("-")[0]) + ["0", "0", "0"])[:3])

_GUNC = {"t": 0, "v": None}

def guncelleme_kontrol(zorla=False):
    repo = os.environ.get("BT_GITHUB_REPO") or GITHUB_REPO
    temel = {"surum": VERSION, "otomatik": bool(FROZEN and os.name == "nt"), "depo": repo}
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo or ""): return dict(temel, hata="Güncelleme deposu tanımlı değil (geliştirme sürümü).")
    if not zorla and _GUNC["v"] and time.time() - _GUNC["t"] < 600: return _GUNC["v"]
    try:
        import urllib.request
        rq = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers={"User-Agent": "bt-denetim", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(rq, timeout=8) as r: dt = json.loads(r.read(2 * 2**20))
        son = str(dt.get("tag_name", "")).lstrip("vV"); ek = dt.get("assets", []) or []
        ek = [a for a in ek if a.get("state", "uploaded") == "uploaded"]
        exe = next((a for a in ek if a.get("name", "").startswith("BT-Denetim-Kurulum-") and a["name"].endswith(".exe")), None)
        sha = next((a for a in ek if exe and a.get("name") == exe["name"] + ".sha256"), None)
        sonuc = dict(temel, son=son, yeni=_surum_t(son) > _surum_t(VERSION) and bool(exe and sha), hazirlaniyor=_surum_t(son) > _surum_t(VERSION) and not (exe and sha), notlar=str(dt.get("body") or "")[:4000], sayfa=dt.get("html_url", ""), tarih=str(dt.get("published_at", ""))[:10],
                     indirme=exe["browser_download_url"] if exe else "", sha_url=sha["browser_download_url"] if sha else "")
    except Exception as e:
        sonuc = dict(temel, hata="GitHub'a ulaşılamadı: " + (f"HTTP {e.code}" if hasattr(e, "code") else str(e)[:120]) + ". Sunucunun internet erişimini kontrol edin.")
    _GUNC["t"] = time.time() - (540 if sonuc.get("hazirlaniyor") else 0); _GUNC["v"] = sonuc; return sonuc  # hazırlanan sürüm 1 dakika sonra yeniden sorulur

def guncelleme_uygula(u):
    import urllib.request
    k = guncelleme_kontrol(True)
    if k.get("hata"): raise ValueError(k["hata"])
    if not k["otomatik"]: raise ValueError("Otomatik güncelleme yalnızca kurulum paketiyle (exe) kurulan Windows sürümünde çalışır. Sürüm sayfasından elle indirin.")
    if k.get("hazirlaniyor"): raise ValueError(f"Sürüm {k['son']} hazırlanıyor, kurulum dosyası henüz eklenmedi. Birkaç dakika sonra yeniden deneyin.")
    if not k["yeni"]: raise ValueError("Zaten en son sürümdesiniz.")
    on = f"https://github.com/{k['depo']}/releases/download/"
    if not k["indirme"].startswith(on) or not k["sha_url"].startswith(on): raise ValueError("Sürümde kurulum dosyası veya sağlama (sha256) dosyası bulunamadı.")
    kl = os.path.join(os.path.dirname(DB), "guncelleme"); os.makedirs(kl, exist_ok=True)
    for f in os.listdir(kl):
        try: os.remove(os.path.join(kl, f))
        except OSError: pass
    yol = os.path.join(kl, k["indirme"].rsplit("/", 1)[-1]); h = hashlib.sha256(); boy = 0
    with urllib.request.urlopen(urllib.request.Request(k["indirme"], headers={"User-Agent": "bt-denetim"}), timeout=60) as r, open(yol, "wb") as f:
        while True:
            p = r.read(1 << 20)
            if not p: break
            boy += len(p)
            if boy > 400 * 2**20: raise ValueError("İndirilen dosya beklenenden büyük, işlem durduruldu.")
            h.update(p); f.write(p)
    with urllib.request.urlopen(urllib.request.Request(k["sha_url"], headers={"User-Agent": "bt-denetim"}), timeout=20) as r: beklenen = (r.read(4096).decode("ascii", "ignore").split() or [""])[0].lower()
    if beklenen != h.hexdigest(): os.remove(yol); raise ValueError("İndirilen dosyanın sha256 değeri tutmadı; güncelleme iptal edildi.")
    yd = os.path.join(os.path.dirname(DB), "yedekler"); os.makedirs(yd, exist_ok=True)
    with open(os.path.join(yd, "bt_denetim_guncelleme_oncesi_" + datetime.datetime.now().strftime("%Y%m%d_%H%M") + ".db"), "wb") as f: f.write(yedek_bytes())
    gun = os.path.join(os.path.dirname(DB), "log", "kurulum_guncelleme.log"); os.makedirs(os.path.dirname(gun), exist_ok=True)
    tr = f'"{yol}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="{gun}"'; ad = "BT Denetim Guncelleme"
    # Kurulum, paneli durduracağı için panelin işlem ağacından bağımsız, tek seferlik bir görevle çalıştırılır.
    for kmd in (["schtasks", "/Create", "/TN", ad, "/SC", "ONCE", "/ST", "23:59", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F", "/TR", tr], ["schtasks", "/Run", "/TN", ad]):
        r = subprocess.run(kmd, capture_output=True, text=True, errors="replace", timeout=30)  # Türkçe Windows çıktısı (cp857) cp1254 ile çözülemeyebilir
        if r.returncode: raise ValueError("Güncelleme görevi başlatılamadı: " + (r.stdout + r.stderr).strip()[:200])
    iz_yaz(u, 0, "Güncelleme başlatıldı", {"ak": [f"{VERSION} → {k['son']}"]}); log(f"Güncelleme başlatıldı: {VERSION} -> {k['son']}")
    return {"ok": True, "son": k["son"]}

def excel_rapor(d, soru):
    soru, GRP, vag = baglam(d, soru); olcek_ayarla(olcek_al(d)); c = d.get("c", {}); ag = d.get("agirlik", {})
    cu = [["No", "Başlık", "Konu", "Soru", "Önem", "Ağırlık", "Durum", "Puan %", "Risk (1-9)", "Cevap / mevcut durum", "Kanıt / doküman referansı", "Bulgu / öneri", "Kanıt düzeyi", "Referans", "NIST CSF 2.0", "ISO 27001:2022", "CIS v8.1"]]
    for q in soru:
        a = c.get(str(q["id"]), {})
        cu.append([q["kod"], q["kod"][0], q["konu"], q["metin"], q["onem"], AG[q["onem"]], a.get("cevap", ""), PU.get(a.get("cevap"), ""), (lambda r_: f'{r_["r"]} ({r_["sv"]})' if r_ else "")(risk_hesap(q, a)), a.get("aciklama", ""), a.get("kanit", ""), a.get("oneri", ""), a.get("kaynak", "Müşteri beyanı"), q.get("refm", ""), q.get("nist", ""), q.get("iso", ""), q.get("cis", "")])
    pr = {g: hesap(c, [q for q in soru if q["kod"][0] == g]) for g in GRP}
    tw = sum(float(ag.get(g, vag[g])) for g in GRP if pr[g][0] is not None)
    gen = int(sum(pr[g][0] * float(ag.get(g, vag[g])) for g in GRP if pr[g][0] is not None) / tw + .5) if tw else None
    sk = [["Başlık", "Alan", "Soru sayısı", "Cevaplanan", "Skor %", "Başlık ağırlığı (%)", "Seviye", "Kritik açık"]]
    for g, ad in GRP.items():
        sc, n, k = pr[g]; sk.append([g, ad, sum(1 for q in soru if q["kod"][0] == g), n, "" if sc is None else sc, float(ag.get(g, vag[g])), seviye(sc, k)[0], k])
    sk.append(["GENEL", "Ağırlıklı genel skor", len(soru), sum(x[1] for x in pr.values()), "" if gen is None else gen, "", seviye(gen, sum(x[2] for x in pr.values()))[0], sum(x[2] for x in pr.values())])
    ko = [["Başlık", "Konu", "Soru", "Cevaplanan", "Skor %", "Konu ağırlığı (1-5)", "Seviye", "Kritik açık"]]
    for kn in dict.fromkeys(q["konu"] for q in soru):
        Q = [q for q in soru if q["konu"] == kn]; sc, n, k = hesap(c, Q)
        ko.append([Q[0]["kod"][0], kn, len(Q), n, "" if sc is None else sc, Q[0].get("kw", 3), seviye(sc, k)[0], k])
    ak = [["Paket", "Başlık / konu", "İlgili soru no", "Bulgu / risk", "Önerilen aksiyon", "Öncelik", "Sorumlu", "Hedef tarih", "Efor (D/O/Y)", "Kazanım türü", "Durum", "Aksiyon No", "Tamamlanma %", "Tamamlanma tarihi", "Yapılan iş / not"]]
    for b in d.get("bulgu", []):
        ak.append([b.get(k, "") for k in ("paket", "konu", "soruNo", "metin", "oneri", "oncelik", "sorumlu", "hedef", "efor", "kazanim", "durum", "aid", "tamam", "tamTarih", "yapilan")])
    esl = d.get("esleme", "Evet") == "Evet" and any(q.get("nist") or q.get("iso") or q.get("cis") for q in soru)
    ref_var = any(q.get("refm") for q in soru)
    if not esl: cu = [r_[:-3] for r_ in cu]
    if not ref_var: cu = [r_[:13] + r_[14:] for r_ in cu]
    sheets = [("Check-up", cu, [9, 8, 28, 70, 10, 9, 16, 9, 12, 40, 30, 40, 16, 22, 14, 18, 9]), ("Skor Kartı", sk, [9, 28, 12, 12, 9, 16, 22, 11]),
              ("Konu Özeti", ko, [9, 44, 8, 12, 9, 14, 22, 11]), ("Aksiyon Planı", ak, [30, 32, 12, 40, 40, 11, 18, 13, 10, 16, 14, 11, 12, 14, 36]),
              ("Standart Özeti", [["Çerçeve", "Grup", "Ad", "Soru", "Cevaplanan", "Skor %"]] + [[a, b, c_, d_, e_, "" if f_ is None else f_] for a, b, c_, d_, e_, f_ in standart_ozet(c, soru)], [22, 8, 36, 8, 12, 9])]
    if not esl: sheets = [x_ for x_ in sheets if x_[0] != "Standart Özeti"]; sheets[0] = (sheets[0][0], sheets[0][1], sheets[0][2][:-3])
    if not ref_var: sheets[0] = (sheets[0][0], sheets[0][1], sheets[0][2][:13] + sheets[0][2][14:])
    return xlsx_yaz(sheets)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def gonder(self, veri, tip="application/json", kod=200, cerez=None):
        b = veri.encode(); self.send_response(kod)
        self.send_header("Content-Type", tip + "; charset=utf-8"); self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("X-Frame-Options", "DENY")
        if cerez: self.send_header("Set-Cookie", cerez)
        self.end_headers(); self.wfile.write(b)

    def dosya(self, b, tip, ad):
        self.send_response(200); self.send_header("Content-Type", tip)
        self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(ad))
        self.send_header("Content-Length", str(len(b))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(b)

    def token(self):
        m = SimpleCookie(self.headers.get("Cookie", "")).get(self.cerez_adi())
        return m.value if m else ""

    def guvenli(self): return hasattr(self.connection, "getpeercert")
    # Ayrı ad: tarayıcı, http yanıtının Secure çerezi değiştirmesine izin vermez; HTTPS kapatılınca giriş bozulmasın.
    def cerez_adi(self): return "bt_oturum_s" if self.guvenli() else "bt_oturum"
    def cerez(self, deger, sure): return f"{self.cerez_adi()}={deger}; Path=/; HttpOnly; SameSite=Strict; Max-Age={sure}" + ("; Secure" if self.guvenli() else "")

    def https_iste(self):
        """HTTPS açıkken şifresiz istekleri durdurur. Sunucunun kendisi (localhost) kurtarma için açık kalır."""
        if not HTTPS or self.guvenli() or self.client_address[0] in ("127.0.0.1", "::1"): return False
        h = self.headers.get("Host", "")
        if self.command != "GET" or not _HOST.fullmatch(h) or not self.path.startswith("/"):
            self.gonder(json.dumps({"hata": "Güvenli bağlantı açık. Paneli https:// adresinden açın."}), kod=403); return True
        self.send_response(302); self.send_header("Location", f"https://{h}{self.path}"); self.send_header("Content-Length", "0"); self.send_header("Cache-Control", "no-store"); self.end_headers(); return True

    def kullanici(self): return oturum_kullanici(self.token())

    def do_GET(self):
        if self.https_iste(): return
        try: return self._get()
        except PermissionError as e: return self.gonder(json.dumps({"hata": str(e)}), kod=403)

    def _get(self):
        yol, _, sorgu = self.path.partition("?")
        if yol == "/": return self.gonder(HTML, "text/html")
        u = self.kullanici()
        if yol == "/api/oturum":
            return self.gonder(json.dumps({"durum": "ok" if u else ("giris" if kullanici_say() else "kurulum"), "kullanici": u, "surum": VERSION}))
        if not u: return self.gonder(json.dumps({"oturum": False}), kod=401)
        if u.get("degistir"): return self.gonder(json.dumps({"hata": "Önce parolanızı değiştirin."}), kod=403)
        yon = u["rol"] == "Yönetici"; q = parse_qs(sorgu)
        if yol == "/api/data": return self.gonder(json.dumps(liste(u)))
        if yol == "/api/tur_sablon": return self.dosya(tur_sablon(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Denetim Turu Sablonu.xlsx")
        if yol == "/api/tur_disari":
            tid = int((q.get("tur") or ["1"])[0]); erisim_iste(u, tid, "Yönetici")
            return self.dosya(tur_disari(tid), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", tur_al(tid)["ad"] + " - sorular.xlsx")
        if yol == "/api/logo":
            if not meta_al("logo"): return self.gonder("{}", kod=404)
            b = base64.b64decode(meta_al("logo")); self.send_response(200); self.send_header("Content-Type", "image/" + meta_al("logo_tip", "png"))
            self.send_header("Content-Length", str(len(b))); self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store"); self.end_headers(); return self.wfile.write(b)
        if yol == "/api/kanitlar":
            did = int((q.get("denetim") or ["0"])[0]); t = _tur_veri("SELECT veri FROM denetim WHERE id=?", (did,))
            if t is None: return self.gonder("[]")
            erisim_iste(u, t, "Okuma"); return self.gonder(json.dumps(kanit_meta(did)))
        if yol == "/api/kanit":
            r = calistir("SELECT k.ad, k.veri, e.veri AS ev FROM kanit k JOIN denetim e ON e.id=k.denetim WHERE k.id=?", (int((q.get("id") or ["0"])[0]),))[0]
            if not r: return self.gonder("{}", kod=404)
            erisim_iste(u, int(json.loads(r[0]["ev"]).get("tur", 1)), "Okuma")
            return self.dosya(bytes(r[0]["veri"]), "application/octet-stream", r[0]["ad"])
        if yol == "/api/guncelleme" and yon: return self.gonder(json.dumps(guncelleme_kontrol("zorla" in q)))
        if yol == "/api/sistem" and yon: return self.gonder(json.dumps(sistem_bilgi()))
        if yol == "/api/sertifika" and yon:
            cert, _k, ca = sertifika_yollari(); y = ca if os.path.exists(ca) and not arg("--cert") else cert
            if not os.path.exists(y): return self.gonder("{}", kod=404)
            with open(y, "rb") as f: return self.dosya(f.read(), "application/x-x509-ca-cert", "bt_denetim_sertifika.crt")
        if yol == "/api/kullanicilar" and yon: return self.gonder(json.dumps(kullanicilar()))
        if yol == "/api/yetkiler" and yon: return self.gonder(json.dumps(calistir("SELECT kullanici, tur, rol FROM yetki")[0]))
        if yol == "/api/yedek" and yon:
            return self.dosya(yedek_bytes(), "application/octet-stream", "bt_denetim_yedek_" + datetime.datetime.now().strftime("%Y-%m-%d_%H%M") + ".db")
        if yol == "/api/aksiyon_excel":
            L = liste(); d = next((x for x in L["denetimler"] if str(x["id"]) == sorgu[3:]), None)
            if not d: return self.gonder("{}", kod=404)
            erisim_iste(u, int(d.get("tur", 1)), "Okuma")
            try: veri = aksiyon_excel(d, L["sorular"])
            except ValueError as e: return self.gonder(json.dumps({"hata": str(e)}), kod=400)
            return self.dosya(veri, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Aksiyon Takip - " + d.get("firma", "") + ".xlsx")
        if yol in ("/api/word", "/api/excel", "/api/pptx"):
            L = liste(); d = next((x for x in L["denetimler"] if str(x["id"]) == sorgu[3:]), None)
            if not d: return self.gonder("{}", kod=404)
            erisim_iste(u, int(d.get("tur", 1)), "Okuma"); kisa = tur_al(int(d.get("tur", 1)))["kisa"]
            if yol == "/api/word":
                return self.dosya(word_rapor(d, L["sorular"]), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", kisa + " Raporu - " + d.get("firma", "") + ".docx")
            if yol == "/api/pptx":
                return self.dosya(pptx_rapor(d, L["sorular"]), "application/vnd.openxmlformats-officedocument.presentationml.presentation", kisa + " Yönetim Sunumu - " + d.get("firma", "") + ".pptx")
            return self.dosya(excel_rapor(d, L["sorular"]), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", kisa + " Verileri - " + d.get("firma", "") + ".xlsx")
        self.gonder("{}", kod=404)

    def giris(self, ad, d):
        ip = self.client_address[0]
        if ad == "kurulum":
            if kullanici_say(): raise ValueError("Kurulum zaten yapılmış.")
            uid = kullanici_ekle(d.get("ad"), d.get("tam_ad"), "Yönetici", d.get("parola"), False); log(f"Kurulum: yönetici oluşturuldu ({d.get('ad')}) {ip}")
        else:
            anahtar = ip + "|" + str(d.get("ad", "")).lower(); n, t = DENEME.get(anahtar, (0, time.time()))
            if time.time() - t > 600: n, t = 0, time.time()
            if n >= 5: return self.gonder(json.dumps({"hata": "Çok fazla hatalı deneme. 10 dakika sonra tekrar deneyin."}), kod=429)
            r = calistir("SELECT * FROM kullanici WHERE ad=? AND aktif=1", (str(d.get("ad", "")),))[0]
            if not r or not sifre_dogru(str(d.get("parola", "")), r[0]["tuz"], r[0]["hash"]):
                DENEME[anahtar] = (n + 1, t); log(f"Başarısız giriş: {d.get('ad')} {ip}")
                return self.gonder(json.dumps({"hata": "Kullanıcı adı veya parola hatalı."}), kod=401)
            DENEME.pop(anahtar, None); uid = r[0]["id"]; log(f"Giriş: {r[0]['ad']} {ip}")
        self.gonder(json.dumps({"durum": "ok"}), cerez=self.cerez(oturum_ac(uid), 43200))

    def do_POST(self):
        if self.https_iste(): return
        if self.headers.get("Content-Type") != "application/json": return self.gonder("{}", kod=415)
        ad = self.path.rsplit("/", 1)[-1]
        try:
            if int(self.headers.get("Content-Length", 0)) > 16 * 2**20: return self.gonder(json.dumps({"hata": "İstek çok büyük."}), kod=413)
            d = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if ad in ("giris", "kurulum"): return self.giris(ad, d)
            u = self.kullanici()
            if not u: return self.gonder(json.dumps({"oturum": False}), kod=401)
            if u.get("degistir") and ad not in ("parola", "cikis"): return self.gonder(json.dumps({"hata": "Önce parolanızı değiştirin."}), kod=403)
            if ad == "cikis":
                calistir("DELETE FROM oturum WHERE h=?", (hashlib.sha256(self.token().encode()).hexdigest(),))
                return self.gonder("{}", cerez=self.cerez("", 0))
            if ad == "parola":
                r = calistir("SELECT * FROM kullanici WHERE id=?", (u["id"],))[0][0]
                if not sifre_dogru(str(d.get("eski", "")), r["tuz"], r["hash"]): raise ValueError("Mevcut parola hatalı.")
                if str(d.get("yeni", "")) == str(d.get("eski", "")): raise ValueError("Yeni parola eskisiyle aynı olamaz.")
                sifre_ata(u["id"], d.get("yeni", ""))
                calistir("DELETE FROM oturum WHERE kullanici=? AND h<>?", (u["id"], hashlib.sha256(self.token().encode()).hexdigest()))
                return self.gonder(json.dumps({"ok": True}))
            yetki_kontrol(ad, d, u)
            if ad == "https_ayar": return self.gonder(json.dumps(https_degistir(d, u, self.headers.get("Host", ""))))
            self.gonder(json.dumps(islem(ad, d, u)))
        except PermissionError as e: return self.gonder(json.dumps({"hata": str(e)}), kod=403)
        except Exception as e:
            print("Hata:", repr(e), flush=True)
            self.gonder(json.dumps({"hata": str(e) if isinstance(e, ValueError) else "İşlem yapılamadı."}), kod=400)

HTTPS = False
_CTX = None
_HOST = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?")

class Sunucu(ThreadingHTTPServer):
    """Aynı portta HTTP ve HTTPS: ilk bayt TLS el sıkışmasıysa bağlantı şifreli açılır. HTTPS yeniden başlatmadan açılıp kapanabilir."""
    def finish_request(self, request, client_address):
        ctx = _CTX if HTTPS else None
        if ctx:
            try:
                request.settimeout(60)
                if request.recv(1, socket.MSG_PEEK) == b"\x16": request = ctx.wrap_socket(request, server_side=True)
            except OSError: return  # kapanan bağlantı veya reddedilen sertifika
        try: self.RequestHandlerClass(request, client_address, self)
        finally:
            if hasattr(request, "getpeercert"): self.shutdown_request(request)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError): super().handle_error(request, client_address)  # yarıda kesilen bağlantılar günlüğü doldurmasın

def sertifika_yollari():
    kl = os.path.join(os.path.dirname(DB), "sertifika"); os.makedirs(kl, exist_ok=True)
    return arg("--cert") or os.path.join(kl, "bt_denetim.crt"), arg("--key") or os.path.join(kl, "bt_denetim.key"), os.path.join(kl, "bt_denetim_ca.crt")

def sertifika_olustur(cert, key, ca, host=""):
    """Bu sunucuya özel bir kök ve onun imzaladığı sunucu sertifikası üretir. Kök anahtarı saklanmaz; başka site adına sertifika üretilemez."""
    import ipaddress
    ad = socket.gethostname(); adlar = {ad, socket.getfqdn(), "localhost"}; ips = {"127.0.0.1"}
    try: ips |= set(socket.gethostbyname_ex(ad)[2])
    except OSError: pass
    h = re.sub(r":\d+$", "", host).strip("[]") if _HOST.fullmatch(host or "") else ""
    if h:
        try: ips.add(str(ipaddress.ip_address(h)))
        except ValueError: adlar.add(h)
    adlar = {x for x in adlar if re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", x)}
    if os.name == "nt" and "--servis" in sys.argv:  # özel anahtarı yalnızca SYSTEM ve yöneticiler okuyabilsin
        subprocess.run(["icacls", os.path.dirname(key), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"], capture_output=True, timeout=30)
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError: x509 = None
    if x509:
        bu = datetime.datetime.now(datetime.timezone.utc); pem = serialization.Encoding.PEM
        isim = lambda t: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, t[:64])])
        def uret(konu, veren, acik, imza, kok, akid):
            c = (x509.CertificateBuilder().subject_name(konu).issuer_name(veren).public_key(acik).serial_number(x509.random_serial_number())
                 .not_valid_before(bu - datetime.timedelta(days=1)).not_valid_after(bu + datetime.timedelta(days=825))
                 .add_extension(x509.BasicConstraints(ca=kok, path_length=0 if kok else None), True)
                 .add_extension(x509.KeyUsage(digital_signature=not kok, content_commitment=False, key_encipherment=not kok, data_encipherment=False, key_agreement=False, key_cert_sign=kok, crl_sign=kok, encipher_only=False, decipher_only=False), True)
                 .add_extension(x509.SubjectKeyIdentifier.from_public_key(acik), False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(akid), False))
            if not kok:
                c = c.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False).add_extension(
                    x509.SubjectAlternativeName([x509.DNSName(x) for x in sorted(adlar)] + [x509.IPAddress(ipaddress.ip_address(x)) for x in sorted(ips)]), False)
            return c.sign(imza, hashes.SHA256()).public_bytes(pem)
        kk = rsa.generate_private_key(public_exponent=65537, key_size=2048); sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        kn = isim(f"BT Denetim {ad} {bu:%Y-%m-%d}")
        kok_pem = uret(kn, kn, kk.public_key(), kk, True, kk.public_key()); srv_pem = uret(isim(ad), kn, sk.public_key(), kk, False, kk.public_key())
        for y, b in ((key, sk.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())), (cert, srv_pem + kok_pem), (ca, kok_pem)):
            with open(y + ".yeni", "wb") as f: f.write(b)
        for y in (key, cert, ca): os.replace(y + ".yeni", y)
        return
    s_ = ",".join([f"DNS:{x}" for x in sorted(adlar)] + [f"IP:{x}" for x in sorted(ips)])
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "825", "-subj", f"/CN={ad}", "-addext", f"subjectAltName={s_}"], check=True, capture_output=True)
        if os.path.exists(ca): os.remove(ca)
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit("HTTPS için sertifika üretilemedi. Şunlardan birini yapın: (1) python -m pip install cryptography  (2) kendi sertifikanızı --cert ve --key (PEM) ile verin.")

def https_ac(host="", yenile=False):
    import ssl
    global HTTPS, _CTX
    cert, key, ca = sertifika_yollari()
    if yenile or not (os.path.exists(cert) and os.path.exists(key)):
        if arg("--cert") or arg("--key"): raise ValueError("Panel kendi sertifikanızla çalışıyor; yenisini aynı dosyalara koyup servisi yeniden başlatın.")
        sertifika_olustur(cert, key, ca, host); log(f"HTTPS sertifikası üretildi: {cert}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(cert, key)
    _CTX = ctx; HTTPS = True

def https_degistir(d, u, host):
    global HTTPS
    ac = bool(d.get("ac"))
    if ac:
        try: https_ac(host, bool(d.get("yenile")))
        except (SystemExit, OSError) as e: raise ValueError(f"HTTPS açılamadı: {e}")
    else: HTTPS = False
    meta_yaz("https", "1" if ac else "0"); calistir("DELETE FROM oturum")
    m = "HTTPS sertifikası yenilendi" if ac and d.get("yenile") else "HTTPS açıldı" if ac else "HTTPS kapatıldı"
    iz_yaz(u, 0, m); log(f"{m} ({u['ad']})"); return {"ok": True}

def sistem_bilgi():
    cert, _k, _ca = sertifika_yollari(); b = {"https": HTTPS, "port": PORT, "yedek": os.path.join(os.path.dirname(DB), "yedekler"), "kopya": yedek_kopya_klasoru() or "", "ozel": bool(arg("--cert")), "adlar": [], "bitis": ""}
    try:
        from cryptography import x509
        with open(cert, "rb") as f: c = x509.load_pem_x509_certificate(f.read())
        s_ = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        b["adlar"] = s_.get_values_for_type(x509.DNSName) + [str(x) for x in s_.get_values_for_type(x509.IPAddress)]; b["bitis"] = c.not_valid_after_utc.strftime("%d.%m.%Y")
    except Exception: pass
    return b


def arg(a):
    return sys.argv[sys.argv.index(a) + 1] if a in sys.argv and sys.argv.index(a) + 1 < len(sys.argv) else None

if __name__ == "__main__":
    for _ak in (sys.stdout, sys.stderr):  # cp1252 konsolda Türkçe log satırı programı düşürmesin
        if hasattr(_ak, "reconfigure"): _ak.reconfigure(errors="replace")
    PORT = int(arg("--port") or PORT)
    if "--servis" in sys.argv:
        kl = os.path.join(os.path.dirname(DB), "log"); os.makedirs(kl, exist_ok=True)
        sys.stdout = sys.stderr = open(os.path.join(kl, "bt_denetim.log"), "a", buffering=1, encoding="utf-8")
    kur()
    threading.Thread(target=otomatik_yedek, daemon=True).start()
    host = arg("--host") or os.environ.get("BT_HOST") or "0.0.0.0"
    srv = Sunucu((host, PORT), H); H.timeout = 60
    if meta_al("https", "1" if "--https" in sys.argv else "0") == "1":  # panelden yapılan seçim, kurulum seçiminden önceliklidir
        try: https_ac()
        except (SystemExit, Exception) as e_: log(f"UYARI: HTTPS başlatılamadı, HTTP ile devam ediliyor. Neden: {e_}")
    log(f"Sunucu başladı: {'https' if HTTPS else 'http'}://{host}:{PORT}  veritabanı: {DB}" + (f"  yedek kopyası: {yedek_kopya_klasoru()}" if yedek_kopya_klasoru() else ""))
    srv.serve_forever()
