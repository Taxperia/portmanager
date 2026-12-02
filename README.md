# PortManager

Bilgisayardaki açık portları ve bu portları kullanan işlemleri gösteren, gerektiğinde
süreçleri sonlandırabilen veya güvenlik duvarında port engelleyebilen, ayrıca her portun
oluşturduğu güvenlik riskini analiz eden web dashboard uygulaması.

> **Güvenlik notu:** Bu araç kendi makinenizin envanterini ve yönetimini amaçlar;
> yalnızca yerel kullanım için tasarlanmıştır ve sunucu `127.0.0.1` üzerinde dinler.

## Özellikler

- **Port envanteri:** TCP/UDP dinleyiciler + aktif bağlantılar, PID, işlem adı, exe
  yolu, komut satırı ve kullanıcı bilgisiyle (psutil tabanlı)
- **Güvenlik analizi (tamamen yerel):**
  - ~75 bilinen riskli/kritik port bilgi tabanı (Telnet, SMB, RDP, Redis, MongoDB, Docker API, VNC, WinRM…)
  - Bağlama adresi analizi (`0.0.0.0` = dışa açık / `127.0.0.1` = yalnızca yerel)
  - SYSTEM/root ayrıcalıklı süreç tespiti
  - Geçici/şüpheli konumdan çalışan exe tespiti (Temp, Downloads, /tmp)
  - Puan + seviye (KRİTİK / YÜKSEK / ORTA / DÜŞÜK / BİLGİ) ve gerekçe listesi
- **Eylemler:**
  - **Sonlandır:** portu kullanan süreci terminate → gerekirse kill ile bitirir
  - **Engelle:** güvenlik duvarına block kuralı ekler (gelen/giden yön seçimiyle)
  - Oluşturulan kuralları listeleme ve tek tıkla kaldırma
- **Cross-platform:**

| Platform | Firewall mekanizması |
|---|---|
| Windows | PowerShell `New/Remove-NetFirewallRule` (netsh fallback) |
| Linux | `ufw` (varsa), yoksa `iptables` |
| macOS | pf anchor (`/etc/pf.anchors/portmanager`) |

## Kurulum ve Çalıştırma

Windows 10/11 x64 için [son sürümdeki kurulum dosyasını](../../releases/latest) indir.
Kurulumdan sonra Başlat menüsünden **PortManager**'ı aç. Panel varsayılan tarayıcıda
`http://127.0.0.1:8777` adresinde açılır. Python kurulum paketine dahildir.

### Kaynak koddan çalıştırma

```bash
pip install -r requirements.txt
python run.py            # tarayıcıyı otomatik açar → http://127.0.0.1:8777
python run.py --no-browser --port 9000   # alternatif
```

Gereksinimler: Python 3.10+ (fastapi, uvicorn, psutil — `requirements.txt`)

### Windows kurulum dosyasını derleme

Windows x64 üzerinde Python ortamına `requirements.txt` ile birlikte PyInstaller'ı yükle.
Inno Setup 6.7+ ile `scripts/build-windows.ps1 -InnoSetup <ISCC.exe yolu>` komutunu çalıştır.
Kurulum dosyası `installer/output/` dizinine yazılır.

### Yönetici yetkisi

- **Windows:** Sistem süreçlerinin bilgisi, sonlandırma ve firewall kuralları için
  uygulama yönetici olarak çalışmalı. Dashboard üst bantaki uyarıdan
  **"Yönetici olarak yeniden başlat"** butonuna basabilirsiniz (UAC onayı ister)
  veya PortManager kısayolunu yönetici olarak çalıştırın. Kaynak koddan çalıştırıyorsanız
  terminali yönetici olarak açıp `python run.py` kullanın.
- **Linux/macOS:** `sudo python3 run.py` (macOS'ta tüm bağlantı listesi root ister;
  root olmadan da çalışır ama bilgi eksik gösterilir).

Yetki yoksa uygulama zarif düşüşle çalışır: eksik alanlar "yetki gerekli" gösterilir,
eylemler net hata mesajı döndürür.

## API Özeti

| Yöntem | Yol | Açıklama |
|---|---|---|
| GET | `/api/system` | platform, yetki, firewall aracı bilgisi |
| GET | `/api/connections?listening_only=true` | envanter + analiz + özet |
| POST | `/api/kill` `{pid}` | süreci sonlandır |
| POST | `/api/block` `{port, protocol: TCP\|UDP\|BOTH, direction: in\|out}` | engelleme kuralı ekle |
| POST | `/api/unblock` `{port, protocol, direction}` | kuralı kaldır |
| GET | `/api/firewall/rules` | PortManager kuralları (canlı doğrulamalı) |

FastAPI otomatik dokümantasyonu: `http://127.0.0.1:8777/docs`

Oluşturulan firewall kuralları `PortManager-BLOCK-TCP-8080-in` adlandırılır ve
`~/.portmanager/rules.json` dosyasında da kayıtlanır.

## Nasıl Çalışır (analiz modeli)

Her dinleyici satırı 0–100 arası puanlanır; eşikler INFO/LOW/MEDIUM/HIGH/CRITICAL
seviyelerine çevrilir. Katkılar:

1. Port dinliyor: +10 (taban)
2. `0.0.0.0`/`::` bağlı: +30 · belirli arayüz: +15 · loopback: +0
3. Bilinen riskli port: bilgi tabanı seviyesine göre +4…+70 (loopback'te yarı puan)
4. UDP ve dışa açık: +10
5. SYSTEM/root süreç: +8
6. Şüpheli exe konumu (Temp/Downloads/tmp): +25
7. Bilinmeyen yüksek port dışa açık: +10

## Dosya Yapısı

```
portmanager/
├── run.py              # giriş: uvicorn @ 127.0.0.1:8777
├── requirements.txt
├── app/
│   ├── main.py         # FastAPI rotaları + statik servis
│   ├── ports.py        # psutil envanter
│   ├── analyzer.py     # risk motoru + port bilgi tabanı
│   ├── actions.py      # süreç sonlandırma
│   ├── firewall.py     # win/linux/mac firewall backend
│   └── system.py       # platform/yetki tespiti
└── static/             # dashboard (index.html, style.css, app.js)
```

## Katkı ve lisans

- [Katkı rehberi](CONTRIBUTING.md)
- [Davranış kuralları](CODE_OF_CONDUCT.md)
- [Güvenlik açığı bildirme](SECURITY.md)
- [MIT lisansı](LICENSE)
