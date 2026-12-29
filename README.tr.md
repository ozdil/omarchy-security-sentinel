# Security Sentinel Hub - Omarchy Linux İçin Bütünleşik Siber Savunma ve Gizlilik Merkezi

[![Version](https://img.shields.io/github/v/release/ozdil/omarchy-security-sentinel?style=for-the-badge)](https://github.com/ozdil/omarchy-security-sentinel/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/ozdil/omarchy-security-sentinel/rust.yml?branch=master&style=for-the-badge&label=CI)](https://github.com/ozdil/omarchy-security-sentinel/actions/workflows/rust.yml)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy_Me_A_Coffee-Support_Development-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/ozdil)

![Security Sentinel Preview](preview.png)

Omarchy Linux için hepsi bir arada yerel siber savunma, donanım bütünlüğü denetçisi ve gizlilik koruma eklentisi.

Geliştirici: Ozan Özdil (ozdil)  
Lisans: MIT  
Eklenti Kimliği: ozdil.security-sentinel  
Sürüm: 2.0.0 ([değişiklik günlüğü](CHANGELOG.md))

---

## Genel Bakış

Security Sentinel Hub, 11 Linux savunma ve gizlilik alt sistemini tek bir yüksek başarımlı yerel Rust servisinde (`sentinel-engine`) ve temayla uyumlu 4 sekmeli Quickshell arayüzünde birleştirir.
HANCORE Kurumsal Askeri Güvenlik Standartları, çekirdek seviyesinde sıfır güven politikaları, gerçek zamanlı `inotify` dosya bütünlüğü izleme, sınırlandırılmış IPC süreçleri ve donanım bütünlüğü doğrulaması sunar.

---

## 2.0.0 ile Gelenler

Kapsamlı v2.0 sürümü (tam liste: [CHANGELOG.md](CHANGELOG.md)):

- **Gerçek zamanlı `inotify` FIM**: USB uevent dinleyicisi ile `poll(2)` üzerinden çoklanan bağımlılıksız Linux `inotify` sarmalayıcısı.
- **Kalıcılık ve Eklenti Tedarik Zinciri FIM**: SSH `authorized_keys`/`config`, kullanıcı birim dosyaları, Hyprland `exec`/`exec-once`, başlangıç dosyaları, `/etc/ld.so.preload` ve Omarchy eklentileri için SHA-256 taban doğrulaması (`--approve-persistence`).
- **Çekirdek ve Önyükleme Sertleştirme Stüdyosu**: UEFI Secure Boot, TPM 2.0, LUKS/`dm-crypt`, 12 `/proc/sys` ayarı, taint analizi ve güvenlik duvarı denetimi ile 0–100 puanlama ve geri alınabilir Polkit uygulama/geri alma (`--apply-hardening`, `--rollback-hardening`).
- **Süreç Soy Ağacı, `/memfd:`, C2 Korelasyonu ve Kaba Kuvvet Karantinası**: 6 adımlı döngü korumalı soy ağacı, dosyasız `/memfd:` tespiti, maskelenmiş `LD_PRELOAD` algılaması ve `>= 5` başarısız giriş yapan uzak IP'ler için `--quarantine-ip`.
- **SHA-256 Zincirli Olay Zaman Çizelgesi ve OmaBlock v2.0 Köprüsü**: `incidents.jsonl` zincir doğrulaması (`--timeline`, `--verify-timeline`), Markdown/JSON dışa aktarım (`--export-report`) ve OmaBlock v2.0 salt okunur tehdit olayları köprüsü.
- **OpSec Studio v2**: Kayıpsız WebP, aktif betik engelleyen SVG, `xref` ofsetlerini koruyan PDF ve Wayland pano temizleme (`--scrub-clipboard`).
- **4 Sekmeli Omarchy 4.6 Arayüzü**: Genel Bakış (11 modül), Zaman Çizelgesi, Sertleştirme & FIM ve OpSec Studio.

### 1.6.0

Omarchy 4.6 / Qt 6.12 uyumluluğu, dikey çubuk desteği ve ek Rust güvenlik sertleştirmeleri (tam liste: [CHANGELOG.md](CHANGELOG.md)):

- Tüm `Color.*` referansları `qs.Commons as Commons` ile nitelendi, Omarchy 4.6 tema belirteçleri standartlaştırıldı ve kompakt durum noktası ile `barForeground` renkli simgeye sahip dikey çubuk desteği eklendi.
- `Theme.qml` içindeki `Qt.rgba` dize kanalı hatası `Qt.color(...)` ile düzeltildi, parlaklık tabanlı açık tema algılaması eklendi, yazı tipi ailesi `"JetBrainsMono Nerd Font"` olarak birleştirildi ve `XDG_STATE_HOME` desteklendi.
- `sentinel-dashboard`, `env -i` üzerinden Omarchy/XDG/Wayland/yerel ayar değişkenlerini korur, önce `omarchy-shell ozdil.security-sentinel toggle` komutunu dener ve `--standalone` ile `--cli` kiplerini destekler.
- USB hub arayüz düğümü reddi, kopuk sembolik bağ kontrolleri, özel çalışma zamanı tuzak dosyası konumu, `--` ayırıcılı mutlak araç yolları, kontrol karakteri temizleme, zaman aşımlı engellemesiz stdin yazma ve güvenli `serde_json` çıktısı eklendi.

### 1.5.0

İkinci kapsamlı analizden çıkan düzeltmeler (tam liste: [CHANGELOG.md](CHANGELOG.md)):

- `arch-audit` önem dereceleri doğru okunuyor; düzeltmesi olan kritik açık yeniden alarm üretiyor.
- Silinen tuzak dosyası (canary) sessizce yeniden oluşturulmuyor, alarm veriyor.
- USB Armor, BadUSB cihazının kapatabileceği bir şifre penceresi açmadan engelliyor; başarısız engelleme tekrar deneniyor ve bildiriliyor.
- Panel hata durumunda güvenli varsaymıyor: motor yoksa veya bozuksa "ENGINE OFFLINE" gösteriyor, asla "ALL SYSTEMS SECURE" değil.
- Başarısız işlemler motorun gerekçesini gösteriyor; Dondur/Sonlandır, raporda görülen sürece sabitleniyor.
- OpSec temizleyici progresif JPEG'leri de temizliyor ve görüntü sonrasındaki verileri (telefon MPF görüntüleri, ekler) atıyor.
- Paket, Omarchy'nin gerçekten bulduğu bir eklenti kuruyor (bkz. Kurulum).

### 1.4.0

Kapsamlı bir güvenlik denetiminden çıkan sürüm. Öne çıkanlar (tam liste: [CHANGELOG.md](CHANGELOG.md)):

- Olay tabanlı arka plan servisi: takılan USB cihazı 20 sn beklemeden, bir saniye içinde denetlenir.
- BadUSB parmak izi seri numarası ve arayüz sınıflarını da içerir; VID:PID kopyalayıp klavye ekleyen cihaz yakalanır.
- `arch-audit` ile Arch Security Tracker'dan gerçek CVE verisi.
- Her soket süreç adı ve PID ile gösterilir; soket anomali analizi artık çalışıyor.
- Yetki gerektiren işlemler paketle gelen polkit politikasından geçer; süreçlere pidfd ile sinyal gönderilir.
- "Trust Devices" sonrası USB Armor artık kendi klavye ve farenizi kilitlemiyor.
- Başarısız anahtarlar geri alınır; yıkıcı işlemler ikinci tıklamayla onaylanır.
- Daha sade, düz Omarchy tarzı panel ve gösterge paneli.

---

## Alt Sistemler ve Yetenekler

1. Ağ ve Soket Radarı: Gerçek zamanlı soket izleme (`/proc/net/tcp*`, `/proc/net/udp*`), her soketin süreç adı ve PID'i, şüpheli port tespiti. Okunamayan bir tablo "temiz" değil uyarı olarak raporlanır.
2. BadUSB Koruması & Donanım Zırhı: Yerel cihaz parmak izi listesi (`trusted_usb.json`, 0600 izinli: VID:PID, seri numarası ve arayüz sınıfları). Güvenilir bir kimliği kopyalayıp klavye arayüzü ekleyen cihaz, takıldığı anda kernel uevent ile yakalanır (arka plan servisi `sentinel-engine --daemon` panel tarafından başlatılır). USB Armor güvenilmeyen cihazı şifre sormadan engeller; hub'lar hiçbir zaman engellenmez.
3. CVE Zafiyet Radarı: Kurulu paketleri `arch-audit` ile Arch Security Tracker'a karşı eşleştirir (CVE kimliği, önem derecesi, düzeltilmiş sürüm; 6 saat önbellekli) ve `checkupdates` (pacman-contrib) ile bekleyen güncellemeleri listeler. Düzeltmesi yayımlanmış kritik bir açık alarm üretir.
4. Kimlik Doğrulama Nöbetçisi: Systemd journald ve PAM üzerinden son 24 saatteki başarısız giriş ve SSH denemeleri. Sistem günlüğünü görmek için kullanıcının `systemd-journal`, `wheel` veya `adm` grubunda olması gerekir; görünmüyorsa uyarı verilir.
5. Tuzak Dosyalar (Tripwire Canaries): Fidye yazılımlarına karşı SHA-256 mühürlü bal küpü dosyaları. Değiştirilen veya silinen tuzak dosyası alarm üretir; yalnızca "Reset canaries" yeniden oluşturur.
6. DNS Sızıntı Kalkanı (DoT): `omarchy-dns` ile Cloudflare DNS-over-TLS (1.1.1.1, systemd-resolved'da opportunistic kip). `omarchy dns Custom` ile ayarlanmış özel çözümleyici olduğu gibi gösterilir ve üzerine yazılmaz.
7. Hayalet MAC (Wi-Fi Rastgeleleştirici): NetworkManager (`nmcli`) ile bağlantı başına rastgele MAC adresi.
8. Süreç Davranış Sezgileri ("AI Behavioral Threat Shield"): Her süreç için kural tabanlı puanlama: `/tmp` gibi yazılabilir yollardan çalışma, ters kabuk ve madenci komut satırı imzaları, yüksek entropili argümanlar ve 64 KiB'yi aşan (dolgulu) komut satırları. Makine öğrenmesi modeli yoktur; puan ve gerekçeleri süreç başına gösterilir.
9. Kalıcılık ve Eklenti Tedarik Zinciri FIM: SSH `authorized_keys`/`config`, kullanıcı birim dosyaları, Hyprland `exec`/`exec-once` satırları, başlangıç dosyaları, `/etc/ld.so.preload` ve Omarchy eklenti manifest/QML dosyaları için SHA-256 taban doğrulaması (`--approve-persistence`).
10. Çekirdek ve Önyükleme Sertleştirme Stüdyosu: UEFI Secure Boot, TPM 2.0, LUKS/`dm-crypt`, 12 `/proc/sys` ayarı, taint çözümü ve güvenlik duvarı exposure kontrolü ile 0–100 puanlama ve geri alınabilir Polkit uygulama/geri alma (`--apply-hardening`, `--rollback-hardening`).
11. OpSec Meta Veri Stüdyosu v2: JPEG, PNG, WebP, SVG (aktif `<script`/`javascript:` engelli) ve PDF (`xref` ofsetlerini koruyan) dosyalarından kayıpsız meta veri temizleme ve Wayland pano temizleme (`--scrub-clipboard`).

---

## Gereksinimler

- cargo ve rustc (kaynaktan derleme için)
- quickshell, polkit, libnotify, networkmanager, systemd, nftables, iproute2
- İsteğe bağlı: arch-audit (CVE verisi), pacman-contrib (`checkupdates`), zenity (dosya seçici), wl-clipboard (pano temizleme)

---

## Kurulum ve Derleme

```bash
omarchy plugin add https://github.com/ozdil/omarchy-security-sentinel.git
cd ~/.config/omarchy/plugins/ozdil.security-sentinel
cargo build --release --locked
install -m 755 target/release/sentinel-engine ./sentinel-engine
```

Başkasına ait süreçlere müdahale, USB engelleme ve ağ karartması için root'a ait motor ve polkit politikası gerekir (paket ikisini de kurar). Kaynaktan kurulumda:

```bash
sudo install -Dm755 target/release/sentinel-engine /usr/bin/sentinel-engine
sudo install -Dm644 assets/io.omarchy.sentinel.policy /usr/share/polkit-1/actions/io.omarchy.sentinel.policy
```

Bunlar olmadan izleme çalışır; bu işlemler ise genel bir `pkexec kill` yerine açıklamalı bir hatayla reddedilir.

Arch paketi: `makepkg -si` motoru, polkit politikasını ve eklentiyi `/usr/share/omarchy-security-sentinel` altına kurar. Omarchy eklentileri yalnızca kullanıcı yapılandırmasından yüklediği için bir kez bağlayın:

```bash
ln -s /usr/share/omarchy-security-sentinel ~/.config/omarchy/plugins/ozdil.security-sentinel
omarchy plugin enable ozdil.security-sentinel
```

---

## Doğrulama ve Testler

```bash
# Birim ve çekirdek testlerini çalıştırın
cargo test

# Omarchy eklenti doğrulamasını çalıştırın
omarchy plugin validate .
```
