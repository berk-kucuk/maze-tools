"""maze_i18n — tiny self-contained translation layer for Maze GUI apps.

English is the source language. The other languages are the ones the Maze
website offers (LANGUAGES below). `tr(text)` returns the active language's
string when a translation exists, otherwise the English source unchanged — a
missing entry never breaks a window, it just shows English.

Turkish lives in this file (_TR, the original second language); every other
language is a JSON object {english: translation} in ./i18n/<code>.json next to
this module, loaded on first use. No Qt dependency, so shared libs
(maze_status) can import it freely. The choice is persisted to
~/.config/maze/language as a code or "system"; without a file, or with
"system", the system locale picks the language.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

_CONFIG = Path(os.path.expanduser("~/.config/maze/language"))
_DIR = Path(__file__).resolve().parent / "i18n"
_lang: str | None = None

# (code, native name, English name, script group) — the website's list/order.
LANGUAGES: tuple[tuple[str, str, str, str], ...] = (
    ("en", "English", "English", "Latin"),
    ("tr", "Türkçe", "Turkish", "Latin"),
    ("az", "Azərbaycanca", "Azerbaijani", "Latin"),
    ("de", "Deutsch", "German", "Latin"),
    ("es", "Español", "Spanish", "Latin"),
    ("fr", "Français", "French", "Latin"),
    ("it", "Italiano", "Italian", "Latin"),
    ("pt_BR", "Português (Brasil)", "Portuguese (Brazil)", "Latin"),
    ("nl", "Nederlands", "Dutch", "Latin"),
    ("pl", "Polski", "Polish", "Latin"),
    ("id", "Bahasa Indonesia", "Indonesian", "Latin"),
    ("vi", "Tiếng Việt", "Vietnamese", "Latin"),
    ("ru", "Русский", "Russian", "Cyrillic"),
    ("uk", "Українська", "Ukrainian", "Cyrillic"),
    ("ar", "العربية", "Arabic", "Arabic"),
    ("fa", "فارسی", "Persian", "Arabic"),
    ("hi", "हिन्दी", "Hindi", "Devanagari"),
    ("zh_CN", "简体中文", "Chinese (Simplified)", "Chinese, Japanese, Korean"),
    ("zh_TW", "繁體中文", "Chinese (Traditional)", "Chinese, Japanese, Korean"),
    ("ja", "日本語", "Japanese", "Chinese, Japanese, Korean"),
    ("ko", "한국어", "Korean", "Chinese, Japanese, Korean"),
)
SUPPORTED: tuple[str, ...] = tuple(code for code, *_ in LANGUAGES)
RTL: frozenset[str] = frozenset({"ar", "fa"})
_CANON = {c.lower(): c for c in SUPPORTED}
_tables: dict[str, dict[str, str]] = {}


def normalize(code: str | None) -> str | None:
    """A supported code for `code` (any case, '-' or '_', locale suffixes), or
    None. pt → pt_BR, zh / zh_SG → zh_CN, zh_HK / zh_MO → zh_TW."""
    if not code:
        return None
    c = code.strip().split(".", 1)[0].split("@", 1)[0].replace("-", "_").lower()
    if c in _CANON:
        return _CANON[c]
    if c in ("zh_hk", "zh_mo", "zh_hant"):
        return "zh_TW"
    if c in ("zh", "zh_sg", "zh_hans"):
        return "zh_CN"
    base = c.split("_", 1)[0]
    if base == "pt":
        return "pt_BR"
    if base == "zh":
        return "zh_CN"
    return _CANON.get(base)


def system_language() -> str:
    """The first supported language in the user's locale settings, else en."""
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var, "")
        if val and val not in ("C", "POSIX") and not val.startswith("C."):
            return normalize(val) or "en"
    for val in os.environ.get("LANGUAGE", "").split(":"):
        code = normalize(val)
        if code:
            return code
    return "en"


SYSTEM = "system"
_setting: str | None = None


def language_setting() -> str:
    """What the user chose: "system" (the default, also when nothing was
    chosen yet) or a language code."""
    global _setting
    if _setting is None:
        try:
            _setting = normalize(_CONFIG.read_text()) or SYSTEM
        except Exception:  # noqa: BLE001 — no saved choice yet
            _setting = SYSTEM
    return _setting


def current_language() -> str:
    """The language windows are shown in."""
    global _lang
    if _lang is None:
        setting = language_setting()
        _lang = system_language() if setting == SYSTEM else setting
    return _lang


def set_language(lang: str) -> None:
    """Save a choice: a language code, or "system" to follow the system's
    language again."""
    global _lang, _setting
    _setting = SYSTEM if lang == SYSTEM else (normalize(lang) or SYSTEM)
    _lang = system_language() if _setting == SYSTEM else _setting
    try:
        _CONFIG.parent.mkdir(parents=True, exist_ok=True)
        _CONFIG.write_text(_setting)
    except Exception:  # noqa: BLE001
        pass


def is_rtl(lang: str | None = None) -> bool:
    return (lang or current_language()) in RTL


def native_name(code: str) -> str:
    for c, native, _en, _g in LANGUAGES:
        if c == code:
            return native
    return code


def _table(lang: str) -> dict[str, str]:
    if lang == "tr":
        return _TR
    t = _tables.get(lang)
    if t is None:
        try:
            data = json.loads((_DIR / f"{lang}.json").read_text(encoding="utf-8"))
            t = {k: v for k, v in data.items()
                 if isinstance(k, str) and isinstance(v, str) and v}
        except Exception:  # noqa: BLE001 — a missing file means English
            t = {}
        _tables[lang] = t
    return t


def tr(text: str) -> str:
    lang = current_language()
    if lang == "en":
        return text
    return _table(lang).get(text, text)


# English source string → Turkish. Proper nouns (AppArmor, Tor,
# Ollama, firewalld, auditd, fail2ban, GPU/CPU, sysctl…) are intentionally left
# untranslated. Strings with {placeholders} are .format()-ed by the caller.
_TR: dict[str, str] = {
    # -- shared widgets / states ------------------------------------------
    "Copy": "Kopyala",
    "Copied": "Kopyalandı",
    "Active": "Etkin",
    "Inactive": "Devre dışı",
    "Not available": "Mevcut değil",
    "Running": "Çalışıyor",
    "Stopped": "Durduruldu",
    "Stopped (start when needed)": "Durduruldu (gerekince başlat)",
    "Enabled": "Etkin",
    "Disabled": "Devre dışı",
    "Ready": "Hazır",
    "Pass": "Geçti",
    "Fail": "Başarısız",
    "On": "Açık",
    "Off": "Kapalı",
    "Refresh": "Yenile",
    "Close": "Kapat",
    "Language": "Dil",
    # -- live metric labels ----------------------------------------------
    "Memory": "Bellek",
    "Disk": "Disk",
    # -- network labels / values -----------------------------------------
    "Local IP": "Yerel IP",
    "Interface": "Arayüz",
    "Wi-Fi": "Wi-Fi",
    "VPN": "VPN",
    "Tor": "Tor",
    "DNS": "DNS",
    "MAC randomisation": "MAC rastgeleleştirme",
    "Connected ({iface})": "Bağlı ({iface})",
    "Not connected": "Bağlı değil",
    "Reachable (127.0.0.1:9050)": "Erişilebilir (127.0.0.1:9050)",
    "Not running": "Çalışmıyor",
    # -- gpu / facts ------------------------------------------------------
    "{driver} driver": "{driver} sürücüsü",
    "GPU driver: unknown": "GPU sürücüsü: bilinmiyor",
    # -- hardening checks -------------------------------------------------
    "{label} active": "{label} etkin",
    "Secure Boot enabled": "Güvenli Önyükleme etkin",
    "Kernel/network hardening (sysctl)": "Çekirdek/ağ sıkılaştırma (sysctl)",
    "VPN or Tor active": "VPN veya Tor etkin",
    "VPN active": "VPN etkin",
    # -- Control Center: shell / nav -------------------------------------
    "Control Center": "Kontrol Merkezi",
    "Overview": "Genel Bakış",
    "Security": "Güvenlik",
    "Privacy": "Gizlilik",
    "Network": "Ağ",
    "AI": "Yapay Zekâ",
    "Hardening": "Sıkılaştırma",
    "Maintenance": "Bakım",
    "Actions are shown as commands — copy and run them in a terminal.":
        "İşlemler komut olarak gösterilir — kopyalayıp bir terminalde çalıştırın.",
    # -- Control Center: Overview ----------------------------------------
    "A live snapshot of your Maze system.":
        "Maze sisteminizin canlı bir görünümü.",
    "Hardware & system": "Donanım ve sistem",
    "Security services": "Güvenlik servisleri",
    "Hardening score": "Sıkılaştırma puanı",
    "Local AI (Ollama)": "Yerel YZ (Ollama)",
    # -- Control Center: Security ----------------------------------------
    "Live state of the Maze defensive services. To change a service, copy "
    "its command and run it in a terminal.":
        "Maze savunma servislerinin canlı durumu. Bir servisi değiştirmek için "
        "komutunu kopyalayıp bir terminalde çalıştırın.",
    "Secure Boot": "Güvenli Önyükleme",
    "Start all security services": "Tüm güvenlik servislerini başlat",
    "Enable them at every boot": "Her açılışta etkinleştir",
    "Open the firewall configuration": "Güvenlik duvarı yapılandırmasını aç",
    # -- Control Center: Privacy -----------------------------------------
    "Anonymity controls. MAC randomisation hides your hardware identity; "
    "Tor routes traffic anonymously.":
        "Anonimlik denetimleri. MAC rastgeleleştirme donanım kimliğinizi "
        "gizler; Tor trafiği anonim olarak yönlendirir.",
    "Tor service": "Tor servisi",
    "Randomise your MAC address now": "MAC adresinizi şimdi rastgeleleştirin",
    "View MAC change logs": "MAC değişim günlüklerini görüntüle",
    "Start Tor": "Tor'u başlat",
    # -- Control Center: Network -----------------------------------------
    "Your connection and anonymity at a glance. Every check is local — "
    "Maze never contacts an external service to gather this.":
        "Bağlantınız ve anonimliğiniz bir bakışta. Her kontrol yereldir — "
        "Maze bunu toplamak için hiçbir dış servise bağlanmaz.",
    "Open Proton VPN": "Proton VPN'i aç",
    "Browse anonymously with Tor": "Tor ile anonim gezin",
    # -- Control Center: AI ----------------------------------------------
    "Artificial Intelligence": "Yapay Zekâ",
    "Run large language models locally and offline with Ollama.":
        "Ollama ile büyük dil modellerini yerel ve çevrimdışı çalıştırın.",
    "Ollama service": "Ollama servisi",
    "Installed models": "Yüklü modeller",
    "Pull a model": "Bir model indir",
    "Chat with a model": "Bir modelle sohbet et",
    "Remove a model": "Bir modeli kaldır",
    # -- Control Center: Hardening ---------------------------------------
    "How locked down this system is right now, scored across Maze's core "
    "defences.":
        "Bu sistemin şu anda ne kadar sıkılaştırıldığı, Maze'in temel "
        "savunmaları üzerinden puanlanmış.",
    "Security score": "Güvenlik puanı",
    "{passed} of {total} checks passed": "{total} kontrolden {passed} tanesi geçti",
    # -- Control Center: Maintenance -------------------------------------
    "Keep Maze healthy and up to date. Copy a command and run it when ready.":
        "Maze'i sağlıklı ve güncel tutun. Bir komutu kopyalayıp hazır "
        "olduğunuzda çalıştırın.",
    "Update the whole system": "Tüm sistemi güncelle",
    "Update firmware": "Ürün yazılımını güncelle",
    "Antivirus scan of your home folder": "Ev klasörünüzü virüs taraması yap",
    "Rootkit check": "Rootkit kontrolü",
    "Security audit": "Güvenlik denetimi",
    "Clean old package cache": "Eski paket önbelleğini temizle",
    # -- Welcome: shell / nav --------------------------------------------
    "Welcome": "Karşılama",
    "System": "Sistem",
    "Software": "Yazılım",
    "Updates": "Güncellemeler",
    "Visit Website": "Web Sitesini Ziyaret Et",
    "Got it": "Anladım",
    # -- Welcome: home ----------------------------------------------------
    "Welcome to Maze Linux": "Maze Linux'a Hoş Geldiniz",
    "A fully loaded Arch desktop, ready for security, privacy and AI. "
    "Use the tabs on the left to inspect your system, or click a card "
    "below to learn more.":
        "Güvenlik, gizlilik ve yapay zekâ için hazır, eksiksiz bir Arch "
        "masaüstü. Sisteminizi incelemek için soldaki sekmeleri kullanın "
        "veya daha fazlasını öğrenmek için aşağıdaki bir karta tıklayın.",
    "AppArmor, firewalld, Maze Guard.": "AppArmor, firewalld, Maze Guard.",
    "Maze ships with layered defences, on by default. AppArmor confines "
    "apps so they can only touch what they need, firewalld manages your "
    "network zones, and Maze Guard watches your network for attacks — "
    "so a compromised app can do far less harm.":
        "Maze, varsayılan olarak açık katmanlı savunmalarla gelir. AppArmor "
        "uygulamaları yalnızca ihtiyaç duyduklarına erişecek şekilde sınırlar, "
        "firewalld ağ bölgelerinizi yönetir ve Maze Guard ağınızı saldırılara "
        "karşı izler — böylece ele geçirilmiş bir uygulama çok daha az zarar "
        "verebilir.",
    "Tor, MAC randomisation, hardened apps.":
        "Tor, MAC rastgeleleştirme, sıkılaştırılmış uygulamalar.",
    "Stay anonymous by design. The Tor Browser routes your traffic "
    "through the Tor network, MAC address randomisation hides your "
    "hardware identity on every network you join, and privacy-respecting "
    "applications come preconfigured out of the box.":
        "Tasarım gereği anonim kalın. Tor Browser trafiğinizi Tor ağı "
        "üzerinden yönlendirir, MAC adresi rastgeleleştirme katıldığınız her "
        "ağda donanım kimliğinizi gizler ve gizliliğe saygılı uygulamalar "
        "kutudan çıktığı gibi önceden yapılandırılmış gelir.",
    "Local LLMs with Ollama, fully offline.":
        "Ollama ile yerel LLM'ler, tamamen çevrimdışı.",
    "Run powerful large language models entirely on your own machine "
    "with Ollama. Nothing is sent to the cloud and no data ever leaves "
    "your computer. Once a model is downloaded it works completely "
    "offline — private AI that's yours alone.":
        "Ollama ile güçlü büyük dil modellerini tamamen kendi makinenizde "
        "çalıştırın. Buluta hiçbir şey gönderilmez ve hiçbir veri "
        "bilgisayarınızdan ayrılmaz. Bir model indirildikten sonra tamamen "
        "çevrimdışı çalışır — yalnızca size ait özel yapay zekâ.",
    "Install thousands of apps with Discover.":
        "Discover ile binlerce uygulama kurun.",
    "Discover is the graphical app store for your desktop. Browse and "
    "install thousands of applications from the Arch repositories and "
    "Flatpak with a single click — no terminal required.":
        "Discover, masaüstünüz için grafik uygulama mağazasıdır. Arch "
        "depolarından ve Flatpak'ten binlerce uygulamaya göz atın ve tek "
        "tıklamayla kurun — terminal gerekmez.",
    "Keep your rolling-release system current.":
        "Yuvarlanan sürüm sisteminizi güncel tutun.",
    "Maze is a rolling release built on Arch Linux, so you always get "
    "the latest software without ever reinstalling. Updating regularly "
    "is the best way to stay secure.":
        "Maze, Arch Linux üzerine kurulu bir yuvarlanan sürümdür; böylece "
        "yeniden kurulum yapmadan her zaman en yeni yazılıma sahip olursunuz. "
        "Düzenli güncelleme, güvende kalmanın en iyi yoludur.",
    "Inspect your hardware and services.":
        "Donanımınızı ve servislerinizi inceleyin.",
    "The System tab shows your live hardware details and the running "
    "state of every Maze security service, with a first-steps checklist "
    "to help you get going.":
        "Sistem sekmesi, canlı donanım ayrıntılarınızı ve her Maze güvenlik "
        "servisinin çalışma durumunu, başlamanıza yardımcı olacak bir ilk "
        "adımlar listesiyle birlikte gösterir.",
    # -- Welcome: pages ---------------------------------------------------
    "These defensive services are installed and enabled on Maze by "
    "default. Below is their live state on this system.":
        "Bu savunma servisleri Maze'de varsayılan olarak kurulu ve etkindir. "
        "Aşağıda bu sistemdeki canlı durumları yer alır.",
    "Status unavailable.": "Durum bilgisi alınamadı.",
    "Maze is built to keep you anonymous. Tor is available for anonymous "
    "browsing, and your hardware MAC address is randomised on every "
    "network you join.":
        "Maze sizi anonim tutmak için tasarlanmıştır. Anonim gezinme için Tor "
        "mevcuttur ve donanım MAC adresiniz katıldığınız her ağda "
        "rastgeleleştirilir.",
    "Ollama lets you run large language models locally and offline. "
    "Pull a model from a terminal with, for example, `ollama run llama3`.":
        "Ollama, büyük dil modellerini yerel ve çevrimdışı çalıştırmanızı "
        "sağlar. Bir terminalden, örneğin `ollama run llama3` ile model indirin.",
    "No models installed yet — pull one to get started.":
        "Henüz model yüklü değil — başlamak için bir tane indirin.",
    "First steps": "İlk adımlar",
    "Explore your security tools in the Security tab":
        "Güvenlik araçlarınızı Güvenlik sekmesinde keşfedin",
    "Pull a local AI model: ollama run llama3":
        "Yerel bir YZ modeli indirin: ollama run llama3",
    "Pick a wallpaper (right-click the desktop)":
        "Bir duvar kâğıdı seçin (masaüstüne sağ tıklayın)",
    "Update your system to the latest packages":
        "Sisteminizi en yeni paketlere güncelleyin",
    "Visit the Maze website to learn more":
        "Daha fazlası için Maze web sitesini ziyaret edin",
    # -- Welcome: tips ----------------------------------------------------
    "Tip: Your MAC address is randomised on every network for privacy.":
        "İpucu: MAC adresiniz gizlilik için her ağda rastgeleleştirilir.",
    "Tip: Run local AI models fully offline with `ollama run <model>`.":
        "İpucu: Yerel YZ modellerini `ollama run <model>` ile tamamen "
        "çevrimdışı çalıştırın.",
    "Tip: Maze is a rolling release — update regularly to stay secure.":
        "İpucu: Maze yuvarlanan bir sürümdür — güvende kalmak için düzenli "
        "güncelleyin.",
    "Tip: Find thousands more apps in Discover, no terminal required.":
        "İpucu: Discover'da binlerce uygulama daha bulun, terminal gerekmez.",
    "Tip: Press Esc to close this window.":
        "İpucu: Bu pencereyi kapatmak için Esc'ye basın.",
    # -- kernel switcher (maze-kernel) ------------------------------------
    "Kernel Switcher": "Çekirdek Değiştirici",
    "Install, remove and choose which kernel boots.":
        "Çekirdek kurun, kaldırın ve hangisinin açılacağını seçin.",
    "Currently running": "Şu an çalışan",
    "Default": "Varsayılan",
    "Installed": "Kurulu",
    "Available": "Kurulabilir",
    "Install": "Kur",
    "Remove": "Kaldır",
    "Set as default": "Varsayılan yap",
    "unknown": "bilinmiyor",
    "Working…": "Çalışıyor…",
    "Authorising…": "Yetkilendiriliyor…",
    "Running…": "Çalışıyor…",
    "Installing {pkg}…": "{pkg} kuruluyor…",
    "Removing {pkg}…": "{pkg} kaldırılıyor…",
    "Setting {pkg} as default…": "{pkg} varsayılan yapılıyor…",
    "Completed successfully.": "Başarıyla tamamlandı.",
    "Finished with errors.": "Hatalarla tamamlandı.",
    "Could not start the privileged helper (authorisation cancelled?).":
        "Yetkili yardımcı başlatılamadı (yetkilendirme iptal mi edildi?).",
    "Could not start pkexec — is polkit installed?":
        "pkexec başlatılamadı — polkit kurulu mu?",
    "Authorisation was cancelled or denied — nothing was changed.":
        "Yetkilendirme iptal edildi ya da reddedildi — hiçbir şey değiştirilmedi.",
    "Cancelled.": "İptal edildi.",
    "Default · auto": "Varsayılan · otomatik",
    "Always boot the newest kernel": "Her zaman en yeni çekirdeği aç",
    "Clear the pinned default ({pkg}); the newest installed kernel will "
    "boot from now on.":
        "Sabitlenmiş varsayılanı ({pkg}) kaldırır; bundan sonra kurulu en "
        "yeni çekirdek açılır.",
    "Switching to the newest kernel…": "En yeni çekirdeğe geçiliyor…",
    "Boots next": "Sonraki açılış",
    "pinned by you": "sizin tarafınızdan sabitlendi",
    "automatic: newest installed": "otomatik: kurulu en yeni",
    "Use newest": "En yeniyi kullan",
    "Kernels": "Çekirdekler",
    "{n} installed": "{n} kurulu",
    # -- hardware privacy (maze-hardware) --------------------------------
    "Hardware privacy": "Donanım gizliliği",
    "Kernel-level kill switches — no physical switch needed.":
        "Çekirdek düzeyinde kapatma anahtarları — fiziksel düğme gerekmez.",
    "Webcam": "Kamera",
    "Microphone": "Mikrofon",
    "USB ports": "USB portları",
    "Unloads the camera driver and keeps it from loading again.":
        "Kamera sürücüsünü kaldırır ve yeniden yüklenmesini engeller.",
    "Mutes every audio capture input.": "Tüm ses giriş kaynaklarını susturur.",
    "rfkill block (persists across reboot).":
        "rfkill ile engellenir (yeniden başlatmada da kalır).",
    "USBGuard blocks NEW devices (current ones keep working).":
        "USBGuard YENİ aygıtları engeller (takılı olanlar çalışmaya devam eder).",
    "Blocked": "Engelli",
    "Not present": "Yok",
    "Unknown": "Bilinmiyor",
    "Block": "Engelle",
    "Allow": "İzin ver",
    "Done.": "Tamam.",
    "Applying…": "Uygulanıyor…",
    "Allowed": "İzinli",
    "Privacy status": "Gizlilik durumu",
    "Unknown — maze-switchd is not answering": "Bilinmiyor — maze-switchd yanıt vermiyor",
    "Everything is allowed": "Hepsine izin verildi",
    "Everything is blocked": "Hepsi engellendi",
    "{n} of {total} blocked": "{total} aygıttan {n} tanesi engelli",
    "Block camera & mic": "Kamera ve mikrofonu engelle",
    "Devices": "Aygıtlar",
    "Blocking Wi-Fi or Bluetooth survives a reboot. "
    "The camera stays off until you allow it again.":
        "Wi-Fi ve Bluetooth engeli yeniden başlatmada da kalır. Kamera, siz "
        "yeniden izin verene kadar kapalı kalır.",
    "The camera is in use by an app. Close it and try again.":
        "Kamera bir uygulama tarafından kullanılıyor. Uygulamayı kapatıp tekrar deneyin.",
    "USBGuard is not installed, so USB cannot be locked.":
        "USBGuard kurulu değil, bu yüzden USB kilitlenemiyor.",
    "Could not build the allow-list for the connected USB devices — nothing "
    "was changed.":
        "Takılı USB aygıtları için izin listesi oluşturulamadı — hiçbir şey "
        "değiştirilmedi.",
    "Refused: switches only work for the user at this machine (a member of "
    "the 'maze' group, local session).":
        "Reddedildi: anahtarlar yalnızca bu makinenin başındaki kullanıcı için "
        "çalışır ('maze' grubunun üyesi, yerel oturum).",
    "The broker rejected the request.": "Aracı servis isteği reddetti.",
    "The change did not take effect — the device is unchanged.":
        "Değişiklik uygulanamadı — aygıt olduğu gibi kaldı.",
    "maze-switchd is not running. Start it with: sudo systemctl enable --now "
    "maze-switchd":
        "maze-switchd çalışmıyor. Başlatmak için: sudo systemctl enable --now "
        "maze-switchd",
    "Unexpected answer from maze-switchd: {r}":
        "maze-switchd'den beklenmeyen yanıt: {r}",
    "Vanilla · Stable": "Standart · Kararlı",
    "Long-Term Support": "Uzun Süreli Destek",
    "Performance · Desktop": "Performans · Masaüstü",
    "Security · Mitigations": "Güvenlik · Önlemler",
    "Installing a kernel builds and signs a Secure-Boot image "
    "automatically. Keep your system updated with pacman -Syu.":
        "Bir çekirdek kurmak, Güvenli Önyükleme görüntüsünü otomatik olarak "
        "oluşturup imzalar. Sisteminizi pacman -Syu ile güncel tutun.",
    "The default Arch kernel. Newest features and the widest "
    "hardware support. Kept as the safe fallback.":
        "Varsayılan Arch çekirdeği. En yeni özellikler ve en geniş donanım "
        "desteği. Güvenli yedek olarak tutulur.",
    "An older, extra-stable kernel with long-term support. The "
    "reliable choice for servers and troubleshooting.":
        "Uzun süreli desteğe sahip, daha eski ve çok kararlı bir çekirdek. "
        "Sunucular ve sorun giderme için güvenilir seçim.",
    "Tuned by the Zen project for a snappier, lower-latency "
    "desktop. Great for daily driving and gaming.":
        "Zen projesi tarafından daha akıcı, düşük gecikmeli bir masaüstü için "
        "ayarlandı. Günlük kullanım ve oyun için harika.",
    "A security-focused kernel with extra exploit mitigations and "
    "a hardened configuration. Fits Maze's threat model.":
        "Ekstra istismar önlemleri ve sıkılaştırılmış yapılandırmaya sahip, "
        "güvenlik odaklı bir çekirdek. Maze'in tehdit modeline uyar.",
    # -- Control Center 2.3: components, health, actions ------------------
    "Maze": "Maze",
    "Today": "Bugün",
    "Yesterday": "Dün",
    "{n} days ago": "{n} gün önce",
    "Enable BlackArch repository (pentest tools)": "BlackArch deposunu etkinleştir (sızma testi araçları)",
    "Cancelled or not authorised.": "İptal edildi ya da yetki verilmedi.",
    "Available updates": "Mevcut güncellemeler",
    "Open Control Center": "Kontrol Merkezi'ni aç",
    "Quit": "Çık",
    "The network sees a randomised address.": "Ağ rastgele bir adres görüyor.",
    "The network sees this device's real hardware address.": "Ağ bu cihazın gerçek donanım adresini görüyor.",
    "Show": "Göster",
    "Only your own session's messages are readable.": "Yalnızca kendi oturumunuzun iletileri okunabiliyor.",
    "Buttons ask for your password when needed; risky changes are commands to copy.": "Düğmeler gerektiğinde parolanızı sorar; riskli değişiklikler kopyalanacak komut olarak verilir.",
    "Could not start the command.": "Komut başlatılamadı.",
    "Stop": "Durdur",
    "Start": "Başlat",
    "Open": "Aç",
    "Snapshot created.": "Anlık görüntü oluşturuldu.",
    "DNS queries are bypassing the VPN.": "DNS sorguları VPN'i atlıyor.",
    "Maze Control Center — attention": "Maze Kontrol Merkezi — dikkat",
    "CPU": "CPU",
    "GPU": "GPU",
    "Last update": "Son güncelleme",
    "Needs attention": "Dikkat gerektirenler",
    "View": "Görüntüle",
    "Maze components": "Maze bileşenleri",
    "Maze's own security and privacy tools: their state, version and a shortcut to each.": "Maze'in kendi güvenlik ve gizlilik araçları: durumları, sürümleri ve her birine kısayol.",
    "Live state of the defensive services. Starting or stopping one asks for your password where the system policy requires it.": "Savunma servislerinin canlı durumu. Bir servisi başlatmak ya da durdurmak, sistem politikası gerektiriyorsa parolanızı sorar.",
    "Start and enable all": "Hepsini başlat ve etkinleştir",
    "NetworkManager is set to randomise; reconnect to apply.": "NetworkManager rastgele adres kullanacak şekilde ayarlı; uygulamak için yeniden bağlanın.",
    "Camera": "Kamera",
    "Listening services": "Dinleyen servisler",
    "system service": "sistem servisi",
    "this computer only": "yalnızca bu bilgisayar",
    "reachable from the network ({addr})": "ağdan erişilebilir ({addr})",
    "Fix": "Düzelt",
    "System health": "Sistem sağlığı",
    "Services, the journal, drives and battery — read without administrator rights.": "Servisler, günlük, diskler ve pil — yönetici yetkisi olmadan okunur.",
    "Errors in this boot's journal": "Bu açılışın günlüğündeki hatalar",
    "Errors since boot": "Açılıştan beri hatalar",
    "Diagnostics": "Tanılama",
    "Run": "Çalıştır",
    "Run as administrator": "Yönetici olarak çalıştır",
    "Last full system update": "Son tam sistem güncellemesi",
    "Scans and cleanup": "Taramalar ve temizlik",
    "Background monitoring": "Arka planda izleme",
    "Turn off": "Kapat",
    "Turn on": "Aç",
    "Watch in the background": "Arka planda izle",
    "Finished (exit code {code}).": "Tamamlandı (çıkış kodu {code}).",
    "Everything looks good": "Her şey yolunda görünüyor",
    "Not set up": "Kurulmamış",
    "Secure Boot chain validly signed": "Secure Boot zinciri geçerli şekilde imzalı",
    "Chain not signed": "Zincir imzalı değil",
    "Firewall settings": "Güvenlik duvarı ayarları",
    "Zones, ports and services of firewalld.": "firewalld bölgeleri, portları ve servisleri.",
    "Hardware kill switches": "Donanım kapatma anahtarları",
    "Change kill switches": "Kapatma anahtarlarını değiştir",
    "Block or allow devices in Maze Hardware.": "Maze Hardware'de cihazları engelleyin ya da izin verin.",
    "Nothing is listening": "Dinleyen bir şey yok",
    "SSH server": "SSH sunucusu",
    "SSH server is OFF by default (an installed desktop should not expose one). Enable it only if you need to reach this machine remotely.": "SSH sunucusu varsayılan olarak KAPALIDIR (kurulu bir masaüstü bunu dışarı açmamalı). Yalnızca bu makineye uzaktan erişmeniz gerekiyorsa etkinleştirin.",
    "Disable SSH server": "SSH sunucusunu devre dışı bırak",
    "Enable SSH server": "SSH sunucusunu etkinleştir",
    "Maze's local assistant, powered by Ollama.": "Maze'in Ollama ile çalışan yerel asistanı.",
    "No models installed yet.": "Henüz kurulu model yok.",
    "Installed models ({n})": "Kurulu modeller ({n})",
    "Details": "Ayrıntılar",
    "No failed services": "Başarısız servis yok",
    "Failed": "Başarısız",
    "Drives (SMART)": "Diskler (SMART)",
    "Battery": "Pil",
    "Healthy": "Sağlıklı",
    "Failing": "Arızalı",
    "{h} power-on hours": "{h} çalışma saati",
    "Charge {p}%": "Şarj %{p}",
    "{n} cycles": "{n} döngü",
    "Health {p}%": "Sağlık %{p}",
    "Charging": "Şarj oluyor",
    "Discharging": "Deşarj oluyor",
    "Full": "Dolu",
    "Not charging": "Şarj olmuyor",
    "Check for updates": "Güncellemeleri denetle",
    "Checking for updates…": "Güncellemeler denetleniyor…",
    "Needs the pacman-contrib package.": "pacman-contrib paketi gerekli.",
    "Check now": "Şimdi denetle",
    "The check failed — are you online?": "Denetim başarısız oldu — internete bağlı mısınız?",
    "Asks the Maze mirrors; nothing else is sent.": "Maze yansılarına sorar; başka hiçbir şey gönderilmez.",
    "{n} update(s) available": "{n} güncelleme mevcut",
    "The system is up to date": "Sistem güncel",
    "Snapshots": "Anlık görüntüler",
    "Automatic snapshots before updates": "Güncellemelerden önce otomatik anlık görüntü",
    "Last snapshot activity: {when}": "Son anlık görüntü etkinliği: {when}",
    "Manual snapshot": "Elle anlık görüntü",
    "Take snapshot now": "Şimdi anlık görüntü al",
    "List": "Listele",
    "Asks for the administrator password.": "Yönetici parolasını sorar.",
    "Keeps a tray icon and alerts you when a security service stops, a service fails or DNS leaks past the VPN.": "Sistem tepsisinde bir simge tutar; bir güvenlik servisi durduğunda, bir servis çöktüğünde ya da DNS VPN dışına sızdığında sizi uyarır.",
    "No system tray is available in this session.": "Bu oturumda sistem tepsisi yok.",
    "Start at login": "Oturum açılınca başlat",
    "Starts hidden in the tray.": "Tepside gizli olarak başlar.",
    "Refreshing…": "Yenileniyor…",
    "Reading system status…": "Sistem durumu okunuyor…",
    "{app} is not installed.": "{app} kurulu değil.",
    "Failed: {units}": "Başarısız: {units}",
    "{name} has stopped.": "{name} durdu.",
    "The action failed.": "İşlem başarısız oldu.",
    "Full read-only health check; prints the command that fixes each finding.": "Salt okunur tam sağlık denetimi; her bulgu için düzelten komutu yazar.",
    "Checks the installed system against what Maze should have set up. Read-only.": "Kurulu sistemi Maze'in kurması gerekenle karşılaştırır. Salt okunur.",
    "{n} failed service(s): {units}": "{n} başarısız servis: {units}",
    "Last full system update was {n} days ago": "Son tam sistem güncellemesi {n} gün önceydi",
    "{n} service(s) reachable from the network": "Ağdan erişilebilen {n} servis",
    "…and {n} more.": "…ve {n} tane daha.",
    "{n} service(s) stopped": "{n} servis durmuş",
    "Turn Maze Cloak off? Your real MAC address will be used again.": "Maze Cloak kapatılsın mı? Gerçek MAC adresiniz yeniden kullanılacak.",
    "Stop {name}? It stays off until you start it again or reboot.": "{name} durdurulsun mu? Yeniden başlatana ya da bilgisayarı yeniden açana kadar kapalı kalır.",
    "Open {app}": "Aç: {app}",
    "Check failed: {label}": "Denetim başarısız: {label}",
    "Drive problem: {model}": "Disk sorunu: {model}",
    "Rotation: {v}": "Döngü: {v}",
    "Paused: {v}": "Duraklatıldı: {v}",
    "This page could not be shown: {err}": "Bu sayfa gösterilemedi: {err}",
    "Kernel and network settings that block common exploits and spoofed traffic.": "Yaygın istismarları ve sahte trafiği engelleyen çekirdek ve ağ ayarları.",
    "AppArmor confines programs to the files and capabilities they need, so a compromised app cannot read the rest of your system.": "AppArmor programları ihtiyaç duydukları dosya ve yetkilerle sınırlar; ele geçirilen bir uygulama sistemin geri kalanını okuyamaz.",
    "The firewall blocks unsolicited connections from the network to services on this machine.": "Güvenlik duvarı, ağdan bu makinedeki servislere gelen istenmeyen bağlantıları engeller.",
    "auditd records security-relevant events; Maze Sentinel's watches depend on it.": "auditd güvenlikle ilgili olayları kaydeder; Maze Sentinel'in izlemeleri buna dayanır.",
    "Maze Guard watches the network for MITM, rogue devices and firewall changes.": "Maze Guard ağı MITM, yabancı cihazlar ve güvenlik duvarı değişiklikleri için izler.",
    "Qlam scans downloads and files for malware in the background.": "Qlam indirmeleri ve dosyaları arka planda zararlı yazılıma karşı tarar.",
    "Maze Cloak rotates your MAC address so networks cannot track this device.": "Maze Cloak MAC adresinizi değiştirir; ağlar bu cihazı izleyemez.",
    "Maze Sentinel alerts you when sensitive system files change.": "Maze Sentinel hassas sistem dosyaları değiştiğinde sizi uyarır.",
    "A random MAC address stops Wi-Fi networks and shops from recognising this device each time it connects.": "Rastgele MAC adresi, Wi-Fi ağlarının ve mağazaların bu cihazı her bağlanışta tanımasını engeller.",
    "A VPN hides your traffic and real IP address from the local network and your internet provider.": "VPN trafiğinizi ve gerçek IP adresinizi yerel ağdan ve internet sağlayıcınızdan gizler.",
    "Secure Boot stops a tampered bootloader or kernel from starting. It is switched on in the firmware setup.": "Secure Boot, kurcalanmış bir önyükleyicinin ya da çekirdeğin başlamasını engeller. Ürün yazılımı (BIOS/UEFI) ayarlarından açılır.",
    "If the boot files are not signed with this machine's key, turning Secure Boot on will stop the system from booting.": "Önyükleme dosyaları bu makinenin anahtarıyla imzalı değilse Secure Boot'u açmak sistemin açılmasını engeller.",
    "Not in effect: {keys}": "Etkin değil: {keys}",
    "DNS leak": "DNS sızıntısı",
    "No DNS leak": "DNS sızıntısı yok",
    "DNS queries that bypass the VPN reveal every site you visit to the local network.": "VPN'i atlayan DNS sorguları, ziyaret ettiğiniz her siteyi yerel ağa açık eder.",
    "Queries bypass the VPN via {iface}": "Sorgular {iface} üzerinden VPN'i atlıyor",
    "None — DNS goes through the VPN": "Yok — DNS VPN üzerinden gidiyor",
    "Sleeping": "Uykuda",
    "Unknown drive": "Bilinmeyen disk",
    "SMART not available": "SMART mevcut değil",
    "SMART not enabled": "SMART etkin değil",
    "Drive reports it is failing": "Disk arızalandığını bildiriyor",
    "Critical warning: {w}": "Kritik uyarı: {w}",
    "Network security monitor: MITM, rogue devices, firewall.": "Ağ güvenliği izleyicisi: MITM, yabancı cihazlar, güvenlik duvarı.",
    "Malware scanner with real-time protection.": "Gerçek zamanlı korumalı zararlı yazılım tarayıcısı.",
    "MAC address and network identity randomisation.": "MAC adresi ve ağ kimliği rastgeleleştirme.",
    "Alerts when sensitive system files change.": "Hassas sistem dosyaları değişince uyarır.",
    "Signs the boot chain with this machine's own key.": "Önyükleme zincirini bu makinenin kendi anahtarıyla imzalar.",
    "Btrfs snapshot before every package transaction.": "Her paket işleminden önce Btrfs anlık görüntüsü.",
    "Encrypted vault for private files.": "Özel dosyalar için şifreli kasa.",
    "Local assistant — nothing leaves the machine.": "Yerel asistan — hiçbir şey makineden çıkmaz.",
    "Camera, microphone, Bluetooth, Wi-Fi and USB kill switches.": "Kamera, mikrofon, Bluetooth, Wi-Fi ve USB kapatma anahtarları.",
    "Choose the kernel that boots by default.": "Varsayılan olarak açılacak çekirdeği seçin.",
    "Install apps from the Maze repository.": "Maze deposundan uygulama kurun.",
    "local network only ({addr})": "yalnızca yerel ağ ({addr})",
    "{n} listening on this computer only": "Yalnızca bu bilgisayarda dinleyen {n} servis",
    "{n} known harmless messages hidden.": "Bilinen zararsız {n} ileti gizlendi.",
    "System default": "Sistem varsayılanı",
    "Spotted a wrong or awkward translation? Please let us know — every report helps.":
        "Hatalı ya da tuhaf bir çeviri mi gördünüz? Lütfen bize bildirin — her bildirim işe yarar.",
    "Report a translation issue": "Çeviri hatası bildir",
    # -- window / navigation ------------------------------------------------
    "Protection": "Koruma",
    "Apps": "Uygulamalar",
    "This computer": "Bu bilgisayar",
    "Updated {time}": "Güncellendi {time}",
    "{n} item(s) need attention": "{n} öğe ilgi bekliyor",
    "Your system is protected": "Sisteminiz korunuyor",
    "Minimize": "Küçült",
    "Maximize": "Büyüt",
    "Restore": "Eski boyut",
    "Firewall": "Güvenlik duvarı",
    "Through VPN": "VPN üzerinden",
    "Leak": "Sızıntı",
    "Disk encryption": "Disk şifreleme",
    "Encrypted": "Şifreli",
    "Not encrypted": "Şifresiz",
    "Quick actions": "Hızlı işlemler",
    "USB cameras are blocked, but the built-in camera (Intel IPU) cannot be switched off by Maze.": "USB kameralar engellendi, ancak dahili kamera (Intel IPU) Maze tarafından kapatılamıyor.",
    "maze-switchd is busy. Try again in a moment.": "maze-switchd meşgul. Birazdan tekrar deneyin.",
    "maze-switchd is still working on it. Check again in a moment.": "maze-switchd hâlâ çalışıyor. Birazdan tekrar kontrol edin.",
    "This device cannot be switched on this computer.": "Bu aygıt bu bilgisayarda kapatılıp açılamıyor.",
    "{name} has no NVIDIA driver yet": "{name} için henüz NVIDIA sürücüsü yok",
    "Installed — but not bootable with the NVIDIA driver yet.": "Kuruldu — ancak NVIDIA sürücüsüyle henüz açılamaz.",
    # -- audit page --------------------------------------------------------
    "Audit": "Denetim",
    "Step {n} of {total}: {name}": "Adım {n}/{total}: {name}",
    "Writing the summary…": "Özet yazılıyor…",
    "The audit could not run.": "Denetim çalıştırılamadı.",
    "Audit finished: {fail} failures, {warn} warnings.": "Denetim bitti: {fail} hata, {warn} uyarı.",
    "Warning": "Uyarı",
    "Checks the installed system against what Maze should have set up: boot chain, Secure Boot, encryption, services, packages and hardening. Read-only — it never changes anything. It asks for your administrator password and takes a few minutes.": "Kurulu sistemi Maze'in kurması gerekenlerle karşılaştırır: önyükleme zinciri, Secure Boot, şifreleme, servisler, paketler ve sıkılaştırma. Salt okunurdur — hiçbir şeyi değiştirmez. Yönetici parolanızı ister ve birkaç dakika sürer.",
    "maze-audit is not installed.": "maze-audit kurulu değil.",
    "Run audit": "Denetimi başlat",
    "Waiting for the password…": "Parola bekleniyor…",
    "Last run: {when}": "Son çalıştırma: {when}",
    "Not run yet": "Henüz çalıştırılmadı",
    "Failures": "Hatalar",
    "Warnings": "Uyarılar",
    "Passed": "Geçti",
    "No failures or warnings": "Hata veya uyarı yok",
    "Show full report": "Tam raporu göster",
    "Full report": "Tam rapor",
    "readable by root only": "yalnızca root okuyabilir",
    # -- Maze Kernel: startup card, confirmations ------------------------
    "Always {name}": "Her zaman {name}",
    "Automatic": "Otomatik",
    "Base kernel": "Temel çekirdek",
    "Cancel": "Vazgeç",
    "In use": "Kullanımda",
    "Install {name}?": "{name} kurulsun mu?",
    "Keep at least two kernels: the recovery entry starts the second one if an update breaks the main kernel.": "En az iki çekirdek kalmalı: bir güncelleme ana çekirdeği bozarsa kurtarma girişi ikincisini başlatır.",
    "Kept for recovery": "Kurtarma için tutuluyor",
    "Maze first updates the whole system, then installs {pkg} and its headers. This can download several hundred megabytes and take a few minutes. The boot image is built and signed automatically.": "Maze önce bütün sistemi günceller, sonra {pkg} ve başlık dosyalarını kurar. Bu, birkaç yüz megabayt indirebilir ve birkaç dakika sürebilir. Açılış imajı otomatik olarak oluşturulur ve imzalanır.",
    "No NVIDIA driver": "NVIDIA sürücüsü yok",
    "Not installed": "Kurulu değil",
    "Remove {name}?": "{name} kaldırılsın mı?",
    "Restart to finish the update to {kver}.": "{kver} güncellemesini tamamlamak için yeniden başlat.",
    "Running now": "Şu an çalışan",
    "Start by default": "Varsayılan yap",
    "Starts next": "Sonraki açılışta",
    "Startup": "Açılış",
    "The base Linux kernel always stays as a safe fallback.": "Temel Linux çekirdeği güvenli yedek olarak her zaman kalır.",
    "The newest installed kernel starts. After a kernel update the new one is used automatically.": "Kurulu en yeni çekirdek başlar. Bir çekirdek güncellemesinden sonra yenisi otomatik olarak kullanılır.",
    "This computer uses the NVIDIA driver, which Arch builds only for Linux and Linux LTS. {name} would start with a black screen until you install nvidia-open-dkms (or run maze-gpu-driver). The kernel that starts now does not change.": "Bu bilgisayar NVIDIA sürücüsünü kullanıyor; Arch bu sürücüyü yalnızca Linux ve Linux LTS için derliyor. nvidia-open-dkms kurana kadar (ya da maze-gpu-driver çalıştırana kadar) {name} siyah ekranla açılır. Şu an açılan çekirdek değişmez.",
    "This is the kernel you are running. Restart into another kernel to remove it.": "Şu an bu çekirdekle çalışıyorsun. Kaldırmak için başka bir çekirdekle yeniden başlat.",
    "{name} has no NVIDIA driver yet, so {other} starts instead.": "{name} için henüz NVIDIA sürücüsü yok, bu yüzden onun yerine {other} başlıyor.",
    "{name} has no NVIDIA driver, so it would start with a black screen. Install nvidia-open-dkms first.": "{name} için NVIDIA sürücüsü yok, siyah ekranla açılır. Önce nvidia-open-dkms kur.",
    "{name} starts by default now. After removal the newest installed kernel starts instead.": "{name} şu an varsayılan olarak başlıyor. Kaldırınca onun yerine kurulu en yeni çekirdek başlar.",
    "{name} starts every time, even after other kernels are updated.": "{name} her açılışta başlar, diğer çekirdekler güncellense bile.",
    "{pkg} and its headers are uninstalled and its boot entry is deleted. You can install it again at any time.": "{pkg} ve başlık dosyaları kaldırılır, açılış girişi silinir. İstediğin zaman yeniden kurabilirsin.",
}


# The original English TIPS list, exposed so the Welcome app can translate the
# rotating tip text by index without re-declaring the strings here.
TIPS_EN: tuple[str, ...] = (
    "Tip: Your MAC address is randomised on every network for privacy.",
    "Tip: Run local AI models fully offline with `ollama run <model>`.",
    "Tip: Maze is a rolling release — update regularly to stay secure.",
    "Tip: Find thousands more apps in Discover, no terminal required.",
    "Tip: Press Esc to close this window.",
)
