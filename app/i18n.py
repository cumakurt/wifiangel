"""Lightweight Turkish/English localization for the interactive TUI.

The catalogs are plain dictionaries keyed by the English label. Any key that is
missing from the Turkish catalog is returned unchanged, so English stays the
fallback and machine-readable output never depends on the selected language.
"""

from __future__ import annotations

import os

SUPPORTED = ("en", "tr")

# Runtime override used by tests and by the interactive language switch.
_LANGUAGE_OVERRIDE: str | None = None

_ALIASES = {
    "en": "en",
    "eng": "en",
    "english": "en",
    "tr": "tr",
    "tur": "tr",
    "turkish": "tr",
    "türkçe": "tr",
}


def normalize_language(value: object) -> str:
    """Map a language tag or alias to a supported code; unknown values use ``en``."""
    if not isinstance(value, str):
        return "en"
    normalized = value.strip().lower().replace("-", "_")
    if not normalized:
        return "en"
    candidate = _ALIASES.get(normalized)
    if candidate:
        return candidate
    base = normalized.split("_", 1)[0]
    return _ALIASES.get(base, "en")


def normalize_report_language(value: object = None) -> str:
    """Resolve a report language, defaulting to ``WIFIANGEL_LANG`` and then ``en``."""
    if value is None:
        value = os.environ.get("WIFIANGEL_LANG")
    return normalize_language(value)


def current_language(app=None) -> str:
    """Resolve the active language from the app, the test override, or the environment."""
    if app is not None:
        value = getattr(app, "language", None)
        if value:
            return normalize_language(value)
    if _LANGUAGE_OVERRIDE is not None:
        return _LANGUAGE_OVERRIDE
    return normalize_language(os.environ.get("WIFIANGEL_LANG"))


def set_language(language: object) -> str:
    """Set a module-level override and return the normalized code."""
    global _LANGUAGE_OVERRIDE
    _LANGUAGE_OVERRIDE = normalize_language(language)
    return _LANGUAGE_OVERRIDE


def reset_language() -> None:
    """Clear the module-level override so the environment is used again."""
    global _LANGUAGE_OVERRIDE
    _LANGUAGE_OVERRIDE = None


def language_label(language: object = None) -> str:
    """Human-readable language name for menu entries."""
    code = normalize_language(language) if language is not None else current_language()
    return "Türkçe" if code == "tr" else "English"


def _format_safely(text: str, params: dict[str, object]) -> str:
    try:
        return text.format(**params)
    except (KeyError, IndexError, ValueError):
        # A malformed or incomplete catalog string must never break the menu.
        return text


def t(text: str, *, language: str | None = None, **params) -> str:
    """Translate an English label, falling back to the key itself."""
    code = current_language() if language is None else normalize_language(language)
    result = TURKISH.get(text, text) if code == "tr" else text
    if params:
        return _format_safely(result, params)
    return result


def report_text(text: str, *, language: str | None = None, **params) -> str:
    """Translate one fixed report label, falling back to the key itself.

    Report localization is deliberately separate from the interactive language
    override: a caller that does not pass ``language`` gets ``WIFIANGEL_LANG``
    (or English), never the TUI's temporary selection.
    """
    code = normalize_report_language(language)
    result = REPORT_TURKISH.get(text, text) if code == "tr" else text
    if params:
        return _format_safely(result, params)
    return result


TURKISH: dict[str, str] = {
    # Shared panel chrome.
    "Option": "Seçenek",
    "Enter the option number": "Seçenek numarasını girin",
    "Back": "Geri",
    # Main menu.
    "Main menu": "Ana menü",
    "Start monitor mode": "Monitör modunu başlat",
    "Start network scan (Ctrl+C stops)": "Ağ taramasını başlat (Ctrl+C durdurur)",
    "Select target network": "Hedef ağı seç",
    "Attack techniques": "Saldırı teknikleri",
    "Tools": "Araçlar",
    "Automated assessment workflow": "Otomatik değerlendirme akışı",
    "Switch to managed mode": "Yönetilen moda geç",
    "Toggle dry-run rehearsal": "Deneme modunu aç/kapat",
    "Scan band: {band} (abg / abg6)": "Tarama bandı: {band} (abg / abg6)",
    "Exit": "Çıkış",
    "Language: {name}": "Dil: {name}",
    "Language": "Dil",
    "Adapter": "Adaptör",
    "Interface mode": "Arayüz modu",
    "LIVE": "CANLI",
    "Network scan running (press Ctrl+C here to stop the scan)": (
        "Ağ taraması çalışıyor (taramayı durdurmak için burada Ctrl+C)"
    ),
    "DRY RUN": "DENEME",
    "nothing executes; commands are recorded": "hiçbir şey çalıştırılmaz; komutlar kaydedilir",
    # Attack menu.
    "WPA / WPA2 / WPA3 handshake capture": "WPA / WPA2 / WPA3 el sıkışma yakalama",
    "Deauthentication attack": "Bağlantı kesme (deauth) saldırısı",
    "PMKID capture": "PMKID yakalama",
    "Dictionary attack": "Sözlük saldırısı",
    "Hybrid (handshake + PMKID)": "Hibrit (el sıkışma + PMKID)",
    "WPS attack": "WPS saldırısı",
    "Evil twin lab": "Kötü ikiz laboratuvarı",
    "Man-in-the-middle toolkit": "Araya girme araç seti",
    "Hashcat job manager": "Hashcat iş yöneticisi",
    "EAP lab AP (hostapd)": "EAP laboratuvar AP (hostapd)",
    "WEP PTW / ARP replay": "WEP PTW / ARP tekrarı",
    "EAP/MSCHAPv2 lab capture + crack": "EAP/MSCHAPv2 laboratuvar yakalama + kırma",
    "WPA3/SAE capture + downgrade lab": "WPA3/SAE yakalama + düşürme laboratuvarı",
    "Back to main menu": "Ana menüye dön",
    "WPA3/SAE lab": "WPA3/SAE laboratuvarı",
    "Passive SAE/PMKID capture": "Pasif SAE/PMKID yakalama",
    "Transition downgrade lab (local AP)": "Geçiş düşürme laboratuvarı (yerel AP)",
    "Deauthentication": "Kimlik doğrulama kesme",
    "Broadcast: all associated clients": "Yayın: tüm ilişkili istemciler",
    "Single client MAC": "Tek istemci MAC",
    # Tools menu.
    "Connection": "Bağlantı",
    "Analysis": "Analiz",
    "Advanced": "Gelişmiş",
    "Reports": "Raporlar",
    "Wi-Fi adapter": "Wi-Fi adaptörü",
    "MAC address": "MAC adresi",
    "Bluetooth & IoT": "Bluetooth ve IoT",
    "Internet speed": "İnternet hızı",
    "Network statistics": "Ağ istatistikleri",
    "Client history": "İstemci geçmişi",
    "Signal history": "Sinyal geçmişi",
    "Channel usage": "Kanal kullanımı",
    "Security audit": "Güvenlik denetimi",
    "Hidden SSIDs": "Gizli SSID'ler",
    "Technical intelligence": "Teknik istihbarat",
    "Network hopper": "Kanal gezdirici",
    "Probe SSIDs": "Yoklama SSID'leri",
    "Rogue AP detector": "Sahte AP dedektörü",
    "Import external scan": "Harici taramayı içe aktar",
    "Lab toolkit": "Laboratuvar araçları",
    "Resume last scan": "Son taramayı sürdür",
    "Add target note": "Hedef notu ekle",
    "Export HTML": "HTML dışa aktar",
    "Session browser": "Oturum tarayıcısı",
    # Technical intelligence submenu.
    "Capture quality and replay verifier": "Yakalama kalitesi ve tekrar doğrulayıcı",
    "802.11 frame intelligence": "802.11 çerçeve istihbaratı",
    "Handshake artifact index": "El sıkışma artefakt dizini",
    "PMF / WPA3 compatibility detector": "PMF / WPA3 uyumluluk dedektörü",
    "Target client profiler": "Hedef istemci profili",
    "Interface capability profiler": "Arayüz yetenek profili",
    "Live packet-rate telemetry": "Canlı paket hızı telemetrisi",
    "Adaptive channel plan": "Uyarlanabilir kanal planı",
    "RF environment profiler": "RF ortam profili",
    "Handshake Validator Pro": "El sıkışma doğrulayıcı Pro",
    "Wordlist intelligence": "Sözlük istihbaratı",
    "Capture health checker": "Yakalama sağlık denetleyicisi",
    "WPS risk analyzer": "WPS risk analizcisi",
    "Channel Hopper Optimizer": "Kanal atlatıcı optimize edici",
    "WPS PIN and lockout checker": "WPS PIN ve kilitlenme denetleyicisi",
}

# Fixed report vocabulary. Target data (SSIDs, addresses, notes, log text) is
# never part of this catalog and must pass through unchanged.
REPORT_TURKISH: dict[str, str] = {
    # Section titles.
    "Network summary": "Ağ özeti",
    "Assessment playbook": "Değerlendirme rehberi",
    "Lab sessions": "Laboratuvar oturumları",
    "System events": "Sistem olayları",
    "Network activity": "Ağ etkinliği",
    "Client connections": "İstemci bağlantıları",
    "Assessment events": "Değerlendirme olayları",
    "Session scope": "Oturum kapsamı",
    "Capture evidence": "Yakalama kanıtı",
    "Rogue AP findings": "Sahte AP bulguları",
    "Assessment results": "Değerlendirme sonuçları",
    "Timeline": "Zaman çizelgesi",
    "Defender guidance": "Savunma önerisi",
    # Column headers.
    "Network": "Ağ",
    "BSSID": "BSSID",
    "AKM": "AKM",
    "Security": "Güvenlik",
    "Observed clients": "Gözlenen istemciler",
    "Network packets": "Ağ paketleri",
    "Module": "Modül",
    "Field": "Alan",
    "Value": "Değer",
    "Kind": "Tür",
    "Label": "Etiket",
    "Status": "Durum",
    "Detail": "Ayrıntı",
    "File": "Dosya",
    "Size": "Boyut",
    "SHA-256": "SHA-256",
    "Severity": "Önem",
    "Channel": "Kanal",
    "Time": "Zaman",
    "Source": "Kaynak",
    "Text": "Metin",
    "Entry": "Girdi",
    "Level": "Düzey",
    "Event": "Olay",
    "Client": "İstemci",
    # Metric names.
    "Networks": "Ağlar",
    "Attachments": "Ekler",
    # Header, footer and toolbar.
    "WiFiAngel · Session report": "WiFiAngel · Oturum raporu",
    "Counts reflect saved observations. A dash means missing or invalid data. "
    "Devices may have disconnected.": (
        "Sayımlar kaydedilmiş gözlemlere dayanır. Tire, eksik veya geçersiz veriyi "
        "gösterir. Cihazların bağlantısı kesilmiş olabilir."
    ),
    "Filter rows": "Satırları filtrele",
    "Reset": "Sıfırla",
    "Search this report": "Bu raporda ara",
    # Mode lines.
    "Masked summary · names, identifiers and logs omitted": (
        "Maskelenmiş özet · adlar, tanımlayıcılar ve günlükler çıkarıldı"
    ),
    "Private · contains local identifiers": "Özel · yerel tanımlayıcılar içerir",
    # Notices and partial-history sentences.
    "No session data available.": "Oturum verisi yok.",
    "Evidence hashes are only included in a private export.": (
        "Kanıt özetleri yalnızca özel dışa aktarımda yer alır."
    ),
    "Manifest digest: {digest} · Verification was not run in this HTML export; "
    "use the session browser to re-hash the files.": (
        "Manifest özeti: {digest} · Bu HTML dışa aktarımında doğrulama çalıştırılmadı; "
        "dosyaları yeniden karma değerinden geçirmek için oturum tarayıcısını kullanın."
    ),
    "Target notes": "Hedef notları",
    "Note": "Not",
    "Created": "Oluşturma",
    "Target": "Hedef",
    "Message": "Mesaj",
    "Operator": "Operatör",
    "Authorization": "Yetkilendirme",
    "Targets": "Hedefler",
    "Interface": "Arayüz",
    "Started": "Başlangıç",
    "Time limit": "Süre sınırı",
    "Mode": "Mod",
    "No limit": "Sınır yok",
    "Live": "Canlı",
    "Dry run": "Deneme",
    "{minutes} min": "{minutes} dk",
    "Partial history · {count} latest complete rows shown (500 rows or 256 KiB maximum).": (
        "Kısmi geçmiş · {count} en son tam satır gösteriliyor "
        "(en fazla 500 satır veya 256 KiB)."
    ),
    "No timestamped events were readable.": "Zaman damgalı olay okunamadı.",
    "Client counts unavailable for {count} network(s). "
    "Distinct clients in complete records only: {clients}.": (
        "{count} ağ için istemci sayıları kullanılamıyor. "
        "Yalnızca tam kayıtlardaki benzersiz istemciler: {clients}."
    ),
}
