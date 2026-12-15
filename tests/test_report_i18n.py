"""Report localization: fixed vocabulary only, target data untouched."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.i18n import REPORT_TURKISH, report_text
from reports import generate_security_report

SSID = "Kafeterya Şğiİı"
BSSID = "aa:bb:cc:dd:ee:ff"
NOTE = "Türkçe not: şğü çalışma kaydı"


def _networks():
    return {
        BSSID: {
            "ssid": SSID,
            "cipher": "WPA3/SAE",
            "clients": {"11:22:33:44:55:66"},
            "data_packets": 42,
            "wps": False,
        }
    }


def _write_logs(log_dir: Path, *, long_history: bool = False) -> None:
    line = "2026-05-06 12:00:00 - INFO - Lab session ready\n"
    (log_dir / "main.log").write_text(line * (505 if long_history else 2), encoding="utf-8")
    (log_dir / "networks.log").write_text(
        "2026-05-06 12:00:00 - aa:bb:cc:dd:ee:ff - beacon seen\n", encoding="utf-8"
    )
    (log_dir / "clients.log").write_text(
        "2026-05-06 12:00:00 - 11:22:33:44:55:66 - associated\n", encoding="utf-8"
    )
    (log_dir / "attacks.log").write_text(
        "2026-05-06 12:00:00 - compare - started\n", encoding="utf-8"
    )


def _render(
    log_dir: Path,
    identifier: str,
    *,
    masked: bool,
    language: str | None = None,
    long_history: bool = False,
) -> str:
    _write_logs(log_dir, long_history=long_history)
    path = generate_security_report(
        log_dir,
        identifier,
        _networks(),
        [{"kind": "handshake", "label": "Lab", "status": "ok", "detail": NOTE}],
        masked=masked,
        scope={
            "operator": "Lab operator",
            "authorization_note": "Written authorization",
            "targets": [SSID],
            "interface": "wlan0mon",
            "started": "2026-05-06T12:00:00",
            "time_limit_minutes": 30,
            "dry_run": False,
        },
        evidence={
            "created": "2026-05-06T12:00:00",
            "entries": [{"relpath": "capture.pcap", "size": 128, "sha256": "a" * 64}],
            "digest": "feedface",
        },
        rogue_findings=[
            {
                "severity": "high",
                "kind": "new_bssid",
                "ssid": SSID,
                "bssid": BSSID,
                "channel": 6,
                "detail": NOTE,
            }
        ],
        results=[{"module": "wps", "target": SSID, "status": "ok", "detail": NOTE}],
        language=language,
    )
    return path.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _no_report_language_override(monkeypatch):
    monkeypatch.delenv("WIFIANGEL_LANG", raising=False)


def _without_timestamp(html: str) -> str:
    return re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", "<timestamp>", html)


def test_english_is_the_default_and_keeps_current_strings(tmp_path):
    html = _render(tmp_path, "english_default", masked=False)
    for label in (
        "Assessment playbook",
        "Session scope",
        "Capture evidence",
        "Rogue AP findings",
        "Assessment results",
        "Lab sessions",
        "System events",
        "Network activity",
        "Client connections",
        "Assessment events",
        "Timeline",
        "Defender guidance",
        "Filter rows",
        "Search this report",
        "Reset",
        "Private · contains local identifiers",
        "Counts reflect saved observations.",
    ):
        assert label in html
    assert '<html lang="en">' in html
    assert "<title>WiFiAngel · Session report</title>" in html


def test_explicit_english_matches_the_default_render(tmp_path):
    default = _render(tmp_path, "default_render", masked=True)
    explicit = _render(tmp_path, "explicit_render", masked=True, language="en")
    assert _without_timestamp(default) == _without_timestamp(explicit)


def test_turkish_replaces_every_fixed_section_title(tmp_path):
    masked = _render(tmp_path, "turkish_masked", masked=True, language="tr")
    private = _render(tmp_path, "turkish_private", masked=False, language="tr", long_history=True)

    assert "Ağ özeti" in masked
    assert "Network summary" not in masked
    assert "Maskelenmiş özet" in masked

    for label in (
        "Değerlendirme rehberi",
        "Laboratuvar oturumları",
        "Sistem olayları",
        "Ağ etkinliği",
        "İstemci bağlantıları",
        "Değerlendirme olayları",
        "Oturum kapsamı",
        "Yakalama kanıtı",
        "Sahte AP bulguları",
        "Değerlendirme sonuçları",
        "Zaman çizelgesi",
        "Savunma önerisi",
    ):
        assert label in private
    for label in (
        "Assessment playbook",
        "Lab sessions",
        "System events",
        "Network activity",
        "Client connections",
        "Assessment events",
        "Session scope",
        "Capture evidence",
        "Rogue AP findings",
        "Assessment results",
        "Timeline",
        "Defender guidance",
    ):
        assert label not in private


def test_turkish_translates_headers_metrics_toolbar_and_notices(tmp_path):
    html = _render(tmp_path, "turkish_detail", masked=False, language="tr", long_history=True)
    for label in (
        "Gözlenen istemciler",
        "Ağ paketleri",
        "Güvenlik",
        "Modül",
        "Alan",
        "Değer",
        "Tür",
        "Etiket",
        "Durum",
        "Ayrıntı",
        "Dosya",
        "Boyut",
        "Önem",
        "Kanal",
        "Zaman",
        "Kaynak",
        "Metin",
        "Düzey",
        "Olay",
        "İstemci",
        "Ağlar",
        "Ekler",
        "Satırları filtrele",
        "Sıfırla",
        "Bu raporda ara",
        "Manifest özeti:",
        "Kısmi geçmiş",
        "Sayımlar kaydedilmiş gözlemlere dayanır.",
    ):
        assert label in html
    assert "Counts reflect saved observations." not in html
    assert "Partial history" not in html


def test_turkish_catalog_and_formatting_contract():
    assert report_text("Timeline", language="tr") == "Zaman çizelgesi"
    assert report_text("Timeline", language="en") == "Timeline"
    assert report_text("Unknown report label", language="tr") == "Unknown report label"
    assert report_text("{missing}", language="tr", other="value") == "{missing}"
    assert report_text(
        "Partial history · {count} latest complete rows shown "
        "(500 rows or 256 KiB maximum).",
        language="tr",
        count=500,
    ).startswith("Kısmi geçmiş · 500")
    for english, turkish in REPORT_TURKISH.items():
        if "{" not in english:
            assert turkish != english or english in {"BSSID", "AKM", "SHA-256"}


def test_target_data_is_never_translated(tmp_path):
    html = _render(tmp_path, "turkish_targets", masked=False, language="tr")
    assert SSID in html
    assert BSSID in html
    assert NOTE in html
    assert "Kafeterya" in html


def test_html_lang_follows_the_requested_language(tmp_path):
    assert '<html lang="tr">' in _render(tmp_path, "lang_tr", masked=True, language="tr")
    assert '<html lang="en">' in _render(tmp_path, "lang_en", masked=True, language="en")
    unknown = _render(tmp_path, "lang_unknown", masked=True, language="de")
    assert '<html lang="en">' in unknown
    assert "Network summary" in unknown


def test_environment_default_selects_turkish_and_unknown_falls_back(tmp_path, monkeypatch):
    monkeypatch.setenv("WIFIANGEL_LANG", "tr_TR")
    assert "Ağ özeti" in _render(tmp_path, "env_tr", masked=True)
    monkeypatch.setenv("WIFIANGEL_LANG", "de")
    assert "Network summary" in _render(tmp_path, "env_de", masked=True)


def test_masked_turkish_report_still_omits_identifiers(tmp_path):
    html = _render(tmp_path, "turkish_masked_private", masked=True, language="tr")
    assert "Ağ özeti" in html
    assert SSID not in html
    assert BSSID not in html
    assert NOTE not in html
    assert "Kanıt özetleri yalnızca özel dışa aktarımda yer alır." in html
