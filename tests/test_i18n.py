"""Deterministic checks for the TUI localization layer."""

from __future__ import annotations

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from app.controllers.attack_menu import run_attack_menu, run_deauth_menu
from app.controllers.main_menu import render_main, run_main_menu
from app.controllers.tools_menu import GROUPS
from app.i18n import (
    SUPPORTED,
    TURKISH,
    current_language,
    language_label,
    normalize_language,
    reset_language,
    set_language,
    t,
)
from app.services.tools.technical_service import run_technical_intelligence_menu
from app.ui import TUI_THEME


@pytest.fixture(autouse=True)
def _isolated_language(monkeypatch):
    monkeypatch.delenv("WIFIANGEL_LANG", raising=False)
    reset_language()
    yield
    reset_language()


def terminal(width=80):
    return Console(file=StringIO(), width=width, height=32, theme=TUI_THEME, highlight=False)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("tr", "tr"),
        ("TR", "tr"),
        ("tr_TR", "tr"),
        ("tr-TR", "tr"),
        ("turkish", "tr"),
        ("Türkçe", "tr"),
        ("en", "en"),
        ("en_US", "en"),
        ("EN-us", "en"),
        ("english", "en"),
        ("  en  ", "en"),
        ("de", "en"),
        ("", "en"),
        (None, "en"),
        (42, "en"),
    ],
)
def test_normalize_language(value, expected):
    assert normalize_language(value) == expected


def test_supported_codes():
    assert SUPPORTED == ("en", "tr")


def test_current_language_precedence(monkeypatch):
    app = SimpleNamespace(language="tr_TR")
    monkeypatch.setenv("WIFIANGEL_LANG", "en")
    assert current_language(app) == "tr"
    assert current_language(SimpleNamespace()) == "en"
    monkeypatch.setenv("WIFIANGEL_LANG", "tr")
    assert current_language() == "tr"
    assert normalize_language("unknown") == "en"


def test_missing_key_falls_back_to_english():
    assert t("A label with no catalog entry", language="tr") == "A label with no catalog entry"


def test_translation_and_formatting():
    assert t("Exit", language="tr") == "Çıkış"
    assert t("Exit", language="en") == "Exit"
    assert t("Scan band: {band} (abg / abg6)", language="tr", band="abg6") == (
        "Tarama bandı: abg6 (abg / abg6)"
    )
    assert t("Language: {name}", language="tr", name=language_label("tr")) == "Dil: Türkçe"


def test_bad_format_string_never_raises():
    assert t("{missing}", language="tr", other="value") == "{missing}"
    assert t("Scan band: {band} (abg / abg6)", language="tr").startswith("Tarama bandı:")


def test_set_and_reset_language():
    assert set_language("tr_TR") == "tr"
    assert t("Exit") == "Çıkış"
    reset_language()
    assert t("Exit") == "Exit"


MAIN_LABELS = [
    "Main menu",
    "Adapter",
    "Interface mode",
    "DRY RUN",
    "nothing executes; commands are recorded",
    "LIVE",
    "Network scan running (press Ctrl+C here to stop the scan)",
    "Start monitor mode",
    "Start network scan (Ctrl+C stops)",
    "Select target network",
    "Attack techniques",
    "Tools",
    "Automated assessment workflow",
    "Switch to managed mode",
    "Toggle dry-run rehearsal",
    "Scan band: {band} (abg / abg6)",
    "Language: {name}",
    "Language",
    "Exit",
    "Enter the option number",
    "Option",
]

ATTACK_LABELS = [
    "Attack techniques",
    "WPA / WPA2 / WPA3 handshake capture",
    "Deauthentication attack",
    "PMKID capture",
    "Dictionary attack",
    "Hybrid (handshake + PMKID)",
    "WPS attack",
    "Evil twin lab",
    "Man-in-the-middle toolkit",
    "Hashcat job manager",
    "EAP lab AP (hostapd)",
    "WEP PTW / ARP replay",
    "EAP/MSCHAPv2 lab capture + crack",
    "WPA3/SAE capture + downgrade lab",
    "Back to main menu",
    "WPA3/SAE lab",
    "Passive SAE/PMKID capture",
    "Transition downgrade lab (local AP)",
    "Back",
    "Deauthentication",
    "Broadcast: all associated clients",
    "Single client MAC",
    "Option",
]

TECHNICAL_LABELS = [
    "Technical intelligence",
    "Capture quality and replay verifier",
    "802.11 frame intelligence",
    "Handshake artifact index",
    "Hashcat job manager",
    "PMF / WPA3 compatibility detector",
    "Target client profiler",
    "Interface capability profiler",
    "Live packet-rate telemetry",
    "Adaptive channel plan",
    "RF environment profiler",
    "Handshake Validator Pro",
    "Wordlist intelligence",
    "Capture health checker",
    "WPS risk analyzer",
    "Channel Hopper Optimizer",
    "WPS PIN and lockout checker",
    "Back",
    "Option",
]


def test_every_wired_menu_label_has_turkish_entry():
    tools_labels = [title for title, _ in GROUPS]
    tools_labels += [label for _, items in GROUPS for _, label, _ in items]
    # Shortcuts for unavailable options in the tools menu must align with their source labels.
    for label in MAIN_LABELS + ATTACK_LABELS + TECHNICAL_LABELS + tools_labels:
        if "{" in label:
            assert label in TURKISH, label
        else:
            assert t(label, language="tr") != label, label


def test_main_menu_renders_turkish_and_keeps_exit_zero():
    console = terminal()
    render_main(console, "wlan0", "Managed", language="tr")
    output = console.file.getvalue()
    assert "Ana menü" in output
    assert "Çıkış" in output
    assert "0" in output


def test_main_menu_defaults_to_english():
    console = terminal()
    render_main(console, "wlan0", "Managed")
    output = console.file.getvalue()
    assert "Main menu" in output


def _menu_app(console):
    app = SimpleNamespace(
        console=console,
        interface_name="wlan0",
        scanning=False,
        dry_run=False,
        scan_band="abg",
        current_menu="main",
        wifi_adapter=SimpleNamespace(get_interface_type=lambda _: "managed"),
        logger=Mock(),
        cleanup_and_exit=Mock(side_effect=SystemExit),
    )
    return app


def test_language_toggle_switches_once_per_press():
    console = terminal()
    app = _menu_app(console)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["l", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)
    assert app.language == "tr"
    assert "Türkçe" in console.file.getvalue()
    app.cleanup_and_exit.assert_called_once()


def test_language_toggle_returns_to_english():
    console = terminal()
    app = _menu_app(console)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["l", "l", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)
    assert app.language == "en"
    output = console.file.getvalue()
    assert "Türkçe" in output and "English" in output


def test_language_toggle_does_not_block_numeric_validation():
    console = terminal()
    app = _menu_app(console)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["x", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)
    assert "Choose an option" in console.file.getvalue()


def test_menus_render_turkish_without_touching_actions():
    console = terminal()
    app = SimpleNamespace(
        console=console,
        language="tr",
        selected_network=None,
        show_deauth_menu=Mock(),
        capture_handshake=Mock(),
        pmkid_attack=Mock(),
        dictionary_attack=Mock(),
        hybrid_attack=Mock(),
        wps_attack=Mock(),
        evil_twin_attack=Mock(),
        mitm_attack=Mock(),
        eap_lab_ap=Mock(),
        wep_attack=Mock(),
        eap_mschapv2_attack=Mock(),
        deauth_all_clients=Mock(),
        deauth_single_client=Mock(),
        networks={},
    )
    with patch("rich.prompt.Prompt.ask", side_effect=["0"]):
        run_attack_menu(app)
    output = console.file.getvalue()
    assert "Saldırı teknikleri" in output and "Ana menüye dön" in output
    app.capture_handshake.assert_not_called()

    console = terminal()
    app.console = console
    with patch("rich.prompt.Prompt.ask", side_effect=["0"]):
        run_deauth_menu(app)
    assert "Kimlik doğrulama kesme" in console.file.getvalue()

    console = terminal()
    app.console = console
    with patch("rich.prompt.Prompt.ask", side_effect=["0"]):
        run_technical_intelligence_menu(app)
    output = console.file.getvalue()
    assert "Teknik istihbarat" in output and "Sözlük istihbaratı" in output
