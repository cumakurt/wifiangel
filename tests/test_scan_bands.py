"""Opt-in 6 GHz scan: command band argument, band hints and menu cycling."""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch
from pathlib import Path

import pytest
from rich.console import Console

from adapters.system_tools import CommandRunner
from app.context.runtime_state import RuntimeState
from app.controllers.main_menu import run_main_menu
from app.services.network.scan_service import scan_band_hint
from app.ui import TUI_THEME
from attacks.commands import airodump_network_discovery
from wifi.bands import BAND_6GHZ, band_for_channel


def _band_arg(argv):
    return argv[argv.index("--band") + 1]


def test_discovery_defaults_to_abg():
    argv = airodump_network_discovery("wlan0mon", Path("/tmp/wa_out"))
    assert _band_arg(argv) == "abg"


def test_discovery_accepts_abg6():
    argv = airodump_network_discovery("wlan0mon", Path("/tmp/wa_out"), band="abg6")
    assert _band_arg(argv) == "abg6"


@pytest.mark.parametrize("band", ["abg6", "bg", "a"])
def test_discovery_keeps_supported_bands(band):
    assert _band_arg(airodump_network_discovery("wlan0mon", Path("/tmp/wa_out"), band=band)) == band


def test_discovery_rejects_unknown_band():
    with pytest.raises(ValueError):
        airodump_network_discovery("wlan0mon", Path("/tmp/wa_out"), band="6ghz")


def test_low_channel_is_ambiguous_in_abg6_scan():
    assert scan_band_hint("abg6", 5) is None
    assert scan_band_hint("abg6", 36) is None
    assert scan_band_hint("abg", 181) is None
    assert scan_band_hint("abg6", 0) is None


def test_high_channel_is_unambiguously_6ghz():
    assert band_for_channel(181) == BAND_6GHZ
    assert scan_band_hint("abg6", 181) == BAND_6GHZ


def _menu_app(band="abg"):
    console = Console(file=StringIO(), width=80, height=24, theme=TUI_THEME, highlight=False)
    adapter = SimpleNamespace(get_interface_type=lambda _: "monitor")
    app = RuntimeState(console, Mock(), CommandRunner(dry_run=True), adapter)
    app.scan_band = band
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    return app


def test_menu_cycles_scan_band_to_abg6():
    app = _menu_app()
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["9", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert app.scan_band == "abg6"
    output = app.console.file.getvalue()
    assert "abg6 requires an airodump-ng build with 6 GHz support" in output


def test_menu_cycles_scan_band_back_to_abg():
    app = _menu_app(band="abg6")
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["9", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert app.scan_band == "abg"
