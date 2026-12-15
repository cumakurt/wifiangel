"""Regression tests for the UI/report/config findings of the quality pass."""

from __future__ import annotations

import os
import time
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from tests.test_regressions import demo


# --- Turkish reports stay machine-readable ----------------------------------


def test_counts_parse_for_turkish_reports(tmp_path):
    """Translating the metric labels used to make counts unavailable."""
    from app.report_library import read_summary
    from reports.html import generate_security_report

    networks = {"aa:bb:cc:dd:ee:ff": {"ssid": "Lab", "channel": 6, "cipher": "WPA2", "clients": {"a", "b"}}}
    english = generate_security_report(tmp_path, "en-report", networks=networks, language="en")
    turkish = generate_security_report(tmp_path, "tr-report", networks=networks, language="tr")
    assert read_summary(english).counts == (1, 2, 0)
    assert read_summary(turkish).counts == (1, 2, 0)


def test_turkish_private_report_translates_notes_and_scope(tmp_path):
    from reports.html import generate_security_report

    networks = {"aa:bb:cc:dd:ee:ff": {"ssid": "Lab", "channel": 6, "cipher": "WPA2", "clients": {"x"}}}
    scope = {
        "operator": "Cuma",
        "authorization_note": "R1",
        "targets": ["aa:bb:cc:dd:ee:ff"],
        "interface": "wlan0mon",
        "started": "2026-12-15T10:00:00",
        "time_limit_minutes": 30,
        "dry_run": False,
    }
    notes = [{"ssid": "Lab", "bssid": "aa:bb:cc:dd:ee:ff", "text": "retest", "created": "x"}]
    path = generate_security_report(
        tmp_path, "tr-private", networks=networks, masked=False, scope=scope, notes=notes, language="tr"
    )
    text = path.read_text(encoding="utf-8")
    for label in ("Hedef notları", "Operatör", "Yetkilendirme", "Süre sınırı", "30 dk", "Canlı"):
        assert label in text, label
    assert "Target notes" not in text
    assert "Operator" not in text


# --- symlink containment ----------------------------------------------------


def test_symlinked_session_directory_is_not_discovered(tmp_path):
    from wifi.sessions import discover_lab_sessions

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.cap").write_bytes(b"pcap")
    handshake = tmp_path / "handshake"
    handshake.mkdir()
    (handshake / "evil").symlink_to(outside, target_is_directory=True)
    sessions = discover_lab_sessions(
        handshake_dir=handshake,
        auto_hack_dir=tmp_path / "auto",
        mitm_dir=tmp_path / "mitm",
    )
    assert all("outside" not in session.path for session in sessions)
    assert sessions == []


def test_symlinked_artifact_is_not_hashed_or_indexed(tmp_path):
    from wifi.artifacts import index_capture_artifacts

    outside = tmp_path / "outside.pcap"
    outside.write_bytes(b"pcap")
    root = tmp_path / "captures"
    root.mkdir()
    (root / "link.pcap").symlink_to(outside)
    (root / "real.pcap").write_bytes(b"pcap")
    index = root / "index.json"
    artifacts = index_capture_artifacts(root, index_path=index)
    assert [Path(item.path).name for item in artifacts] == ["real.pcap"]
    assert index.stat().st_mode & 0o777 == 0o600


# --- channel plan keeps bands apart ----------------------------------------


def test_same_channel_number_in_two_bands_is_two_plan_entries():
    from wifi.channel_hopper import build_adaptive_channel_plan

    networks = {
        "aa:bb:cc:dd:ee:01": {"ssid": "TwoFour", "channel": 1, "clients": {"a"}, "signal": -50},
        "aa:bb:cc:dd:ee:02": {"ssid": "Six", "channel": 1, "band": "6GHz", "clients": {"b"}, "signal": -55},
    }
    plan = build_adaptive_channel_plan(networks, include_6ghz=True)
    channel_one = [entry for entry in plan if entry.channel == 1]
    assert {entry.band for entry in channel_one} == {"2.4GHz", "6GHz"}
    assert all(entry.networks == 1 for entry in channel_one)


# --- bounded log reads ------------------------------------------------------


def test_timeline_reads_only_the_tail_of_a_large_log(tmp_path):
    from wifi.timeline import MAX_LOG_LINES, build_timeline

    from datetime import datetime, timedelta

    log = tmp_path / "main.log"
    total = MAX_LOG_LINES + 100
    start = datetime(2026, 12, 15, 10, 0, 0)
    with log.open("w", encoding="utf-8") as handle:
        for index in range(total):
            stamp = (start + timedelta(seconds=index)).strftime("%Y-%m-%d %H:%M:%S")
            handle.write(f"{stamp}\tINFO\tline {index}\n")
    events = build_timeline(log_dir=tmp_path, limit=10_000)
    # Bounded: never more than the cap, and the newest lines are kept.
    assert 0 < len(events) <= MAX_LOG_LINES
    assert events[-1].text == f"line {total - 1}"
    assert events[0].text > "line 0"


# --- session rows reach the report timeline --------------------------------


def test_report_rows_carry_the_modification_time(tmp_path):
    from wifi.sessions import LabSession

    session = LabSession(
        kind="handshake",
        path=str(tmp_path),
        label="Lab",
        modified=time.time(),
        status="captured",
        hash_file="",
        detail="",
    )
    assert session.to_report_row()["modified"] == session.modified


# --- imported timestamps ----------------------------------------------------


def test_rfc3339_utc_timestamps_are_parsed():
    from wifi.importers import _parse_timestamp

    parsed = _parse_timestamp("2026-12-15T10:00:00Z")
    assert parsed is not None and parsed.utcoffset() == __import__("datetime").timedelta(0)
    assert _parse_timestamp("garbage") is None


# --- menus ------------------------------------------------------------------


def test_narrow_tools_menu_keeps_group_headings():
    from app.controllers.tools_menu import render_tools
    from app.ui import TUI_THEME
    from rich.console import Console

    console = Console(file=StringIO(), theme=TUI_THEME, width=48, highlight=False)
    render_tools(console)
    output = console.file.getvalue()
    # The first group is implied by the panel opening; the rest stay labelled
    # so the non-sequential keys remain explainable on a small screen.
    for heading in ("Analysis", "Advanced", "Reports"):
        assert heading in output, heading
    assert len(output.splitlines()) <= 23


def test_attack_menu_warns_on_unknown_input_and_survives_a_failure():
    from app.controllers import attack_menu

    app = demo(width=100)
    app.wifi_adapter.get_interface_type = lambda _n: "monitor"
    app.wifi_adapter.is_monitor_mode = lambda _n: True
    app.capture_handshake = Mock(side_effect=OSError("radio busy"))
    for name in (
        "show_deauth_menu",
        "pmkid_attack",
        "dictionary_attack",
        "hybrid_attack",
        "wps_attack",
        "evil_twin_attack",
        "mitm_attack",
        "eap_lab_ap",
        "wep_attack",
        "eap_mschapv2_attack",
        "sae_attack",
        "start_monitor_mode",
    ):
        setattr(app, name, Mock())
    answers = iter(["x", "1", "0"])
    with patch.object(attack_menu.Prompt, "ask", side_effect=lambda *a, **k: next(answers)):
        attack_menu.run_attack_menu(app)
    output = app.console.file.getvalue()
    assert "Choose a listed number" in output
    assert "Attack module unavailable" in output


def test_menus_pass_the_app_console_to_prompts():
    from app.controllers import attack_menu, tools_menu

    app = demo(width=100)
    app.deauth_all_clients = Mock()
    app.deauth_single_client = Mock()
    seen = {}

    def ask(*args, **kwargs):
        seen["console"] = kwargs.get("console")
        return "0"

    with patch.object(attack_menu.Prompt, "ask", side_effect=ask):
        attack_menu.run_deauth_menu(app)
    assert seen["console"] is app.console

    for name in (
        "change_adapter_mode",
        "change_channel",
        "show_adapter_info",
        "select_capture_interface",
        "select_ap_interface",
    ):
        setattr(app, name, Mock())

    seen.clear()
    with patch.object(tools_menu.Prompt, "ask", side_effect=ask):
        tools_menu.run_wifi_adapter_settings(app)
    assert seen["console"] is app.console


# --- settings are actually applied -----------------------------------------


def test_settings_reject_unwired_keys(tmp_path):
    from config.settings import ConfigError, load_settings

    path = tmp_path / "wifiangel.toml"
    path.write_text('[wifiangel]\nwordlist = "w.txt"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="Unknown setting"):
        load_settings(path=path, env={})


def test_example_configuration_is_valid():
    from config.settings import load_settings

    settings = load_settings(path=Path("wifiangel.toml.example"), env={})
    assert settings.logs_root == Path("logs")
    assert settings.command_timeout_seconds >= 1
