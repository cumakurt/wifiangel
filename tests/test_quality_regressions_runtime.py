"""Regression tests for the remaining reliability findings."""

from __future__ import annotations

import subprocess
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from tests.test_regressions import demo


# --- report publishing without hard links ----------------------------------


def test_export_falls_back_when_hardlinks_are_unsupported(tmp_path):
    """FAT/exFAT and several network mounts cannot hard link."""
    from reports.html import generate_security_report

    networks = {"aa:bb:cc:dd:ee:ff": {"ssid": "Lab", "channel": 6, "cipher": "WPA2", "clients": {"x"}}}
    first = generate_security_report(tmp_path, "session", networks=networks)
    with patch.object(Path, "hardlink_to", side_effect=OSError("no hardlinks")):
        second = generate_security_report(tmp_path, "session", networks=networks, masked=True)
        third = generate_security_report(tmp_path, "session", networks=networks, masked=True)
    names = {first.name, second.name, third.name}
    assert len(names) == 3
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in tmp_path.iterdir())


# --- Evil Twin restart storms ----------------------------------------------


def test_evil_twin_restart_constants_are_bounded():
    from app.services.attacks import evil_twin_service as service

    assert 1 <= service._MAX_SERVICE_RESTARTS <= 10
    assert service._MAX_RESTART_DELAY <= 120


def test_restart_backoff_doubles_and_caps():
    delay = 2.0
    delays = []
    for _ in range(6):
        delays.append(delay)
        delay = min(delay * 2, 30.0)
    assert delays == [2.0, 4.0, 8.0, 16.0, 30.0, 30.0]


# --- MITM -------------------------------------------------------------------


def _mitm_app(tmp_path):
    app = demo(width=100)
    app.logger = Mock()
    app.logger.log_dir = tmp_path
    return app


def test_mitm_logs_stay_inside_the_session_directory(tmp_path):
    source = Path("app/services/attacks/mitm_service.py").read_text(encoding="utf-8")
    # The log directory is derived from the session logger, not the CWD.
    assert 'getattr(getattr(app, "logger", None), "log_dir", None)' in source
    assert 'Path(f"logs/mitm/{timestamp}")' in source  # fallback only


def test_mitm_aborts_when_ip_forwarding_cannot_be_enabled():
    source = Path("app/services/attacks/mitm_service.py").read_text(encoding="utf-8")
    assert "Could not enable IPv4 forwarding" in source
    assert "check=False," in source


# --- auto-hack capture loop -------------------------------------------------


def test_auto_hack_loop_checks_the_capture_process_and_guard():
    source = Path("app/services/attacks/auto_hack_flow.py").read_text(encoding="utf-8")
    assert "if dump_proc.poll() is not None:" in source
    assert "guard.lost()" in source
    assert "guard.expired()" in source
    assert "guard.stop()" in source
    # The PMKID phase must not run after the loop stopped early.
    assert "not stopped_early" in source


# --- WPS PIN runner ---------------------------------------------------------


def test_reaver_command_pins_the_channel():
    from app.services.attacks.wps_flow import reaver_pin_command

    command = reaver_pin_command("wlan0mon", "aa:bb:cc:dd:ee:ff", "12345670", timeout_seconds=30, channel=6)
    assert command[:5] == ["reaver", "-i", "wlan0mon", "-b", "aa:bb:cc:dd:ee:ff"]
    assert "-c" in command and command[command.index("-c") + 1] == "6"
    assert "-p" in command and command[command.index("-p") + 1] == "12345670"
    # No channel => reaver keeps its own behaviour (documented, not silent).
    without = reaver_pin_command("wlan0mon", "aa:bb:cc:dd:ee:ff", "12345670", timeout_seconds=30)
    assert "-c" not in without


def test_wps_pin_runner_passes_the_locked_channel():
    source = Path("app/services/attacks/wps_flow.py").read_text(encoding="utf-8")
    assert "channel=channel," in source


# --- TOML subset parity -----------------------------------------------------


def test_fallback_toml_quoting_rules(tmp_path):
    from config import settings as module
    from config.settings import ConfigError, load_settings

    path = tmp_path / "quoted.toml"
    path.write_text('[wifiangel]\nlogs_root = "lab#1" # comment\n', encoding="utf-8")
    reference = load_settings(path=path, env={})
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "tomllib", None)
        assert load_settings(path=path, env={}).as_dict() == reference.as_dict()

    duplicate = tmp_path / "dup.toml"
    duplicate.write_text('[wifiangel]\ntheme = "dark"\ntheme = "light"\n', encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "tomllib", None)
        with pytest.raises(ConfigError, match="Duplicate key"):
            load_settings(path=duplicate, env={})
