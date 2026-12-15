"""Scan snapshot persistence and main-menu resume behaviour."""

from __future__ import annotations

import io
import json
import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from app.context.runtime_state import RuntimeState
from app.services.network import scan_store
from app.services.network.scan_store import (
    MAX_LIST_ITEMS,
    MAX_PAYLOAD_BYTES,
    SCAN_FILENAME,
    SCAN_SCHEMA_VERSION,
    default_snapshot_path,
    merge_networks,
    networks_from_payload,
    read_snapshot,
    snapshot_payload,
    write_snapshot,
)
from app.ui import TUI_THEME


def _networks() -> dict[str, dict]:
    return {
        "aa:bb:cc:dd:ee:ff": {
            "ssid": "Lab",
            "channel": 36,
            "band": "5GHz",
            "cipher": "WPA2/CCMP/PSK",
            "signal": -50,
            "wps": True,
            "data_packets": 12,
            "clients": {"11:22:33:44:55:66", "22:33:44:55:66:77"},
            "probes": {"ProbeB", "ProbeA"},
            "first_seen": datetime(2026, 1, 1, 10, 0, 0),
            "last_seen": datetime(2026, 1, 1, 10, 5, 0),
            "source": "live",
        }
    }


def _payload(networks=None) -> dict:
    return snapshot_payload(
        _networks() if networks is None else networks,
        captured_at=datetime(2026, 1, 1, 10, 6, 0),
        interface="wlan0mon",
        band="abg",
    )


def test_snapshot_round_trip_keeps_sets_and_datetimes(tmp_path):
    path = tmp_path / "scan.json"
    write_snapshot(path, _payload())

    payload = read_snapshot(path)
    assert payload is not None
    assert payload["schema"] == SCAN_SCHEMA_VERSION
    assert payload["captured_at"] == "2026-01-01T10:06:00"
    assert payload["interface"] == "wlan0mon"

    row = payload["networks"][0]
    assert row["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert row["clients"] == ["11:22:33:44:55:66", "22:33:44:55:66:77"]
    assert row["probes"] == ["ProbeA", "ProbeB"]

    rebuilt = networks_from_payload(payload)["aa:bb:cc:dd:ee:ff"]
    assert rebuilt["clients"] == {"11:22:33:44:55:66", "22:33:44:55:66:77"}
    assert rebuilt["probes"] == {"ProbeA", "ProbeB"}
    assert rebuilt["first_seen"] == datetime(2026, 1, 1, 10, 0, 0)
    assert rebuilt["last_seen"] == datetime(2026, 1, 1, 10, 5, 0)
    assert rebuilt["band"] == "5GHz"
    assert rebuilt["source"] == "live"
    assert rebuilt["wps"] is True


def test_snapshot_drops_unknown_and_non_serialisable_values():
    networks = {
        "AA-BB-CC-DD-EE-FF": {
            "ssid": "Lab",
            "channel": object(),
            "signal": "not-a-number",
            "clients": [object(), "ok"],
            "extra": object(),
        },
        "not-a-bssid": {"ssid": "Ignored"},
    }
    payload = _payload(networks)
    assert [row["bssid"] for row in payload["networks"]] == ["aa:bb:cc:dd:ee:ff"]
    row = payload["networks"][0]
    assert "channel" not in row and "signal" not in row
    assert row["clients"] == ["ok"]


def test_missing_corrupt_wrong_schema_and_oversized_return_none(tmp_path, monkeypatch):
    missing = tmp_path / "missing.json"
    assert read_snapshot(missing) is None

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    assert read_snapshot(corrupt) is None

    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"schema": 999, "networks": []}), encoding="utf-8")
    assert read_snapshot(wrong) is None

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * 32)
    monkeypatch.setattr(scan_store, "MAX_PAYLOAD_BYTES", 16)
    assert read_snapshot(oversized) is None

    valid = tmp_path / "valid.json"
    write_snapshot(valid, _payload())
    assert valid.stat().st_size <= MAX_PAYLOAD_BYTES


def test_symlink_is_refused(tmp_path):
    target = tmp_path / "real.json"
    write_snapshot(target, _payload())
    link = tmp_path / "link.json"
    link.symlink_to(target)

    assert read_snapshot(link) is None
    with pytest.raises(OSError):
        write_snapshot(link, _payload())


def test_merge_keeps_richer_fields_stronger_signal_and_newest_seen():
    existing = {
        "aa:bb:cc:dd:ee:ff": {
            "ssid": "<Hidden Network>",
            "signal": -75,
            "clients": {"stale-client"},
            "first_seen": datetime(2026, 1, 1, 10, 0, 0),
            "last_seen": datetime(2026, 1, 1, 10, 5, 0),
        }
    }
    incoming = {
        "aa:bb:cc:dd:ee:ff": {
            "ssid": "Resolved Lab",
            "signal": -42,
            "clients": {"new-client"},
            "channel": 6,
            "first_seen": datetime(2026, 1, 1, 9, 0, 0),
            "last_seen": datetime(2026, 1, 1, 10, 10, 0),
        }
    }
    merged = merge_networks(existing, incoming)["aa:bb:cc:dd:ee:ff"]

    assert merged["ssid"] == "Resolved Lab"
    assert merged["signal"] == -42
    assert merged["channel"] == 6
    assert merged["clients"] == {"stale-client"}
    assert merged["first_seen"] == datetime(2026, 1, 1, 9, 0, 0)
    assert merged["last_seen"] == datetime(2026, 1, 1, 10, 10, 0)


def test_limits_are_enforced(monkeypatch):
    networks = {}
    for index in range(4):
        networks[f"aa:bb:cc:dd:ee:{index:02x}"] = {
            "ssid": "L" * 400,
            "clients": [f"client-{item}" for item in range(MAX_LIST_ITEMS + 50)],
        }
    monkeypatch.setattr(scan_store, "MAX_NETWORKS", 2)
    payload = _payload(networks)
    assert len(payload["networks"]) == 2
    assert len(payload["networks"][0]["ssid"]) == scan_store.MAX_STRING_LENGTH
    assert len(payload["networks"][0]["clients"]) == MAX_LIST_ITEMS


def test_atomic_write_leaves_no_temporary_file(tmp_path):
    path = tmp_path / "scan.json"
    write_snapshot(path, _payload())
    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    assert list(tmp_path.glob("scan.json.*")) == []
    assert default_snapshot_path(tmp_path) == path


def _menu_app(root: Path) -> RuntimeState:
    console = Console(file=io.StringIO(), width=200, height=24, theme=TUI_THEME, highlight=False)
    logger = Mock()
    logger.log_dir = root / "logs" / "current"
    adapter = SimpleNamespace(get_interface_type=lambda _name: "monitor")
    app = RuntimeState(console, logger, Mock(), adapter)
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    return app


def _write_session_snapshot(root: Path, name: str, bssid: str, mtime: float) -> Path:
    session = root / "logs" / name
    session.mkdir(parents=True)
    path = session / SCAN_FILENAME
    write_snapshot(
        path,
        snapshot_payload(
            {bssid: {"ssid": name, "signal": -40, "channel": 1}},
            captured_at=datetime(2026, 1, 1, 10, 0, 0),
            interface="wlan0mon",
            band="abg",
        ),
    )
    os.utime(path, (mtime, mtime))
    return path


def test_main_menu_resume_loads_the_newest_snapshot(tmp_path):
    from app.controllers.main_menu import run_main_menu

    root = tmp_path
    _write_session_snapshot(root, "old", "aa:bb:cc:dd:ee:01", 1000.0)
    newest = _write_session_snapshot(root, "new", "aa:bb:cc:dd:ee:02", 2000.0)
    app = _menu_app(root)

    with patch("rich.prompt.Prompt.ask", side_effect=["r", "0"]), pytest.raises(SystemExit):
        run_main_menu(app)

    output = app.console.file.getvalue()
    assert "aa:bb:cc:dd:ee:02" in app.networks
    assert "aa:bb:cc:dd:ee:01" not in app.networks
    assert "Restored 1 networks" in output
    assert str(newest) in output
    assert app.last_scan_snapshot == str(newest)


def test_main_menu_resume_refuses_when_nothing_is_saved(tmp_path):
    from app.controllers.main_menu import run_main_menu

    app = _menu_app(tmp_path)
    app.networks["aa:bb:cc:dd:ee:ff"] = {"ssid": "Untouched"}

    with patch("rich.prompt.Prompt.ask", side_effect=["r", "0"]), pytest.raises(SystemExit):
        run_main_menu(app)

    output = app.console.file.getvalue()
    assert "No saved scan snapshot" in output
    assert list(app.networks) == ["aa:bb:cc:dd:ee:ff"]
