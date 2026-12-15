"""Scope time-limit enforcement across the capture flows (offline)."""

from __future__ import annotations

from datetime import datetime
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rich.console import Console

from app.services.attacks import handshake_engine, sae_flow, wep_flow
from app.services.attacks.capture_guard import CaptureGuard
from app.services.system.scope import (
    SessionScope,
    describe_remaining,
    scope_deadline,
    scope_expired,
)

STARTED = "2026-01-01T10:00:00+00:00"


class _Logger:
    def __init__(self, scope=None):
        self.scope = scope
        self.messages: list[str] = []
        self.results: list[tuple[str, str, str, str]] = []

    def _record(self, msg, *args, **kwargs):
        self.messages.append(str(msg))

    info = _record
    warning = _record
    error = _record
    debug = _record

    def record_result(self, module, target, status, detail=""):
        self.results.append((module, target, status, detail))


def _app(scope=None, **overrides):
    app = SimpleNamespace(
        interface_name="wlan0mon",
        console=Console(file=StringIO(), width=120),
        logger=_Logger(scope),
        networks={},
        current_menu="attack",
        dry_run=False,
        wifi_adapter=None,
        command_runner=SimpleNamespace(which=lambda _tool: None),
    )
    for key, value in overrides.items():
        setattr(app, key, value)
    return app


def _scope(*, minutes=1, started=STARTED):
    return SessionScope(
        operator="Tester",
        authorization_note="LAB-1",
        targets=("aa:bb:cc:dd:ee:ff",),
        interface="wlan0mon",
        started=started,
        time_limit_minutes=minutes,
    )


def test_no_scope_never_expires():
    guard = CaptureGuard(_app())

    assert guard.expired() is False
    assert guard.deadline_note() == ""
    assert scope_deadline(None) is None
    assert describe_remaining(None) == "no limit"


def test_one_minute_scope_expires_with_a_controlled_clock():
    scope = _scope(minutes=1)
    guard = CaptureGuard(_app(), scope=scope)
    within = datetime.fromisoformat("2026-01-01T10:00:30+00:00")
    after = datetime.fromisoformat("2026-01-01T10:01:00+00:00")

    assert scope_deadline(scope) == datetime.fromisoformat("2026-01-01T10:01:00+00:00")
    assert guard.expired(within) is False
    assert guard.expired(after) is True
    assert scope_expired(scope, after) is True
    assert describe_remaining(scope, within) == "1 min left"
    assert describe_remaining(scope, after) == "expired"
    assert describe_remaining(_scope(minutes=0)) == "no limit"


def test_handshake_loop_stops_and_marks_scope_expired(tmp_path):
    scope = _scope(minutes=1)
    app = _app(scope, selected_network="aa:bb:cc:dd:ee:ff")
    network = {"ssid": "Lab", "channel": 6, "clients": set(), "cipher": "WPA2"}
    app.networks = {"aa:bb:cc:dd:ee:ff": network}
    process = SimpleNamespace(poll=lambda: None)
    created = {}
    original_create = handshake_engine.create_capture_session

    def create(interface, target):
        session = original_create(interface, target)
        created["session"] = session
        return session

    with (
        patch.object(handshake_engine, "HANDSHAKE_DIR", tmp_path),
        patch.object(
            handshake_engine,
            "require_selected_network",
            return_value=("aa:bb:cc:dd:ee:ff", network),
        ),
        patch.object(
            handshake_engine,
            "recommend_assessment",
            return_value=SimpleNamespace(
                skip_psk_capture=False,
                skip_deauth=True,
                menu_label="handshake",
                module_id="psk",
                akm_label="PSK",
            ),
        ),
        patch.object(handshake_engine, "render_playbook_panel"),
        patch.object(handshake_engine, "create_capture_session", side_effect=create),
        patch.object(handshake_engine, "spawn_process", return_value=process),
        patch.object(handshake_engine, "stop_process"),
        patch.object(handshake_engine, "write_manifest"),
        patch.object(handshake_engine, "refresh_pmkid_hash"),
        patch.object(handshake_engine, "analyze_best_capture", return_value=None),
        patch.object(handshake_engine, "update_session_quality"),
        patch.object(handshake_engine, "promote_best_capture", return_value=None),
        patch.object(handshake_engine, "queue_hashcat_job", return_value=""),
        patch.object(handshake_engine, "_render_capture_summary", return_value=""),
    ):
        handshake_engine.run_handshake_capture_engine(app)

    assert created["session"].status == "scope_expired"
    assert "Authorized capture window expired" in app.console.file.getvalue()
    assert app.current_menu == "attack"


def test_wep_collection_prints_the_scope_stop_message():
    scope = _scope()
    app = _app(scope)
    guard = CaptureGuard(app, scope=scope)
    guard.start()
    try:
        with (
            patch.object(wep_flow, "spawn_process", return_value=None),
            patch.object(wep_flow, "terminate_process"),
        ):
            wep_flow.collect_ivs(app, "wlan0mon", "aa:bb:cc:dd:ee:ff", Path("x"), seconds=30, guard=guard)
    finally:
        guard.stop()

    assert "Authorized capture window expired" in app.console.file.getvalue()


def test_sae_loop_prints_the_scope_stop_message(tmp_path):
    scope = _scope()
    app = _app(
        scope,
        command_runner=SimpleNamespace(which=lambda _tool: "/usr/bin/hcxpcapngtool"),
    )
    network = {"ssid": "Lab", "channel": 6, "clients": set(), "cipher": "WPA3"}
    process = SimpleNamespace(poll=lambda: None)

    with (
        patch.object(sae_flow, "HANDSHAKE_DIR", tmp_path),
        patch.object(
            sae_flow,
            "require_selected_network",
            return_value=("aa:bb:cc:dd:ee:ff", network),
        ),
        patch.object(
            sae_flow,
            "recommend_assessment",
            return_value=SimpleNamespace(skip_deauth=True, menu_label="SAE"),
        ),
        patch.object(sae_flow, "render_playbook_panel"),
        patch.object(sae_flow, "_monitor_ready", return_value=True),
        patch.object(sae_flow, "_lock_channel", return_value=True),
        patch.object(sae_flow, "spawn_process", return_value=process),
        patch.object(sae_flow, "terminate_process"),
        patch.object(sae_flow, "_render_sae_result"),
    ):
        sae_flow.run_sae_attack(app)

    assert "Authorized capture window expired" in app.console.file.getvalue()
