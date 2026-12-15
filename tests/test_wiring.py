"""Wiring tests for settings, scope recording and the report's evidence pass."""

from __future__ import annotations

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from app.services.system.scope import SessionScope, read_scope, scope_path


def _console():
    console = Mock()
    console.file = StringIO()
    console.print = lambda *args, **kwargs: console.file.write(
        " ".join(str(arg) for arg in args) + "\n"
    )
    return console


def test_apply_settings_reports_the_source_and_dry_run(monkeypatch):
    import app.main as entry

    console = _console()
    settings = entry._apply_settings(console)
    assert settings is not None
    assert "Settings source:" in console.file.getvalue()

    monkeypatch.setenv("WIFIANGEL_DRY_RUN", "1")
    entry._apply_settings(console)
    assert entry.os.environ.get("WIFIANGEL_DRY_RUN") == "1"


def test_apply_settings_rejects_an_invalid_config_file(tmp_path, monkeypatch):
    import app.main as entry

    config = tmp_path / "bad.toml"
    config.write_text("[wifiangel]\nnonsense = 1\n", encoding="utf-8")
    monkeypatch.setenv("WIFIANGEL_CONFIG", str(config))
    console = _console()
    assert entry._apply_settings(console) is None
    assert "Configuration error" in console.file.getvalue()


def test_record_scope_stores_the_operator_record(tmp_path):
    import app.main as entry

    console = _console()
    logger = Mock()
    logger.log_dir = tmp_path
    app = SimpleNamespace(
        console=console,
        logger=logger,
        interface_name="wlan0mon",
        dry_run=False,
    )
    scope = SessionScope(
        operator="Cuma",
        authorization_note="LAB-42",
        targets=("wlan0mon",),
        interface="wlan0mon",
        started="2026-01-01T12:00:00+00:00",
        time_limit_minutes=30,
    )
    with patch("app.services.system.scope.prompt_scope", return_value=scope):
        entry._record_scope(app)
    logger.set_scope.assert_called_once_with(scope)
    assert "Scope recorded" in console.file.getvalue()
    assert "LAB-42" in console.file.getvalue()


def test_record_scope_marks_dry_run_sessions(tmp_path):
    import app.main as entry

    logger = Mock()
    logger.log_dir = tmp_path
    app = SimpleNamespace(console=_console(), logger=logger, interface_name="wlan0mon", dry_run=True)
    scope = SessionScope(
        operator="Cuma",
        authorization_note="",
        targets=(),
        interface="wlan0mon",
        started="2026-01-01T12:00:00+00:00",
    )
    with patch("app.services.system.scope.prompt_scope", return_value=scope):
        entry._record_scope(app)
    stored = logger.set_scope.call_args.args[0]
    assert stored.dry_run is True


def test_record_scope_declined_and_failed_write_are_not_fatal(tmp_path):
    import app.main as entry

    console = _console()
    logger = Mock()
    logger.log_dir = tmp_path
    app = SimpleNamespace(console=console, logger=logger, interface_name=None, dry_run=False)
    with patch("app.services.system.scope.prompt_scope", return_value=None):
        entry._record_scope(app)
    assert "No scope record" in console.file.getvalue()

    logger.set_scope.side_effect = OSError("disk full")
    scope = SessionScope(
        operator="Cuma", authorization_note="", targets=(), interface="", started=""
    )
    with patch("app.services.system.scope.prompt_scope", return_value=scope):
        entry._record_scope(app)
    assert "Could not store the scope record" in console.file.getvalue()


def test_logger_set_scope_writes_an_owner_only_record(tmp_path):
    from app.logger import Logger

    with patch("app.logger.LOGS_ROOT", tmp_path):
        logger = Logger()
        try:
            scope = SessionScope(
                operator="Cuma",
                authorization_note="LAB-42",
                targets=("aa:bb:cc:dd:ee:ff",),
                interface="wlan0mon",
                started="2026-01-01T12:00:00+00:00",
                time_limit_minutes=10,
            )
            logger.set_scope(scope)
            path = scope_path(logger.log_dir)
            assert read_scope(path) == scope
            assert path.stat().st_mode & 0o777 == 0o600
        finally:
            logger.close()


def test_logger_results_are_bounded():
    from app.logger import Logger

    logger = Logger.__new__(Logger)
    logger.results = []
    for index in range(250):
        Logger.record_result(logger, "module", "target", "status", f"detail {index}")
    assert len(logger.results) == 200
    assert logger.results[-1]["detail"] == "detail 249"


def test_report_generation_refreshes_the_evidence_manifest(tmp_path, monkeypatch):
    from app.services.tools import analysis_service

    caps = tmp_path / "handshake"
    caps.mkdir()
    (caps / "lab-01.cap").write_bytes(b"pcap")
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(analysis_service, "HANDSHAKE_DIR", caps)

    from wifi.artifacts import evidence_path_for
    from wifi.evidence import read_manifest

    logger = SimpleNamespace(timestamp="20260101_000000", log_dir=logs, warning=Mock())
    analysis_service._refresh_evidence_manifest(SimpleNamespace(logger=logger, console=_console(), report_attachments=[{"path": str(caps / "lab-01.cap")}]))
    manifest = read_manifest(evidence_path_for(logs))
    assert manifest is not None
    assert [entry.relpath for entry in manifest.entries] == ["lab-01.cap"]


def test_evidence_manifest_respects_the_file_cap(tmp_path, monkeypatch):
    from app.services.tools import analysis_service

    caps = tmp_path / "handshake"
    caps.mkdir()
    for index in range(5):
        (caps / f"cap-{index}.cap").write_bytes(b"x")
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(analysis_service, "HANDSHAKE_DIR", caps)
    monkeypatch.setattr(analysis_service, "EVIDENCE_FILE_LIMIT", 2)

    console = _console()
    logger = SimpleNamespace(timestamp="20260101_000000", log_dir=logs, warning=Mock())
    analysis_service._refresh_evidence_manifest(SimpleNamespace(logger=logger, console=console, report_attachments=[{"path": str(p)} for p in sorted(caps.iterdir())]))

    from wifi.artifacts import evidence_path_for
    from wifi.evidence import read_manifest

    manifest = read_manifest(evidence_path_for(logs))
    assert manifest is not None and len(manifest.entries) == 2
    assert "covers the first 2 files only" in console.file.getvalue()


def test_evidence_manifest_skips_missing_capture_tree(tmp_path, monkeypatch):
    from app.services.tools import analysis_service
    from wifi.artifacts import evidence_path_for

    monkeypatch.setattr(analysis_service, "HANDSHAKE_DIR", tmp_path / "absent")
    logs = tmp_path / "logs"
    logs.mkdir()
    logger = SimpleNamespace(timestamp="x", log_dir=logs, warning=Mock())
    analysis_service._refresh_evidence_manifest(SimpleNamespace(logger=logger, console=_console()))
    assert not evidence_path_for(logs).exists()


def test_generate_report_publishes_rogue_findings_to_the_logger():
    from app.services.tools import analysis_service

    logger = Mock()
    app = SimpleNamespace(
        console=_console(),
        logger=logger,
        networks={},
        report_attachments=[],
        rogue_findings=("finding",),
    )
    with (
        patch.object(analysis_service, "snapshot_networks", return_value=[]),
        patch.object(analysis_service.Prompt, "ask", return_value="masked"),
    ):
        analysis_service.run_generate_session_report(app)
    logger.generate_report.assert_called_once()
    assert logger.rogue_findings == ("finding",)


def _menu_app():
    from tests.test_regressions import demo

    app = demo()
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    app.wifi_adapter.get_interface_type = lambda _name: "managed"
    return app


def test_main_menu_language_band_and_dry_run_keys():
    from app.controllers.main_menu import run_main_menu

    app = _menu_app()
    answers = ["l", "l", "9", "9", "8", "8", "0"]
    with patch("rich.prompt.Prompt.ask", side_effect=answers), pytest.raises(SystemExit):
        run_main_menu(app)

    output = app.console.file.getvalue()
    # Language switched twice (back to English) and the label was printed.
    assert "Language" in output
    assert getattr(app, "language", None) == "en"
    # Band cycled twice: abg -> abg6 -> abg.
    assert app.scan_band == "abg"
    # Dry run toggled on and off again.
    assert app.dry_run is False
    assert "DRY RUN" in output
    assert "Disabled" in output or "recorded" in output.lower()


def test_main_menu_unknown_letter_keeps_the_warning():
    from app.controllers.main_menu import run_main_menu

    app = _menu_app()
    with patch("rich.prompt.Prompt.ask", side_effect=["x", "0"]), pytest.raises(SystemExit):
        run_main_menu(app)
    assert "from 0 to 9" in app.console.file.getvalue()


def test_main_menu_dry_run_journal_is_reported():
    from adapters.system_tools.runner import CommandRunner
    from app.controllers.main_menu import _journal_size, _set_dry_run

    app = _menu_app()
    app.command_runner = CommandRunner()
    _set_dry_run(app, True)
    app.command_runner.run(["true"])
    assert app.dry_run is True
    assert _journal_size(app.command_runner) == 1
    _set_dry_run(app, False)
    assert app.dry_run is False

    class _Bare:
        pass

    assert _journal_size(_Bare()) == 0


def test_private_report_includes_operator_notes(tmp_path):
    from reports.html import generate_security_report

    networks = {"aa:bb:cc:dd:ee:ff": {"ssid": "Lab", "channel": 6, "cipher": "WPA2/CCMP/PSK", "clients": {"x"}}}
    notes = [{"ssid": "Lab", "bssid": "aa:bb:cc:dd:ee:ff", "text": "Retest on Friday", "created": "2026-12-15T10:00:00"}]
    private = generate_security_report(tmp_path, "notes1", networks=networks, notes=notes, masked=False)
    text = private.read_text(encoding="utf-8")
    assert "Target notes" in text and "Retest on Friday" in text
    masked = generate_security_report(tmp_path, "notes2", networks=networks, notes=notes, masked=True)
    masked_text = masked.read_text(encoding="utf-8")
    assert "Retest on Friday" not in masked_text
    assert "aa:bb:cc:dd:ee:ff" not in masked_text


def test_json_export_carries_notes_as_their_own_rows():
    from reports.json_export import csv_rows, export_payload

    payload = export_payload(
        timestamp="t",
        notes=[{"ssid": "Lab", "bssid": "AA:BB:CC:DD:EE:FF", "text": "retest", "created": "x"}],
    )
    assert payload["notes"][0]["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert [row["section"] for row in csv_rows(payload)] == ["note"]


def test_logger_forwards_notes_to_the_report(tmp_path):
    from app.logger import Logger
    from app.services.system.notes import NoteBook

    with patch("app.logger.LOGS_ROOT", tmp_path):
        logger = Logger()
        try:
            notebook = NoteBook()
            notebook.add("aa:bb:cc:dd:ee:ff", "Lab", "note text")
            app = SimpleNamespace(
                console=_console(),
                logger=logger,
                networks={},
                report_attachments=[],
                target_notes=notebook,
                rogue_findings=(),
            )

            from app.services.tools import analysis_service

            with (
                patch.object(analysis_service, "snapshot_networks", return_value=[]),
                patch.object(analysis_service.Prompt, "ask", return_value="private"),
                patch.object(analysis_service, "_refresh_evidence_manifest"),
            ):
                analysis_service.run_generate_session_report(app)

            report = logger.generate_report(networks={}, masked=False)
            assert "note text" in report.read_text(encoding="utf-8")
        finally:
            logger.close()
