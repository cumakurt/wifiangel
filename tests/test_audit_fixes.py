"""Regression cases from the third audit. No network access or live processes."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
import os
import shutil
import subprocess
import sys
import venv

import pytest

from app.logger import Logger
from app.offline import health, preview
from app.report_library import Entry, Library, read_library, read_summary
from app.services.system.lifecycle_service import cleanup_and_exit
from app.services.tools.analysis_service import (
    run_show_network_stats,
    run_client_analysis,
    run_channel_optimizer,
)
from app.services.tools.session_browser import render_session_page
from app.ui.report_dashboard import Browser, Dashboard, run_dashboard, run_home
from reports.html import generate_security_report
from tests.test_dashboard import ROOT, stored, terminal
from tests.test_regressions import demo


def test_exports_are_immutable_even_when_written_concurrently(tmp_path):
    with patch("app.logger.LOGS_ROOT", tmp_path / "logs"):
        logger = Logger()
        try:
            first = logger.generate_report({"first": {}})
            original = first.read_bytes()

            def save(n):
                return logger.generate_report({str(i): {} for i in range(n)})

            with ThreadPoolExecutor(max_workers=5) as pool:
                versions = list(pool.map(save, range(2, 12)))
            assert first.read_bytes() == original
            assert len(read_library(tmp_path).entries) == 11
            assert [read_summary(path).counts[0] for path in versions] == list(range(2, 12))
            assert all(path.stat().st_mode & 0o777 == 0o600 for path in versions)
        finally:
            logger.close()


def test_failed_revision_preserves_first_export(tmp_path):
    first = generate_security_report(tmp_path, "session")
    before = first.read_bytes()
    with patch("reports.html.write_private", side_effect=OSError("disk full")), pytest.raises(OSError):
        generate_security_report(tmp_path, "session", networks={"x": {}})
    assert list(tmp_path.iterdir()) == [first]
    assert first.read_bytes() == before


@pytest.mark.parametrize("width", [36, 56, 80, 120])
def test_partial_statistics_preserve_valid_records_and_zero(width):
    app = demo(width)
    app.networks.update(
        {
            "empty": {},
            "bad": {"clients": None, "channel": "6", "last_seen": "bad"},
            "valid": {"ssid": "Demo", "clients": [], "channel": 0, "signal": 0, "data_packets": 0},
        }
    )
    run_show_network_stats(app)
    run_client_analysis(app)
    run_channel_optimizer(app)
    text = app.console.file.getvalue()
    assert "Demo" in text and "—" in text and "client-1" in text


def test_statistics_do_not_format_hidden_pages():
    app = demo()
    stamp = Mock()
    stamp.strftime.return_value = "12:00:00"
    for n in range(500):
        app.networks[n] = dict(app.networks["example"], last_seen=stamp)
    run_show_network_stats(app)
    assert 0 < stamp.strftime.call_count <= app.console.height


def test_transient_shutdown_retries_only_failed_step():
    app = demo()
    app.wifi_adapter.pending_restore = {"demo": "original"}
    app.wifi_adapter.restore_session = Mock(side_effect=[RuntimeError("busy"), None])
    with pytest.raises(SystemExit) as result:
        cleanup_and_exit(app)
    assert result.value.code == 0
    assert app.wifi_adapter.restore_session.call_count == 2
    app.command_runner.close.assert_called_once()


def test_failed_shutdown_can_be_reentered():
    app = demo()
    app.wifi_adapter.pending_restore = {"demo": "original"}
    app.wifi_adapter.restore_session = Mock(side_effect=[PermissionError("denied"), None])
    for code in (1, 0, 0):
        with pytest.raises(SystemExit) as result:
            cleanup_and_exit(app)
        assert result.value.code == code
    assert app.wifi_adapter.restore_session.call_count == 2


def test_server_cleanup_surfaces_errors_and_attempts_socket_close():
    from app.services.attacks.lab_portal import LabCaptivePortal

    server = Mock()
    server.shutdown.side_effect = OSError("busy")
    thread = Mock()
    thread.is_alive.side_effect = [True, True, False]
    portal = SimpleNamespace(_httpd=server, _thread=thread)
    with pytest.raises(RuntimeError, match="busy"):
        LabCaptivePortal.stop(portal)
    server.server_close.assert_called_once()
    thread.join.assert_called_once_with(timeout=2)


def test_health_of_isolated_empty_environment(tmp_path, capsys):
    env = tmp_path / ".venv"
    venv.EnvBuilder(with_pip=False).create(env)
    assert health(env, True) == 1
    assert "rich —" in capsys.readouterr().out


def test_health_timeout_is_recoverable(tmp_path):
    (tmp_path / "pyvenv.cfg").write_text("version = 3.14.10")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/python").symlink_to(sys.executable)
    with patch("app.offline.subprocess.run", side_effect=subprocess.TimeoutExpired("python", 5)):
        assert health(tmp_path, False) == 1


def test_interactive_environment_opens_application(tmp_path, monkeypatch):
    import app.main as app_main
    import wifiangel

    prefix = tmp_path / "py"
    prefix.mkdir()
    (prefix / ".wifiangel-offline").touch()
    monkeypatch.setattr(sys, "prefix", str(prefix))
    monkeypatch.setenv("WIFIANGEL_INTERACTIVE", "1")
    monkeypatch.setattr(sys, "argv", ["wifiangel.py"])
    monkeypatch.setattr(app_main, "main", lambda: 7)
    assert wifiangel.main() == 7


def test_offline_marker_without_interactive_environment_opens_home(tmp_path, monkeypatch):
    import app.offline as offline_mod
    import wifiangel

    prefix = tmp_path / "py"
    prefix.mkdir()
    (prefix / ".wifiangel-offline").touch()
    monkeypatch.setattr(sys, "prefix", str(prefix))
    monkeypatch.delenv("WIFIANGEL_INTERACTIVE", raising=False)
    monkeypatch.setattr(sys, "argv", ["wifiangel.py"])
    captured = {}

    def offline(args):
        captured["args"] = args
        return 3

    monkeypatch.setattr(offline_mod, "main", offline)
    assert wifiangel.main() == 3
    assert captured["args"] == ["--home", "--lang", "tr"]


def test_launcher_uses_project_library_but_accepts_caller_relative_preview(tmp_path):
    project = tmp_path / "test project"
    project.mkdir()
    for file in ("run.sh", "wifiangel.py"):
        shutil.copy(ROOT / file, project)
    (project / "app").symlink_to(ROOT / "app", target_is_directory=True)
    profile = project / ".venv"
    (profile / "bin").mkdir(parents=True)
    (profile / "bin/python").symlink_to(sys.executable)
    (profile / ".wifiangel-offline").touch()
    stored(project, "logs", 8)
    (tmp_path / "local file.html").write_text("<h1>External demo</h1>")
    for args, wanted in [
        (["--home", "--lang", "tr"], "1–1 / 1"),
        (["--dashboard"], "1–1 / 1"),
        (["--offline"], "Saved reports 1"),
        (["--offline", "local file.html"], "External demo"),
    ]:
        env = os.environ.copy()
        env.pop("FORCE_COLOR", None)
        env.pop("TTY_COMPATIBLE", None)
        output = subprocess.run(
            ["bash", str(project / "run.sh"), *args],
            cwd=tmp_path,
            text=True,
            capture_output=True,
            timeout=5,
            check=True,
            env=env,
        )
        assert wanted in output.stdout


def test_changed_metadata_matches_opened_report(tmp_path):
    path = stored(tmp_path, "logs", 8)
    browser = Browser(read_library(tmp_path))
    path.write_text("<h1>Latest version of report</h1>")
    console = terminal()
    Dashboard(console, browser, False).open(browser.rows[0])
    output = console.file.getvalue()
    assert "File changed" in output and "Latest version" in output
    assert f"{path.stat().st_size} B" in output


def test_standard_large_report_reads_bounded_header_and_can_compare(tmp_path):
    path = generate_security_report(tmp_path, "large", {"first": {"clients": {"x"}}})
    with path.open("ab") as f:
        f.truncate(9 * 1024 * 1024)
    summary = read_summary(path)
    assert summary.header_only and summary.counts == (1, 1, 0)
    assert "header only" in preview(path)[-1]
    assert "yalnızca" in preview(path, tr=True)[-1]
    previous = generate_security_report(tmp_path, "older", {})
    console = terminal()
    Dashboard(console, Browser(Library(())), False).compare(Entry(previous, 0, 0), summary.source)
    assert "+1" in console.file.getvalue()


@pytest.mark.parametrize("width", [36, 40, 52, 60, 80, 120])
def test_session_numbers_remain_readable(width):
    app = demo(width=width)
    rows = [
        SimpleNamespace(modified=1700000000, kind="reporting", label="20261214_112200", status="completed")
        for _ in range(12)
    ]
    render_session_page(app, rows, 1, 3, 30)
    lines = app.console.file.getvalue().splitlines()
    for i in range(1, 13):
        assert any(line.lstrip().startswith(f"{i} ") for line in lines)
    assert len(lines) < app.console.height


@pytest.mark.parametrize("width", [36, 40, 52, 80])
def test_repeated_filenames_have_distinct_session_labels(width):
    rows = tuple(
        Entry(Path(f"logs/20261214_12345{i}/auto_hack_report.html"), 1577880000000000000, 2048)
        for i in (1, 2)
    )
    console = terminal(width, 16)
    Dashboard(console, Browser(Library(rows)), True).draw()
    output = console.file.getvalue()
    assert "123451" in output and "123452" in output


def test_age_filter_is_visible_and_can_be_reset(tmp_path):
    path = stored(tmp_path, "logs", 1)
    os.utime(path, None)
    console = terminal()
    with patch.object(console, "input", side_effect=["x", "0"]):
        assert run_dashboard(tr=True, console=console, base=tmp_path, older_than=30) == 0
    out = console.file.getvalue()
    assert "≥30 gün" in out and "Eşleşme yok" in out and "1–1 / 1" in out


@pytest.mark.parametrize("cmd", ["0", "q", EOFError, KeyboardInterrupt])
def test_incomplete_listing_consistent_exit_code(cmd):
    console = terminal()
    with (
        patch("app.ui.report_dashboard.read_library", return_value=Library((), 1)),
        patch.object(console, "input", side_effect=[cmd]),
    ):
        assert run_dashboard(console=console) == 1


def test_home_navigation_and_language(tmp_path):
    stored(tmp_path, "logs", 2)
    console = terminal()
    check = Mock(return_value=0)
    with patch.object(console, "input", side_effect=["2", "", "4", "3", "", "1", "0", "0"]):
        assert run_home(tr=True, base=tmp_path, console=console, check=check) == 0
    check.assert_called_once_with(False)
    text = console.file.getvalue()
    assert all(word in text for word in ("Ana menü", "Demo", "Main menu", "Environment ready", "Reports"))


def test_replaced_report_with_same_size_is_rejected(tmp_path):
    from app.report_library import _Summary

    report = stored(tmp_path, "logs", 2, "<h1>First</h1>")
    replacement = tmp_path / "replacement.html"
    replacement.write_text("<h1>Other</h1>")
    original = _Summary.close

    def switch_file(parser):
        original(parser)
        replacement.replace(report)

    with patch.object(_Summary, "close", switch_file), pytest.raises(ValueError, match="replaced"):
        read_summary(report)


def test_missing_session_date_preserves_selection():
    app = demo()
    row = SimpleNamespace(modified=None, kind="report", label="Undated", status="saved")
    render_session_page(app, [row], 0, 1, 1)
    out = app.console.file.getvalue()
    assert "Undated" in out and "—" in out


def test_report_name_collision_cannot_loop_forever(tmp_path):
    with patch("reports.html.uuid4", return_value=SimpleNamespace(hex="a" * 32)):
        first = generate_security_report(tmp_path, "fixed")
        second = generate_security_report(tmp_path, "fixed")
        with pytest.raises(FileExistsError):
            generate_security_report(tmp_path, "fixed")
    assert set(tmp_path.iterdir()) == {first, second}


def test_incomplete_record_does_not_end_menu_session():
    from app.controllers.tools_menu import run_tools_menu

    app = demo()
    app.networks["example"]["clients"] = None
    app.show_network_stats = lambda: run_show_network_stats(app)
    with patch("rich.prompt.Prompt.ask", side_effect=["2", "0"]):
        run_tools_menu(app)
    assert app.current_menu == "main"
    assert "—" in app.console.file.getvalue()
    app.logger.error.assert_not_called()
