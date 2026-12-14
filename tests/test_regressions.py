"""Hardware-free checks for recovery, display, reporting and privacy."""

from datetime import datetime
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from adapters.system_tools import CommandResult
from app.context.runtime_state import RuntimeState
from app.controllers.main_menu import run_main_menu
from app.controllers.tools_menu import render_tools, run_tools_menu
from app.logger import Logger
from app.offline import preview
from app.privacy import log_line, write_private
from app.services.system.lifecycle_service import cleanup_and_exit
from app.services.tools.analysis_service import (
    posture,
    run_channel_optimizer,
    run_client_analysis,
    run_show_network_stats,
    run_signal_analyzer,
)
from app.services.tools.session_browser import manage_attachments, run_session_browser
from app.services.tools.speed_test_service import run_speed_test
from app.ui import TUI_THEME
from reports.html import _tail, generate_security_report
from wifi.sessions import discover_lab_sessions


def demo(width=80):
    console = Console(file=StringIO(), width=width, height=24, theme=TUI_THEME, highlight=False)
    app = RuntimeState(console, Mock(), Mock(), SimpleNamespace(pending_restore={}))
    now = datetime(2025, 1, 1, 10, 11, 12)
    app.networks["example"] = {
        "ssid": "Ofis [test] ağ",
        "channel": 1,
        "signal": -64,
        "cipher": "WPA2/CCMP/PSK",
        "clients": {"client-1", "client-2"},
        "data_packets": 941,
        "first_seen": now,
        "last_seen": now,
    }
    app.selected_network = "example"
    return app


@pytest.mark.parametrize("width", [40, 52, 60, 80, 92, 120])
def test_tools_fit(width):
    app = demo(width)
    render_tools(app.console)
    output = app.console.file.getvalue()
    assert "Main menu" in output and "Session browser" in output
    assert len(output.splitlines()) <= 23


@pytest.mark.parametrize("width", [52, 56, 60, 80, 92, 96, 100, 120])
def test_stats_show_literal_names_and_complete_time(width):
    app = demo(width)
    run_show_network_stats(app)
    output = app.console.file.getvalue()
    assert "Ofis [test] ağ" in output
    assert "10:11:12" in output


def test_stats_limit_preview():
    app = demo()
    for n in range(499):
        app.networks[n] = app.networks["example"]
    run_show_network_stats(app)
    output = app.console.file.getvalue()
    assert "/ 500" in output and len(output.splitlines()) <= 24


def test_clients_do_not_inherit_packet_counts():
    app = demo()
    run_client_analysis(app)
    output = app.console.file.getvalue()
    assert "941" not in output and "client-2" in output


def test_history_is_not_a_fresh_sample():
    app = demo()
    with patch("app.services.tools.analysis_service.Live") as live:
        run_signal_analyzer(app)
        live.assert_not_called()
    assert "Historical" in app.console.file.getvalue()


def test_no_data_is_not_an_endorsement():
    app = demo()
    app.networks.clear()
    run_channel_optimizer(app)
    assert "No observations" in app.console.file.getvalue()
    assert posture({"cipher": "OPN"})[0] == "High"
    assert posture({"cipher": "?"})[0] == "Unknown"


def test_back_then_interrupt_exits_once():
    app = demo()
    app.wifi_adapter.get_interface_type = lambda _: "managed"
    app.show_tools_menu = lambda: run_tools_menu(app)
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["invalid", "5", "0", KeyboardInterrupt]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)
    assert app.current_menu == "main"
    assert "Choose an option" in app.console.file.getvalue()
    app.cleanup_and_exit.assert_called_once()


def test_clean_exit_never_modifies_adapter_or_firewall():
    app = demo()
    with patch("subprocess.run") as system, pytest.raises(SystemExit) as status:
        cleanup_and_exit(app)
    assert status.value.code == 0
    system.assert_not_called()


def test_failed_cleanup_is_not_success():
    app = demo()
    app._lab_nat_pending = True
    app.wifi_adapter.pending_restore = {"demo": "original"}
    app.wifi_adapter.restore_session = Mock(side_effect=RuntimeError("unverified"))
    with (
        patch("app.services.system.lifecycle_service.remove_evil_twin_nat", side_effect=OSError),
        pytest.raises(SystemExit) as status,
    ):
        cleanup_and_exit(app)
    assert status.value.code == 1
    assert app.wifi_adapter.restore_session.call_count == 2
    output = app.console.file.getvalue()
    assert "Cleanup incomplete" in output and "Cleanup completed" not in output


def test_failed_measurement_does_not_get_a_rating():
    app = demo()
    app.create_header = lambda: "Speed"
    app.command_runner.run.side_effect = [
        CommandResult((), 0, "200 100000000 8"),
        CommandResult((), 1),
        CommandResult((), 1),
    ]
    with patch("rich.prompt.Confirm.ask", return_value=True):
        run_speed_test(app)
    output = app.console.file.getvalue()
    assert "100.00 Mbps" in output and "Unavailable" in output and "30.00 Mbps" not in output
    assert "Incomplete test" in output


@pytest.mark.parametrize(
    "example",
    [
        "Authorization: Bearer DUMMY",
        "cookie: a=one; b=DUMMY",
        '{"password":"a DUMMY"}',
        "set-cookie: id=DUMMY; Secure",
        "api_key=DUMMY",
        "wpa_passphrase=DUMMY",
    ],
)
def test_redaction(example):
    assert "DUMMY" not in log_line(example)


def test_private_output_and_bounded_tail(tmp_path):
    path = tmp_path / "main.log"
    write_private(path, "".join(f"{n} - info - row {n}\n" for n in range(1000)))
    assert path.stat().st_mode & 0o777 == 0o600
    rows, partial = _tail(path)
    assert partial and len(rows) == 500 and rows[0].startswith("500 ")
    rows, partial = _tail(path, max_bytes=60)
    assert partial and rows[-1].endswith("999") and all("info" in line for line in rows)
    page = generate_security_report(tmp_path, "demo", masked=False).read_text()
    assert "Partial history" in page and "row 499" not in page


def test_log_has_separate_fields_and_masked_report_omits_names(tmp_path):
    with patch("app.logger.LOGS_ROOT", tmp_path):
        logger = Logger()
        try:
            logger.log_network("Ofis - Guest", "password=DUMMY")
            page = logger.generate_report(masked=False).read_text()
            assert "Ofis - Guest</td>" in page and "DUMMY" not in page
            assert logger.network_log.stat().st_mode & 0o777 == 0o600
            assert logger.log_dir.stat().st_mode & 0o777 == 0o700
            masked = logger.generate_report(demo().networks, [{"label": "LOCAL"}]).read_text()
            for marker in ("LOCAL", "Ofis", "client-1", "example"):
                assert marker not in masked
        finally:
            logger.close()


def test_old_report_preview_omits_sensitive_cells_and_scripts(tmp_path):
    path = tmp_path / "old.html"
    path.write_text("<h1>Overview</h1><script>alert(1)</script><table><tr><td>DUMMY</td></tr></table>")
    assert preview(path) == ["Overview"]


def test_failed_atomic_export_preserves_existing_report(tmp_path):
    path = tmp_path / "old.html"
    path.write_text("original")
    with patch("os.fsync", side_effect=OSError("disk full")), pytest.raises(OSError):
        write_private(path, "replacement")
    assert list(tmp_path.iterdir()) == [path] and path.read_text() == "original"


def test_session_list_is_not_truncated_or_reread(tmp_path):
    for i in range(90):
        (tmp_path / str(i)).mkdir()
    rows = discover_lab_sessions(
        handshake_dir=tmp_path / "empty", auto_hack_dir=tmp_path / "empty", mitm_dir=tmp_path
    )
    assert len(rows) == 90
    app = demo()
    with (
        patch("app.services.tools.session_browser._load_sessions", return_value=rows) as load,
        patch("rich.prompt.Prompt.ask", side_effect=["n", "p", "/", "none", "0"]),
    ):
        run_session_browser(app)
    load.assert_called_once()
    assert "0 sessions" in app.console.file.getvalue()


def test_remove_attachment():
    app = demo()
    app.report_attachments = [{"label": "a"}, {"label": "b"}]
    with patch("rich.prompt.Prompt.ask", side_effect=["1", "0"]):
        manage_attachments(app)
    assert app.report_attachments == [{"label": "b"}]


def test_report_failure_does_not_create_empty_output(tmp_path):
    from app.services.attacks.auto_hack_orchestrator import generate_html_report

    folder = tmp_path / "20260509_120000"
    folder.mkdir()
    out = folder / "report.html"
    with patch("app.services.attacks.auto_hack_orchestrator.write_private", side_effect=OSError("disk full")):
        app = demo()
        assert not generate_html_report(app, folder, [], out)
        app.logger.error.assert_called_once()
        assert not out.exists()


def test_firewall_errors_distinguish_absence_from_permission():
    from cleanup.iptables import _run_iptables

    with patch("cleanup.iptables.subprocess.run") as execute:
        execute.return_value = SimpleNamespace(returncode=1, stderr=b"No chain/target/match by that name.")
        assert _run_iptables(["iptables", "-X", "example"]) == 0
        execute.return_value = SimpleNamespace(returncode=1, stderr=b"Permission denied")
        with pytest.raises(RuntimeError):
            _run_iptables(["iptables", "-X", "example"])


def test_no_action_when_speed_test_declined():
    app = demo()
    app.create_header = lambda: "Speed"
    with patch("rich.prompt.Confirm.ask", return_value=False):
        run_speed_test(app)
    app.command_runner.run.assert_not_called()


def test_inactive_lab_cleanup_leaves_host_untouched(tmp_path):
    from app.services.attacks.evil_twin_service import cleanup_evil_twin

    app = demo()
    with (
        patch("subprocess.run") as system,
        patch("app.services.attacks.evil_twin_service.remove_evil_twin_nat") as remove,
    ):
        cleanup_evil_twin(app, {}, tmp_path)
        system.assert_not_called()
        remove.assert_not_called()
        app.command_runner.run.assert_not_called()


def test_offline_needs_no_session_packages(tmp_path):
    from app.offline import main

    path = tmp_path / "summary.html"
    path.write_text("<h1>Test</h1><p>Demo</p><table><tr><td>Private</td></tr></table>")
    with patch("subprocess.run") as system, patch("sys.stdout", new_callable=StringIO) as stream:
        main(["--offline", str(path), "--lang", "tr"])
        assert "Rapor özeti" in stream.getvalue()
        assert "Private" not in stream.getvalue()
        system.assert_not_called()


def test_selector_does_not_expose_untrusted_fields(tmp_path):
    rows = demo().networks
    rows["example"]["cipher"] = "DUMMY"
    html = generate_security_report(tmp_path, "foo", networks=rows, masked=True).read_text()
    assert "DUMMY" not in html


def test_snapshot_when_mapping_changes_during_render():
    app = demo()

    class Change:
        def strftime(self, _):
            app.networks["new"] = dict(app.networks["example"])
            return "12:34:56"

    app.networks["example"]["last_seen"] = Change()
    run_show_network_stats(app)
    assert "12:34:56" in app.console.file.getvalue()
    assert len(app.networks) == 2


def test_default_export_masks_and_previews_counts(tmp_path):
    rows = demo().networks
    rows["missing"] = {"clients": None}
    report = generate_security_report(tmp_path, "default", networks=rows)
    html = report.read_text()
    assert "Ofis" not in html and "example" not in html
    assert "Masked summary" in html
    lines = preview(report)
    assert "Networks 2" in lines and "Observed clients —" in lines
    assert "Distinct clients in complete records only: 2" in html
    assert "Attachments 0" in lines and "Filter rows" not in lines


@pytest.mark.parametrize(
    "args", [["--offline", "--older-than", "-1"], ["--filter", "demo"], ["--health", "--older-than", "2"]]
)
def test_invalid_offline_filter_combinations(args):
    from app.offline import main

    with pytest.raises(SystemExit) as result:
        main(args)
    assert result.value.code == 2


def test_offline_list_only_local_matching_reports(tmp_path, monkeypatch, capsys):
    from app.offline import main

    monkeypatch.chdir(tmp_path)
    local = tmp_path / "logs" / "old"
    local.mkdir(parents=True)
    (local / "report_local.html").touch()
    (local / "report_other.html").touch()
    (tmp_path / "auto_hack_sessions").symlink_to(tmp_path / "logs", target_is_directory=True)
    main(["--offline", "--filter", "LOCAL", "--lang", "tr"])
    assert capsys.readouterr().out.splitlines() == ["Kayıtlı raporlar 1", "logs/old/report_local.html"]


def test_child_cleanup_attempts_remaining_children_and_retries_only_failures():
    from adapters.system_tools import CommandRunner

    runner = CommandRunner()
    blocked, other = Mock(), Mock()
    for child in (blocked, other):
        child.poll.return_value = None
    blocked.terminate.side_effect = PermissionError("denied")
    other.wait.side_effect = lambda **kw: setattr(other.poll, "return_value", 0)
    with patch("adapters.system_tools.runner.subprocess.Popen", side_effect=[blocked, other]):
        runner.popen(["blocked"])
        runner.popen(["other"])
    runner.kill_processes([])
    blocked.terminate.assert_not_called()
    other.terminate.assert_not_called()
    with pytest.raises(RuntimeError, match="1 session"):
        runner.close()
    other.terminate.assert_called_once()
    blocked.poll.return_value = 0
    runner.close()
    other.terminate.assert_called_once()


def test_log_open_failure_never_prints_original_record(tmp_path, capsys):
    with patch("app.logger.LOGS_ROOT", tmp_path):
        logger = Logger()
        try:
            with patch("app.logger._PrivateLog._open", side_effect=PermissionError):
                for _ in range(2):
                    logger.info("token=%s", "DUMMY")
            err = capsys.readouterr().err
            assert "DUMMY" not in err and err.count("Could not write") == 1
        finally:
            logger.close()


def test_cleanup_continues_after_join_failure():
    app = demo()
    app.scan_thread = Mock()
    app.scan_thread.join.side_effect = RuntimeError("not started")
    app.logger.close.side_effect = OSError("disk")
    with pytest.raises(SystemExit) as exit_info:
        cleanup_and_exit(app)
    assert exit_info.value.code == 1
    app.command_runner.close.assert_called_once()
    assert "session log" in app.console.file.getvalue()


def test_private_log_preserves_zero_and_strips_direction_controls():
    assert log_line(0) == "0"
    assert log_line("event\u202eexample\u2028injected") == "event example injected"


def test_cleanup_is_not_repeated_after_success():
    app = demo()
    app._lab_nat_pending = True
    app._mitm_out_iface = "test"
    with (
        patch("app.services.system.lifecycle_service.remove_evil_twin_nat") as lab,
        patch("app.services.system.lifecycle_service.remove_mitm_nat") as session,
    ):
        for _ in range(2):
            with pytest.raises(SystemExit) as result:
                cleanup_and_exit(app)
            assert result.value.code == 0
    app.command_runner.close.assert_called_once()
    lab.assert_called_once()
    session.assert_called_once()
    assert not app._lab_nat_pending and app._mitm_out_iface is None


def test_cleanup_continues_after_second_interrupt():
    app = demo()
    app.command_runner.close.side_effect = KeyboardInterrupt
    app.wifi_adapter.pending_restore = {"test": "previous"}
    app.wifi_adapter.restore_session = Mock()
    with pytest.raises(SystemExit) as result:
        cleanup_and_exit(app)
    assert result.value.code == 1
    app.wifi_adapter.restore_session.assert_called_once()
    app.logger.close.assert_called_once()


@pytest.mark.parametrize("stage", [0, 1, 2])
def test_cancelling_measurements_never_starts_remaining_steps(stage):
    app = demo()
    app.create_header = lambda: "Speed"
    steps = [CommandResult((), 0, "200 100000000 4"), CommandResult((), 0, "200 500000 1")]
    app.command_runner.run.side_effect = steps[:stage] + [KeyboardInterrupt]
    with patch("rich.prompt.Confirm.ask", return_value=True):
        run_speed_test(app)
    assert app.command_runner.run.call_count == stage + 1
    assert "cancelled" in app.console.file.getvalue()
