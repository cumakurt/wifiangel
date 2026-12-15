"""Dry-run rehearsal: no I/O, no spawns, and a reviewable command journal."""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from adapters.system_tools import CommandRunner
from app.context.runtime_state import RuntimeState
from app.controllers.main_menu import run_main_menu
from app.ui import TUI_THEME


def _runner(**kwargs) -> tuple[CommandRunner, Mock]:
    logger = Mock()
    return CommandRunner(logger=logger, **kwargs), logger


def test_dry_run_performs_no_io_and_no_spawn():
    runner, logger = _runner(dry_run=True)
    with (
        patch("adapters.system_tools.runner.subprocess.run") as run,
        patch("adapters.system_tools.runner.subprocess.check_output") as check_output,
        patch("adapters.system_tools.runner.subprocess.Popen") as popen,
    ):
        result = runner.run(["iw", "dev", "wlan0", "info"])
        output = runner.check_output(["iwconfig"])
        process = runner.popen(["airodump-ng", "wlan0mon"])

    run.assert_not_called()
    check_output.assert_not_called()
    popen.assert_not_called()
    assert result.dry_run is True and result.returncode == 0
    assert output == ""
    assert process is None
    assert logger.info.call_count == 3


def test_journal_records_argv_in_order_and_reasons():
    runner, _ = _runner(dry_run=True)
    runner.run(["iw", "dev"])
    runner.check_output(["iwconfig", "wlan0"])
    runner.popen(["airodump-ng", "wlan0mon"])

    recorded = runner.recorded()
    assert [entry.args for entry in recorded] == [
        ("iw", "dev"),
        ("iwconfig", "wlan0"),
        ("airodump-ng", "wlan0mon"),
    ]
    assert [entry.reason for entry in recorded] == ["run", "check_output", "popen"]


def test_journal_is_bounded_and_drops_oldest():
    runner, _ = _runner(dry_run=True)
    for index in range(250):
        runner.run([f"cmd{index}"])

    recorded = runner.recorded()
    assert len(recorded) == 200
    assert recorded[0].args == ("cmd50",)
    assert recorded[-1].args == ("cmd249",)


def test_journal_survives_toggling_back_to_real_execution():
    runner, _ = _runner(dry_run=True)
    runner.run(["first"])
    runner.set_dry_run(False)

    completed = SimpleNamespace(returncode=0, stdout="", stderr="")
    with patch("adapters.system_tools.runner.subprocess.run", return_value=completed) as spawn:
        result = runner.run(["second"])

    spawn.assert_called_once()
    assert result.dry_run is False
    assert [entry.args for entry in runner.recorded()] == [("first",)]


def test_clear_journal_empties_the_review_buffer():
    runner, _ = _runner(dry_run=True)
    runner.run(["first"])
    runner.clear_journal()
    assert runner.recorded() == ()


def test_dry_run_property_and_setter_agree():
    runner, _ = _runner()
    assert runner.dry_run is False
    runner.set_dry_run(True)
    assert runner.dry_run is True


def _app_with_runner(runner: CommandRunner) -> RuntimeState:
    console = Console(file=StringIO(), width=80, height=24, theme=TUI_THEME, highlight=False)
    adapter = SimpleNamespace(get_interface_type=lambda _: "monitor")
    app = RuntimeState(console, Mock(), runner, adapter)
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    return app


def test_main_menu_toggles_dry_run_and_marks_the_panel():
    runner, _ = _runner()
    app = _app_with_runner(runner)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["8", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert app.dry_run is True
    assert runner.dry_run is True
    output = app.console.file.getvalue()
    assert "DRY RUN enabled" in output
    assert "DRY RUN" in output


def test_main_menu_reports_recorded_commands_when_disabling():
    runner, _ = _runner(dry_run=True)
    runner.run(["iw", "dev"])
    app = _app_with_runner(runner)
    app.dry_run = True
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["8", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert app.dry_run is False
    assert runner.dry_run is False
    assert "1 command(s) were recorded" in app.console.file.getvalue()


def test_environment_starts_the_app_in_dry_run(monkeypatch):
    monkeypatch.setenv("WIFIANGEL_DRY_RUN", "1")
    runner, _ = _runner()
    app = _app_with_runner(runner)
    assert app.dry_run is True
    assert runner.dry_run is True


def test_environment_is_ignored_when_unset(monkeypatch):
    monkeypatch.delenv("WIFIANGEL_DRY_RUN", raising=False)
    runner, _ = _runner()
    app = _app_with_runner(runner)
    assert app.dry_run is False
    assert runner.dry_run is False
