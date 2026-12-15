"""Offline tests for configuration-declared user commands."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from app.services.system.user_commands import (
    CommandConfigError,
    UserCommand,
    bounded_output,
    build_command,
    commands_from_config,
    find_command,
    load_user_commands,
    run_user_command,
)

_FILE = """
[wifiangel]
scan_band = "abg6"

[[commands]]
name = "Phy info"
argv = ["iw", "phy"]
timeout = 10
description = "Show the radio capabilities"

[[commands]]
name = "Ping gateway"
argv = ["ping", "-c", "1", "192.168.1.1"]
confirm = false
"""


def _write(tmp_path, body=_FILE):
    path = tmp_path / "wifiangel.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_commands_parse_next_to_the_settings_table(tmp_path):
    commands = load_user_commands(_write(tmp_path), env={})
    assert [command.name for command in commands] == ["Phy info", "Ping gateway"]
    assert commands[0].argv == ("iw", "phy")
    assert commands[0].timeout == 10.0
    assert commands[0].description.startswith("Show")
    assert commands[1].confirm is False


def test_missing_config_or_section_means_no_commands(tmp_path):
    assert load_user_commands(tmp_path / "absent.toml", env={}) == ()
    path = _write(tmp_path, '[wifiangel]\ntheme = "dark"\n')
    assert load_user_commands(path, env={}) == ()


@pytest.mark.parametrize(
    "raw",
    [
        {"name": "x", "argv": "iw phy"},
        {"name": "", "argv": ["a"]},
        {"name": "bad|name", "argv": ["a"]},
        {"name": "ok", "argv": []},
        {"name": "ok", "argv": ["a", "\x00b"]},
        {"name": "ok", "argv": ["a"], "timeout": 0},
        {"name": "ok", "argv": ["a"], "timeout": 9999},
        {"name": "ok", "argv": ["a"], "extra": 1},
        {"name": "ok", "argv": {"a": 1}},
    ],
)
def test_invalid_commands_are_rejected(raw):
    with pytest.raises(CommandConfigError):
        build_command(raw)


def test_duplicate_names_are_rejected_case_insensitively():
    payload = {"commands": [{"name": "Phy", "argv": ["iw"]}, {"name": "phy", "argv": ["iw"]}]}
    with pytest.raises(CommandConfigError, match="duplicate"):
        commands_from_config(payload)


def test_command_count_is_bounded():
    payload = {"commands": [{"name": f"c{index}", "argv": ["true"]} for index in range(25)]}
    with pytest.raises(CommandConfigError, match="at most"):
        commands_from_config(payload)


def test_bounded_output_keeps_the_tail():
    text = "x" * 50 + "tail"
    assert bounded_output(text, limit=10).endswith("tail")
    assert bounded_output("short", limit=10) == "short"


def _app(result=None, *, error=None):
    console = Mock()
    console.print = Mock()
    runner = Mock()
    if error is not None:
        runner.run.side_effect = error
    else:
        runner.run.return_value = result or SimpleNamespace(
            ok=True, returncode=0, stdout="hello\n", stderr="", dry_run=False
        )
    return SimpleNamespace(console=console, logger=Mock(), command_runner=runner)


def _command():
    return UserCommand(name="Phy info", argv=("iw", "phy"), timeout=5.0)


def test_successful_command_prints_output_and_logs_only_the_name():
    app = _app()
    assert run_user_command(app, _command()) is True
    app.command_runner.run.assert_called_once()
    kwargs = app.command_runner.run.call_args.kwargs
    assert kwargs["timeout"] == 5.0 and kwargs["capture_output"] is True
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "hello" in printed
    logged = " ".join(
        " ".join(str(part) for part in call.args) for call in app.logger.info.call_args_list
    )
    assert "Phy info" in logged and "hello" not in logged


def test_failing_command_reports_exit_status():
    app = _app(SimpleNamespace(ok=False, returncode=2, stdout="", stderr="boom", dry_run=False))
    assert run_user_command(app, _command()) is False
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "Exit 2" in printed and "boom" in printed


def test_start_errors_and_timeouts_are_reported_not_raised():
    for exc in (OSError("nope"), RuntimeError("runner closed")):
        app = _app(error=exc)
        assert run_user_command(app, _command()) is False
        app.logger.error.assert_called_once()


def test_dry_run_is_marked():
    app = _app(SimpleNamespace(ok=True, returncode=0, stdout="", stderr="", dry_run=True))
    assert run_user_command(app, _command()) is True
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "Dry run" in printed


def test_missing_runner_is_reported():
    app = SimpleNamespace(console=Mock(), logger=Mock(), command_runner=None)
    assert run_user_command(app, _command()) is False


def test_find_command_is_case_insensitive():
    commands = (UserCommand("Phy info", ("iw", "phy")),)
    assert find_command(commands, "phy INFO") is commands[0]
    assert find_command(commands, "absent") is None


def test_menu_lists_and_runs_a_declared_command(tmp_path):
    from app.services.system import user_commands_menu as menu

    command = UserCommand(name="Echo", argv=("echo", "hi"), timeout=5.0, confirm=False)
    app = SimpleNamespace(
        console=Mock(),
        logger=Mock(),
        command_runner=Mock(),
        dry_run=False,
    )
    app.command_runner.run.return_value = SimpleNamespace(
        ok=True, returncode=0, stdout="hi\n", stderr="", dry_run=False
    )
    with (
        patch.object(menu, "load_user_commands", return_value=(command,)),
        patch("rich.prompt.Prompt.ask", side_effect=["1", "0"]),
    ):
        menu.run_user_commands(app)
    app.command_runner.run.assert_called_once()
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "Echo" in printed and "hi" in printed


def test_menu_reports_an_empty_configuration():
    from app.services.system import user_commands_menu as menu

    app = SimpleNamespace(console=Mock(), logger=Mock(), command_runner=Mock(), dry_run=False)
    with patch.object(menu, "load_user_commands", return_value=()):
        menu.run_user_commands(app)
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "No commands declared" in printed


def test_menu_surfaces_a_configuration_error():
    from app.services.system import user_commands_menu as menu

    app = SimpleNamespace(console=Mock(), logger=Mock(), command_runner=Mock(), dry_run=False)
    with patch.object(menu, "load_user_commands", side_effect=CommandConfigError("bad argv")):
        menu.run_user_commands(app)
    printed = " ".join(str(call.args[0]) for call in app.console.print.call_args_list)
    assert "bad argv" in printed
    app.logger.error.assert_called_once()


def test_menu_skips_confirmation_in_dry_run():
    from app.services.system import user_commands_menu as menu

    command = UserCommand(name="State change", argv=("ip", "link", "set", "wlan0", "down"))
    app = SimpleNamespace(console=Mock(), logger=Mock(), command_runner=Mock(), dry_run=True)
    app.command_runner.run.return_value = SimpleNamespace(
        ok=True, returncode=0, stdout="", stderr="", dry_run=True
    )
    with (
        patch.object(menu, "load_user_commands", return_value=(command,)),
        patch("rich.prompt.Prompt.ask", side_effect=["1", "0"]),
        patch("rich.prompt.Confirm.ask") as confirm,
    ):
        menu.run_user_commands(app)
    confirm.assert_not_called()
    app.command_runner.run.assert_called_once()
