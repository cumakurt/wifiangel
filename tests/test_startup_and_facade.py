"""Startup, top-level loop and facade/menu consistency.

These paths had no coverage even though a defect here means the application
does not start or a menu entry crashes on selection.
"""

from __future__ import annotations

import ast
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from app.controllers.app_controller import run_application_loop
from app.services.system.bootstrap_service import initialize_adapter
from app.wifi_angel import WiFiAngel

ROOT = Path(__file__).resolve().parents[1]


def _app(*, interfaces=("wlan0",), missing=(), adapter_type=None):
    console = Mock()
    console.file = StringIO()
    console.print = lambda *args, **kwargs: console.file.write(
        " ".join(str(arg) for arg in args) + "\n"
    )
    adapter = SimpleNamespace(
        missing_tools=Mock(return_value=list(missing)),
        list_wireless_interfaces=Mock(return_value=list(interfaces)),
        find_monitor_interface=Mock(return_value=adapter_type),
        get_interface_type=Mock(return_value=adapter_type),
    )
    return SimpleNamespace(
        console=console,
        logger=Mock(),
        wifi_adapter=adapter,
        interface_name=None,
        dry_run=False,
    )


def test_missing_required_tools_exits_with_install_hint():
    app = _app(missing=["hashcat"])
    with pytest.raises(SystemExit) as result:
        initialize_adapter(app, ("aireplay-ng", "hashcat"))
    assert result.value.code == 1
    output = app.console.file.getvalue()
    assert "Missing required tools: hashcat" in output
    assert "apt install" in output


def test_no_wireless_interface_explains_what_to_check():
    app = _app(interfaces=())
    with pytest.raises(SystemExit) as result:
        initialize_adapter(app, ())
    assert result.value.code == 1
    output = app.console.file.getvalue()
    assert "No Wi-Fi interfaces were detected" in output
    assert "USB Wi-Fi dongle" in output
    app.logger.error.assert_called_once()


def test_single_interface_is_selected_without_a_prompt():
    app = _app(interfaces=["wlan1"])
    with (
        patch("app.services.system.bootstrap_service.reconcile_previous_session", return_value=[]),
        patch("app.services.system.bootstrap_service.Prompt") as prompt,
    ):
        initialize_adapter(app, ())
    assert app.interface_name == "wlan1"
    prompt.ask.assert_not_called()
    assert "Adapter ready" in app.console.file.getvalue()


def test_multiple_interfaces_prompt_and_use_the_choice():
    app = _app(interfaces=["wlan0", "wlan1", "wlan2"])
    with (
        patch("app.services.system.bootstrap_service.reconcile_previous_session", return_value=[]),
        patch("app.services.system.bootstrap_service.Prompt.ask", return_value="2") as ask,
    ):
        initialize_adapter(app, ())
    assert app.interface_name == "wlan1"
    ask.assert_called_once()


def test_startup_cancel_exits_130():
    app = _app(interfaces=["wlan0", "wlan1"])
    with patch(
        "app.services.system.bootstrap_service.Prompt.ask", side_effect=KeyboardInterrupt
    ), pytest.raises(SystemExit) as result:
        initialize_adapter(app, ())
    assert result.value.code == 130
    assert "Startup cancelled" in app.console.file.getvalue()


def test_adapter_probe_failure_is_reported_and_bounded():
    app = _app()
    app.wifi_adapter.list_wireless_interfaces = Mock(side_effect=OSError("no iw"))
    with pytest.raises(SystemExit) as result:
        initialize_adapter(app, ())
    assert result.value.code == 1
    assert "Could not initialize WiFi adapter" in app.console.file.getvalue()


def test_startup_reconciles_previous_session_leftovers():
    app = _app()
    with patch(
        "app.services.system.bootstrap_service.reconcile_previous_session"
    ) as reconcile:
        initialize_adapter(app, ())
    reconcile.assert_called_once_with(app)


def test_application_loop_returns_to_the_menu_after_an_interrupt():
    class _Done(BaseException):
        """Stops the loop from the main menu without going through cleanup."""

    # First interrupt happens inside a submenu, which resets the menu and loops;
    # the second one must then be treated as "quit" from the main menu.
    def _menu():
        if app.current_menu != "main":
            raise KeyboardInterrupt
        raise _Done

    app = SimpleNamespace(
        current_menu="tools",
        logger=Mock(),
        console=Mock(),
        cleanup_and_exit=Mock(),
        show_main_menu=Mock(side_effect=_menu),
    )
    with pytest.raises(_Done):
        run_application_loop(app)
    assert app.current_menu == "main"
    app.console.print.assert_called_once()
    app.cleanup_and_exit.assert_not_called()


def test_application_loop_cleans_up_on_an_unexpected_error():
    app = SimpleNamespace(
        current_menu="main",
        logger=Mock(),
        console=Mock(),
        cleanup_and_exit=Mock(side_effect=SystemExit(1)),
        show_main_menu=Mock(side_effect=RuntimeError("boom")),
    )
    with pytest.raises(SystemExit) as result:
        run_application_loop(app)
    assert result.value.code == 1
    app.cleanup_and_exit.assert_called_once_with(exit_code=1)
    message = " ".join(str(part) for part in app.logger.error.call_args.args)
    assert "RuntimeError" in message and "boom" in message


def test_application_loop_exits_from_the_main_menu():
    app = SimpleNamespace(
        current_menu="main",
        logger=Mock(),
        console=Mock(),
        cleanup_and_exit=Mock(side_effect=SystemExit(0)),
        show_main_menu=Mock(side_effect=KeyboardInterrupt),
    )
    with pytest.raises(SystemExit) as result:
        run_application_loop(app)
    assert result.value.code == 0
    app.cleanup_and_exit.assert_called_once()


# --- facade/menu consistency -------------------------------------------------


def _menu_attribute_names() -> set[str]:
    """Every ``app.<attr>`` referenced by a menu controller."""
    names: set[str] = set()
    for path in (ROOT / "app" / "controllers").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "app"
            ):
                names.add(node.attr)
    return names


# Attributes a menu controller may touch that are not dataclass fields: injected
# dependencies and per-session values set at runtime.
_RUNTIME_ONLY = {"language", "scan_band", "dry_run", "rogue_findings", "target_notes"}


def _runtime_state_fields() -> set[str]:
    from dataclasses import fields

    from app.context.runtime_state import RuntimeState

    return {field.name for field in fields(RuntimeState)} | _RUNTIME_ONLY


def test_every_menu_action_exists_on_the_facade_or_the_state():
    """A menu entry that names a missing method crashes on selection."""
    from app.controllers.tools_menu import ACTIONS as TOOL_ACTIONS

    available = set(dir(WiFiAngel)) | _runtime_state_fields()
    missing = sorted(
        (key, method) for key, method in TOOL_ACTIONS.items() if method not in available
    )
    assert missing == [], f"tools menu entries without a method: {missing}"

    referenced = _menu_attribute_names()
    missing_attrs = sorted(name for name in referenced if name not in available)
    assert missing_attrs == [], f"menu controllers reference missing attributes: {missing_attrs}"


def test_attack_menu_entries_are_all_mapped():
    source = (ROOT / "app" / "controllers" / "attack_menu.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    rendered: set[str] = set()
    mapped: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
            if keys & {"1", "2", "3"}:
                mapped |= {str(key) for key in keys if isinstance(key, str)}
        if isinstance(node, ast.List):
            for element in node.elts:
                if (
                    isinstance(element, ast.Tuple)
                    and element.elts
                    and isinstance(element.elts[0], ast.Constant)
                ):
                    rendered.add(str(element.elts[0].value))
    assert mapped == rendered - {"0"}, (mapped ^ rendered)


def test_lab_toolkit_entries_resolve_to_real_services():
    from app.controllers.lab_toolkit import _ENTRIES

    for key, label, loader in _ENTRIES:
        action = loader()
        assert callable(action), (key, label)


def test_every_schedule_step_maps_to_something_callable():
    from app.services.system.schedule_service import _STEP_METHODS

    available = set(dir(WiFiAngel)) | _runtime_state_fields()
    for step, methods in _STEP_METHODS.items():
        assert any(method in available for method in methods), step
