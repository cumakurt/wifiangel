"""Lab toolkit dispatch: lazy loading, unavailable entries, failure isolation."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from app.controllers import lab_toolkit
from tests.test_regressions import demo


def _app():
    app = demo(width=100)
    app.logger = Mock()
    return app


def test_entries_cover_the_documented_utilities():
    keys = [key for key, _label in lab_toolkit.toolkit_entries()]
    assert keys == ["1", "2", "3", "4", "5", "6", "7", "8", "9"]


def test_unknown_option_warns_and_exits():
    app = _app()
    with patch.object(lab_toolkit.Prompt, "ask", side_effect=["x", "0"]):
        lab_toolkit.run_lab_toolkit(app)
    assert "Choose a listed number" in app.console.file.getvalue()


def test_selected_entry_runs_with_the_app():
    app = _app()
    called = []
    with (
        patch.object(lab_toolkit, "_ENTRIES", (("1", "Fake", lambda: lambda target: called.append(target)),)),
        patch.object(lab_toolkit.Prompt, "ask", side_effect=["1", "0"]),
    ):
        lab_toolkit.run_lab_toolkit(app)
    assert called == [app]


def test_unavailable_entry_is_reported_not_raised():
    app = _app()
    def broken():
        raise ImportError("no module named optional_thing")

    with (
        patch.object(lab_toolkit, "_ENTRIES", (("1", "Fake", broken),)),
        patch.object(lab_toolkit.Prompt, "ask", side_effect=["1", "0"]),
    ):
        lab_toolkit.run_lab_toolkit(app)
    output = app.console.file.getvalue()
    assert "unavailable" in output
    app.logger.error.assert_called_once()


def test_failing_entry_is_isolated():
    app = _app()
    def failing(_target):
        raise RuntimeError("iptables busy")

    with (
        patch.object(lab_toolkit, "_ENTRIES", (("1", "Fake", lambda: failing),)),
        patch.object(lab_toolkit.Prompt, "ask", side_effect=["1", "0"]),
    ):
        lab_toolkit.run_lab_toolkit(app)
    assert "Utility failed" in app.console.file.getvalue()


def test_render_shows_every_entry():
    console_app = _app()
    lab_toolkit.render_toolkit(console_app.console)
    output = console_app.console.file.getvalue()
    for _key, label in lab_toolkit.toolkit_entries():
        assert label in output
    assert "Back" in output


def test_lazy_loader_rejects_a_missing_attribute():
    with pytest.raises(AttributeError):
        lab_toolkit._load("app.services.system.radio_roles", "does_not_exist")


def test_lazy_loader_rejects_a_missing_module():
    with pytest.raises(ImportError):
        lab_toolkit._load("app.services.system.definitely_absent", "x")
