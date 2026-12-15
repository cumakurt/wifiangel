"""Retention menu: two-step confirmation before any deletion."""

from __future__ import annotations

import os
import time
from unittest.mock import Mock, patch

import pytest

from app.services.system import retention_menu as menu
from tests.test_regressions import demo


def _app():
    app = demo(width=100)
    app.logger = Mock()
    return app


def _roots(tmp_path):
    old = tmp_path / "old-session"
    old.mkdir()
    (old / "cap.cap").write_bytes(b"x" * 64)
    stamp = time.time() - 90 * 86400
    os.utime(old, (stamp, stamp))
    newer = tmp_path / "new-session"
    newer.mkdir()
    return old, newer


def test_preview_deletes_nothing_when_the_first_prompt_is_declined(tmp_path, monkeypatch):
    old, newer = _roots(tmp_path)
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with (
        patch.object(menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(menu.IntPrompt, "ask", side_effect=[30, 0]),
        patch.object(menu.Confirm, "ask", side_effect=[False]),
    ):
        menu.run_retention(app)

    assert old.exists() and newer.exists()
    assert "Nothing was deleted" in app.console.file.getvalue()


def test_preview_deletes_nothing_when_the_second_prompt_is_declined(tmp_path, monkeypatch):
    old, newer = _roots(tmp_path)
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with (
        patch.object(menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(menu.IntPrompt, "ask", side_effect=[30, 0]),
        patch.object(menu.Confirm, "ask", side_effect=[True, False]),
    ):
        menu.run_retention(app)

    assert old.exists() and newer.exists()


def test_two_confirmations_remove_only_the_old_session(tmp_path, monkeypatch):
    old, newer = _roots(tmp_path)
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with (
        patch.object(menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(menu.IntPrompt, "ask", side_effect=[30, 0]),
        patch.object(menu.Confirm, "ask", side_effect=[True, True]),
    ):
        menu.run_retention(app)

    assert not old.exists()
    assert newer.exists()
    output = app.console.file.getvalue()
    assert "Removed" in output and "protected" in output.lower()


def test_empty_result_reports_nothing_to_remove(tmp_path, monkeypatch):
    (tmp_path / "fresh").mkdir()
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with (
        patch.object(menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(menu.IntPrompt, "ask", side_effect=[30, 0]),
    ):
        menu.run_retention(app)
    assert "Nothing is old enough" in app.console.file.getvalue()


def test_zero_days_is_refused(tmp_path, monkeypatch):
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with (
        patch.object(menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(menu.IntPrompt, "ask", return_value=0),
    ):
        menu.run_retention(app)
    assert "at least one day" in app.console.file.getvalue()


def test_byte_formatting_is_readable():
    assert menu._human_bytes(512) == "512 B"
    assert menu._human_bytes(2048) == "2.0 KiB"
    assert menu._human_bytes(5 * 1024 * 1024) == "5.0 MiB"


@pytest.mark.parametrize("choice", ["9", "x"])
def test_unknown_choice_warns(tmp_path, monkeypatch, choice):
    app = _app()
    monkeypatch.setitem(menu.ROOT_CHOICES, "1", ("Handshake captures", {"handshake": tmp_path}))
    with patch.object(menu.Prompt, "ask", side_effect=[choice, "0"]):
        menu.run_retention(app)
    assert "Choose a listed number" in app.console.file.getvalue()
