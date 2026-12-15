"""Target note validation, bookkeeping, storage and the main-menu action."""

from __future__ import annotations

import io
import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from app.context.runtime_state import RuntimeState
from app.services.system import notes
from app.services.system.notes import (
    MAX_NOTE_LENGTH,
    NoteBook,
    TargetNote,
    load,
    notes_path,
    save,
)
from app.ui import TUI_THEME


def test_note_is_trimmed_and_redacted():
    note = TargetNote(
        bssid="AA-BB-CC-DD-EE-FF",
        ssid="  Lab  ",
        text="  password: hunter2  ",
        created=datetime(2026, 1, 1, 10, 0, 0),
    )
    assert note.bssid == "aa:bb:cc:dd:ee:ff"
    assert note.ssid == "Lab"
    assert note.text == "password:<redacted>"
    assert "hunter2" not in note.text


def test_note_rejects_control_characters_and_oversized_text():
    with pytest.raises(ValueError):
        TargetNote("aa:bb:cc:dd:ee:ff", "Lab", "line\nbreak", None)
    with pytest.raises(ValueError):
        TargetNote("aa:bb:cc:dd:ee:ff", "Lab", "x" * (MAX_NOTE_LENGTH + 1), None)
    with pytest.raises(ValueError):
        TargetNote("not-a-bssid", "Lab", "note", None)
    with pytest.raises(ValueError):
        TargetNote("aa:bb:cc:dd:ee:ff", "Lab", "   ", None)


def test_notebook_replaces_the_note_for_the_same_bssid():
    notebook = NoteBook()
    notebook.add("aa:bb:cc:dd:ee:ff", "Lab", "first")
    notebook.add("AA:BB:CC:DD:EE:FF", "Lab", "second")

    assert len(notebook) == 1
    assert notebook.notes_for("aa:bb:cc:dd:ee:ff")[0].text == "second"
    assert notebook.remove("aa:bb:cc:dd:ee:ff") is True
    assert len(notebook) == 0
    assert notebook.remove("aa:bb:cc:dd:ee:ff") is False


def test_notebook_is_bounded_and_evicts_the_oldest(monkeypatch):
    monkeypatch.setattr(notes, "MAX_NOTES", 2)
    notebook = NoteBook()
    notebook.add("aa:bb:cc:dd:ee:01", "A", "first", now=datetime(2026, 1, 1, 10, 0, 0))
    notebook.add("aa:bb:cc:dd:ee:02", "B", "second", now=datetime(2026, 1, 1, 10, 1, 0))
    notebook.add("aa:bb:cc:dd:ee:03", "C", "third", now=datetime(2026, 1, 1, 10, 2, 0))

    assert len(notebook) == 2
    assert notebook.notes_for("aa:bb:cc:dd:ee:01") == ()
    assert {note.bssid for note in notebook.all()} == {
        "aa:bb:cc:dd:ee:02",
        "aa:bb:cc:dd:ee:03",
    }


def test_save_and_load_round_trip_is_private(tmp_path):
    notebook = NoteBook()
    notebook.add("aa:bb:cc:dd:ee:ff", "Lab", "worth revisiting")
    path = notes_path(tmp_path / "session")
    save(path, notebook)

    assert path.stat().st_mode & 0o777 == 0o600
    loaded = load(path)
    assert loaded.to_list() == notebook.to_list()
    assert loaded.notes_for("aa:bb:cc:dd:ee:ff")[0].text == "worth revisiting"


def test_corrupt_or_missing_store_is_empty(tmp_path):
    missing = tmp_path / "missing.json"
    assert len(load(missing)) == 0

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{bad json", encoding="utf-8")
    assert len(load(corrupt)) == 0

    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps(["not", "a", "note"]), encoding="utf-8")
    assert len(load(wrong)) == 0


def test_payload_round_trip_skips_invalid_entries():
    notebook = NoteBook()
    notebook.add("aa:bb:cc:dd:ee:ff", "Lab", "note")
    payload = notebook.payload()
    payload["notes"].append({"bssid": "bad", "ssid": "", "text": "ignored", "created": "x"})

    restored = NoteBook()
    restored.load(payload)
    assert len(restored) == 1
    assert restored.notes_for("aa:bb:cc:dd:ee:ff")[0].text == "note"


def _menu_app(root: Path) -> RuntimeState:
    console = Console(file=io.StringIO(), width=80, height=24, theme=TUI_THEME, highlight=False)
    logger = Mock()
    logger.log_dir = root / "logs" / "session"
    adapter = SimpleNamespace(get_interface_type=lambda _name: "monitor")
    app = RuntimeState(console, logger, Mock(), adapter)
    app.networks["aa:bb:cc:dd:ee:ff"] = {"ssid": "Lab", "signal": -40}
    app.selected_network = "aa:bb:cc:dd:ee:ff"
    app.cleanup_and_exit = Mock(side_effect=SystemExit)
    return app


def test_main_menu_note_action_stores_and_persists(tmp_path):
    from app.controllers.main_menu import run_main_menu

    app = _menu_app(tmp_path)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["n", "try after hours", "0"]),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert isinstance(app.target_notes, NoteBook)
    assert app.target_notes.notes_for("aa:bb:cc:dd:ee:ff")[0].text == "try after hours"
    stored = load(notes_path(tmp_path / "logs" / "session"))
    assert stored.notes_for("aa:bb:cc:dd:ee:ff")[0].text == "try after hours"
    output = app.console.file.getvalue()
    assert "aa:bb:cc:dd:ee:ff" in output
    assert "try after hours" in output


def test_main_menu_note_action_asks_for_a_bssid_without_a_selection(tmp_path):
    from app.controllers.main_menu import run_main_menu

    app = _menu_app(tmp_path)
    app.selected_network = None
    with (
        patch(
            "rich.prompt.Prompt.ask",
            side_effect=["n", "aa:bb:cc:dd:ee:01", "standalone note", "0"],
        ),
        pytest.raises(SystemExit),
    ):
        run_main_menu(app)

    assert app.target_notes.notes_for("aa:bb:cc:dd:ee:01")[0].text == "standalone note"
