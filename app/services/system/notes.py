"""Operator annotations attached to a target BSSID.

Notes explain why a target was interesting, deferred or skipped. They are
validated and redacted on construction, bounded in size, and stored next to
the session logs so a report can show the operator's reasoning without
carrying credentials.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from app.privacy import redact_sensitive_text, write_private

NOTES_FILENAME = "target_notes.json"
NOTES_SCHEMA_VERSION = 1

MAX_NOTE_LENGTH = 500
MAX_NOTES = 200
MAX_SSID_LENGTH = 128
MAX_STORE_BYTES = 1024 * 1024

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")


def _normalize_bssid(value: object) -> str:
    # Imported lazily so note editing does not pull in the import parsers.
    from wifi.importers import normalize_bssid

    return normalize_bssid(value)


def _clean_created(value: object) -> str:
    if value is None:
        return datetime.now().astimezone().isoformat(timespec="seconds")
    if isinstance(value, datetime):
        return value.isoformat()
    text = str(value).strip()
    if _CONTROL.search(text):
        raise ValueError("Note timestamp contains control characters")
    if not text or len(text) > 64:
        raise ValueError("Note timestamp is invalid")
    return text


@dataclass(frozen=True)
class TargetNote:
    """One immutable operator annotation for a target BSSID."""

    bssid: str
    ssid: str
    text: str
    created: str

    def __post_init__(self) -> None:
        bssid = _normalize_bssid(self.bssid)
        if not bssid:
            raise ValueError("Note BSSID is not a valid MAC address")
        ssid = "" if self.ssid is None else str(self.ssid).strip()
        if _CONTROL.search(ssid):
            raise ValueError("Note SSID contains control characters")
        if len(ssid) > MAX_SSID_LENGTH:
            raise ValueError(f"Note SSID is longer than {MAX_SSID_LENGTH} characters")
        text = "" if self.text is None else str(self.text).strip()
        if _CONTROL.search(text):
            raise ValueError("Note text contains control characters")
        if not text:
            raise ValueError("Note text cannot be empty")
        if len(text) > MAX_NOTE_LENGTH:
            raise ValueError(f"Note text is longer than {MAX_NOTE_LENGTH} characters")
        text = redact_sensitive_text(text)
        if len(text) > MAX_NOTE_LENGTH:
            raise ValueError(f"Note text is longer than {MAX_NOTE_LENGTH} characters")
        created = _clean_created(self.created)
        object.__setattr__(self, "bssid", bssid)
        object.__setattr__(self, "ssid", redact_sensitive_text(ssid))
        object.__setattr__(self, "text", text)
        object.__setattr__(self, "created", created)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "text": self.text,
            "created": self.created,
        }

    @classmethod
    def from_dict(cls, data: object) -> TargetNote:
        if not isinstance(data, Mapping):
            raise ValueError("Target note must be an object")
        return cls(
            bssid=data.get("bssid"),
            ssid=data.get("ssid", ""),
            text=data.get("text"),
            created=data.get("created"),
        )


class NoteBook:
    """Bounded collection with at most one note per BSSID."""

    def __init__(self) -> None:
        self._notes: dict[str, TargetNote] = {}

    def __len__(self) -> int:
        return len(self._notes)

    def add(
        self,
        bssid: object,
        ssid: object,
        text: object,
        *,
        now: datetime | None = None,
    ) -> TargetNote:
        note = TargetNote(bssid=bssid, ssid=ssid, text=text, created=now)
        if note.bssid not in self._notes and len(self._notes) >= MAX_NOTES:
            oldest = min(self._notes, key=lambda key: self._notes[key].created)
            del self._notes[oldest]
        self._notes[note.bssid] = note
        return note

    def remove(self, bssid: object) -> bool:
        normalized = _normalize_bssid(bssid)
        if not normalized:
            return False
        return self._notes.pop(normalized, None) is not None

    def notes_for(self, bssid: object) -> tuple[TargetNote, ...]:
        normalized = _normalize_bssid(bssid)
        note = self._notes.get(normalized) if normalized else None
        return () if note is None else (note,)

    def all(self) -> tuple[TargetNote, ...]:
        return tuple(sorted(self._notes.values(), key=lambda note: (note.created, note.bssid)))

    def to_list(self) -> list[dict[str, Any]]:
        return [note.to_dict() for note in self.all()]

    @classmethod
    def from_list(cls, items: object) -> NoteBook:
        notebook = cls()
        if not isinstance(items, Iterable) or isinstance(items, (str, bytes, Mapping)):
            return notebook
        for item in items:
            try:
                note = TargetNote.from_dict(item)
            except ValueError:
                continue
            notebook._notes[note.bssid] = note
            if len(notebook._notes) > MAX_NOTES:
                oldest = min(notebook._notes, key=lambda key: notebook._notes[key].created)
                del notebook._notes[oldest]
        return notebook

    def payload(self) -> dict[str, Any]:
        return {"version": NOTES_SCHEMA_VERSION, "notes": self.to_list()}

    def load(self, payload: object) -> None:
        """Replace the contents from a stored payload; invalid entries are skipped."""
        if isinstance(payload, Mapping):
            payload = payload.get("notes")
        loaded = self.from_list(payload)
        self._notes = dict(loaded._notes)


def notes_path(log_dir: Path) -> Path:
    return Path(log_dir) / NOTES_FILENAME


def save(path: Path, notebook: NoteBook) -> None:
    """Atomically write the notebook with owner-only permissions."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"Refusing to replace symbolic link {path}")
    content = json.dumps(notebook.payload(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    write_private(path, content)


def load(path: Path) -> NoteBook:
    """Read a notebook; missing, corrupt or oversized files yield an empty one."""
    try:
        path = Path(path)
    except TypeError:
        return NoteBook()
    try:
        if path.is_symlink() or not path.is_file():
            return NoteBook()
        if path.stat().st_size > MAX_STORE_BYTES:
            return NoteBook()
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return NoteBook()
    if not isinstance(payload, (Mapping, list)):
        return NoteBook()
    notebook = NoteBook()
    notebook.load(payload)
    return notebook
