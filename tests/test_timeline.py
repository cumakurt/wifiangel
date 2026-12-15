"""Session timeline merging, ordering, caps and redaction."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from wifi.evidence import EvidenceEntry, EvidenceManifest
from wifi.timeline import build_timeline


def test_merges_log_manifest_and_session_rows_chronologically(tmp_path):
    (tmp_path / "main.log").write_text(
        "2026-01-01 10:00:00\tINFO\tSession started\n"
        "2026-01-01 10:05:00\tWARNING\tpassword=DUMMY\n",
        encoding="utf-8",
    )
    manifest = EvidenceManifest(
        created="2026-01-01T09:30:00",
        session_id="session",
        root=str(tmp_path),
        entries=(EvidenceEntry("a.cap", "a" * 64, 10, "cap"),),
    )
    sessions = [
        {
            "kind": "handshake",
            "label": "Lab",
            "status": "captured",
            "detail": "",
            "modified": datetime(2026, 1, 1, 10, 10).timestamp(),
        }
    ]
    events = build_timeline(log_dir=tmp_path, sessions=sessions, manifest=manifest, limit=200)
    assert [event.at for event in events] == sorted(event.at for event in events)
    assert len(events) == 4
    assert events[0].kind == "manifest"
    assert events[-1].source == "session"
    assert all("DUMMY" not in event.text for event in events)


def test_limit_keeps_the_most_recent_events(tmp_path):
    lines = "".join(
        f"2026-01-01 10:00:0{index}\tINFO\tevent {index}\n" for index in range(5)
    )
    (tmp_path / "main.log").write_text(lines, encoding="utf-8")
    events = build_timeline(log_dir=tmp_path, limit=2)
    assert len(events) == 2
    assert [event.text for event in events] == ["event 3", "event 4"]


def test_unreadable_log_does_not_raise(tmp_path):
    (tmp_path / "bad.log").mkdir()
    (tmp_path / "main.log").write_text("2026-01-01 10:00:00\tINFO\tok\n", encoding="utf-8")
    events = build_timeline(log_dir=tmp_path, limit=200)
    assert [event.text for event in events] == ["ok"]


def test_manifest_optional_fields_are_merged(tmp_path):
    manifest = {
        "created": "2026-01-01T09:00:00",
        "entries": [],
        "started": "2026-01-01T09:01:00",
        "finished": "2026-01-01T09:30:00",
        "verdict": "captured",
        "verdict_at": "2026-01-01T09:10:00",
        "hashcat_job": "job-1",
        "hashcat_started": "2026-01-01T09:20:00",
    }
    events = build_timeline(log_dir=tmp_path, manifest=manifest, limit=200)
    kinds = [event.kind for event in events]
    assert kinds == ["manifest", "start", "verdict", "job", "end"]
    assert all(isinstance(event.at, datetime) for event in events)
