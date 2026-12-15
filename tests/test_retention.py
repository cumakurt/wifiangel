"""Retention planning, protection and confirmed deletion."""

from __future__ import annotations

import json
import os
from pathlib import Path

from app.services.system.retention import (
    RetentionCandidate,
    delete_candidates,
    plan_retention,
    summarize,
)

NOW = 1_800_000_000.0
DAY = 86400.0


def _session(root: Path, name: str, *, age_days: float, size: int = 10) -> Path:
    session = root / name
    session.mkdir(parents=True)
    (session / "artifact.cap").write_bytes(b"x" * size)
    modified = NOW - age_days * DAY
    os.utime(session, (modified, modified))
    return session


def test_plan_marks_old_sessions_only(tmp_path):
    old = _session(tmp_path, "old", age_days=10, size=10)
    _session(tmp_path, "new", age_days=1, size=20)

    plan = plan_retention({"handshake": tmp_path}, older_than_days=5, now=NOW)

    assert [candidate.path for candidate in plan] == [old]
    assert plan[0].kind == "directory"
    assert plan[0].size == 10
    assert plan[0].protected is False
    assert "older than 5 days" in plan[0].reason


def test_manifest_and_scope_protect_an_old_session(tmp_path):
    manifest = _session(tmp_path, "manifest", age_days=10)
    (manifest / "capture_manifest.evidence.json").write_text("{}", encoding="utf-8")
    scope = _session(tmp_path, "scope", age_days=10)
    (scope / "scope.json").write_text("{}", encoding="utf-8")

    plan = plan_retention({"logs": tmp_path}, older_than_days=5, now=NOW)

    assert {candidate.path for candidate in plan} == {manifest, scope}
    assert all(candidate.protected for candidate in plan)
    assert "capture_manifest.evidence.json" in plan[0].reason
    assert "scope.json" in plan[1].reason


def test_pending_hashcat_job_protects_the_session(tmp_path):
    session = _session(tmp_path, "handshake", age_days=10)
    (session / "capture_manifest.json").write_text(
        json.dumps({"hashcat_job_id": "abc", "status": "queued"}),
        encoding="utf-8",
    )

    plan = plan_retention({"handshake": tmp_path}, older_than_days=5, now=NOW)

    assert plan[0].protected is True
    assert "hashcat job pending" in plan[0].reason


def test_newest_kept_and_explicit_protection(tmp_path):
    newest = _session(tmp_path, "newest", age_days=9)
    oldest = _session(tmp_path, "oldest", age_days=10)
    explicit = _session(tmp_path, "explicit", age_days=11)

    plan = plan_retention(
        {"handshake": tmp_path},
        older_than_days=5,
        now=NOW,
        protected_paths=[explicit],
        min_keep=1,
    )
    by_path = {candidate.path: candidate for candidate in plan}

    assert by_path[newest].protected is True
    assert "newest 1 kept" in by_path[newest].reason
    assert by_path[explicit].protected is True
    assert "explicitly protected" in by_path[explicit].reason
    assert by_path[oldest].protected is False


def test_summary_adds_up(tmp_path):
    protected = _session(tmp_path, "protected", age_days=10, size=7)
    (protected / "scope.json").write_text("", encoding="utf-8")
    _session(tmp_path, "deletable", age_days=10, size=11)

    plan = plan_retention({"logs": tmp_path}, older_than_days=5, now=NOW)
    totals = summarize(plan)

    assert totals["total"] == 2
    assert totals["deletable"] == 1
    assert totals["protected"] == 1
    assert totals["deletable_bytes"] == 11
    assert totals["protected_bytes"] == 7
    assert totals["total_bytes"] == totals["deletable_bytes"] + totals["protected_bytes"]


def test_unconfirmed_deletion_does_nothing(tmp_path):
    old = _session(tmp_path, "old", age_days=10)
    plan = plan_retention({"logs": tmp_path}, older_than_days=5, now=NOW)

    result = delete_candidates(plan, confirmed=False, roots=(tmp_path,))

    assert result.removed == ()
    assert result.failed == ()
    assert result.freed_bytes == 0
    assert old.is_dir()


def test_confirmed_deletion_removes_only_unprotected_planned_paths(tmp_path):
    _session(tmp_path, "new", age_days=1)
    old = _session(tmp_path, "old", age_days=10, size=13)
    protected = _session(tmp_path, "protected", age_days=10)
    (protected / "capture_manifest.json").write_text("{}", encoding="utf-8")
    plan = plan_retention({"logs": tmp_path}, older_than_days=5, now=NOW)

    result = delete_candidates(plan, confirmed=True, roots=(tmp_path,))

    assert result.removed == (old,)
    assert result.failed == ()
    assert result.freed_bytes == 13
    assert not old.exists()
    assert protected.is_dir()
    assert (tmp_path / "new").is_dir()


def test_symlinks_are_refused(tmp_path):
    target = _session(tmp_path, "target", age_days=10)
    link = tmp_path / "link"
    link.symlink_to(target)
    candidate = RetentionCandidate(link, "directory", 10, NOW - 10 * DAY, "old", False)

    result = delete_candidates([candidate], confirmed=True, roots=(tmp_path,))

    assert result.removed == ()
    assert result.failed and "symbolic link" in result.failed[0][1]
    assert target.is_dir()


def test_paths_outside_the_roots_are_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "data.cap").write_bytes(b"x")
    candidate = RetentionCandidate(outside, "directory", 1, NOW - 10 * DAY, "old", False)

    result = delete_candidates([candidate], confirmed=True, roots=(root,))

    assert result.removed == ()
    assert result.failed and "outside" in result.failed[0][1]
    assert outside.is_dir()


def test_failures_are_reported_without_raising(tmp_path):
    missing = tmp_path / "missing"
    candidate = RetentionCandidate(missing, "directory", 0, NOW - 10 * DAY, "old", False)

    result = delete_candidates([candidate], confirmed=True, roots=(tmp_path,))

    assert result.removed == ()
    assert len(result.failed) == 1
    assert result.freed_bytes == 0
