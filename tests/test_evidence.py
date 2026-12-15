"""Evidence manifest hashing, verification and report integration."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

import pytest

from reports.html import generate_security_report
from wifi.artifacts import evidence_path_for, index_capture_artifacts, sha256_file
from wifi.evidence import (
    EvidenceEntry,
    EvidenceManifest,
    build_evidence_entries,
    build_manifest,
    manifest_digest,
    read_manifest,
    verify_manifest,
    write_manifest,
)


def _manifest(root: Path, entries=None) -> EvidenceManifest:
    return EvidenceManifest(
        created="2026-01-01T09:00:00",
        session_id=root.name,
        root=str(root),
        entries=tuple(entries if entries is not None else build_evidence_entries(root)),
    )


def test_entries_are_sorted_and_hashed(tmp_path):
    (tmp_path / "b.cap").write_bytes(b"second")
    (tmp_path / "a.22000").write_bytes(b"first")
    entries = build_evidence_entries(tmp_path)
    assert [entry.relpath for entry in entries] == ["a.22000", "b.cap"]
    assert entries[0].sha256 == sha256_file(tmp_path / "a.22000")
    assert entries[1].size == len(b"second")


def test_symlinks_and_read_errors_are_skipped(tmp_path, monkeypatch):
    real = tmp_path / "real.cap"
    real.write_bytes(b"data")
    os.symlink(real, tmp_path / "link.cap")
    (tmp_path / "bad.cap").write_bytes(b"bad")

    import wifi.evidence as evidence

    original = evidence.sha256_file

    def failing(path):
        if Path(path).name == "bad.cap":
            raise OSError("unreadable")
        return original(path)

    monkeypatch.setattr(evidence, "sha256_file", failing)
    entries = build_evidence_entries(tmp_path)
    assert [entry.relpath for entry in entries] == ["real.cap"]


def test_verify_detects_changed_and_missing_and_tolerates_extra(tmp_path):
    (tmp_path / "one.cap").write_bytes(b"one")
    (tmp_path / "two.cap").write_bytes(b"two")
    manifest = _manifest(tmp_path)

    assert verify_manifest(manifest, tmp_path).ok

    (tmp_path / "one.cap").write_bytes(b"changed")
    result = verify_manifest(manifest, tmp_path)
    assert result.ok is False
    assert result.changed == ("one.cap",)
    assert result.missing == ()

    (tmp_path / "two.cap").unlink()
    (tmp_path / "extra.cap").write_bytes(b"extra")
    result = verify_manifest(manifest, tmp_path)
    assert result.missing == ("two.cap",)
    assert result.changed == ("one.cap",)
    assert result.extra == ("extra.cap",)
    assert not result.ok


def test_manifest_round_trip_and_corrupt_file(tmp_path):
    (tmp_path / "one.cap").write_bytes(b"one")
    manifest = _manifest(tmp_path)
    path = tmp_path / "manifest.json"
    write_manifest(path, manifest)
    assert path.stat().st_mode & 0o777 == 0o600
    assert read_manifest(path) == manifest
    path.write_text("not json", encoding="utf-8")
    assert read_manifest(path) is None
    assert read_manifest(tmp_path / "missing.json") is None


def test_digest_is_order_independent_and_content_sensitive():
    first = EvidenceEntry("a.cap", "a" * 64, 1, "cap")
    second = EvidenceEntry("b.cap", "b" * 64, 2, "cap")
    older = EvidenceManifest("now", "s", "/root", (first, second))
    reordered = EvidenceManifest("later", "s", "/root", (second, first))
    assert manifest_digest(older) == manifest_digest(reordered)
    changed = EvidenceManifest("now", "s", "/root", (first, EvidenceEntry("b.cap", "c" * 64, 2, "cap")))
    assert manifest_digest(older) != manifest_digest(changed)


def test_index_capture_artifacts_can_write_evidence(tmp_path):
    (tmp_path / "one.cap").write_bytes(b"one")
    manifest_path = evidence_path_for(tmp_path)
    index_capture_artifacts(tmp_path, evidence_path=manifest_path)
    manifest = read_manifest(manifest_path)
    assert manifest is not None
    assert manifest.session_id == tmp_path.name
    assert [entry.relpath for entry in manifest.entries] == ["one.cap"]


def test_private_report_contains_new_sections_and_masked_report_omits_them(tmp_path):
    (tmp_path / "main.log").write_text(
        "2026-01-01 10:00:00\tINFO\tSession started\n", encoding="utf-8"
    )
    (tmp_path / "secret.cap").write_bytes(b"secret")
    manifest = build_manifest(tmp_path, session_id="session")
    write_manifest(evidence_path_for(tmp_path), manifest)
    scope = {
        "operator": "Operator-1",
        "authorization_note": "TICKET-42",
        "targets": ["Lab"],
        "interface": "wlan0",
        "started": "2026-01-01T09:00:00",
        "time_limit_minutes": 30,
        "dry_run": False,
    }
    rogue = [
        {
            "severity": "high",
            "kind": "open_clone",
            "ssid": "RogueSSID",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "channel": 6,
            "detail": "open clone",
        }
    ]
    results = [("wep_ptw", "aa:bb:cc:dd:ee:ff", "cracked", "key recovered")]
    networks = {
        "aa:bb:cc:dd:ee:ff": {
            "ssid": "Lab",
            "cipher": "WPA2/CCMP/PSK",
            "clients": set(),
            "data_packets": 3,
        }
    }

    private = generate_security_report(
        tmp_path,
        "private",
        networks,
        masked=False,
        scope=scope,
        evidence=manifest,
        rogue_findings=rogue,
        results=results,
    ).read_text(encoding="utf-8")
    for marker in (
        "Session scope",
        "Capture evidence",
        "Rogue AP findings",
        "Defender guidance",
        "Assessment results",
        "Timeline",
        "TICKET-42",
        "secret.cap",
        "RogueSSID",
        manifest_digest(manifest)[:12],
    ):
        assert marker in private

    masked = generate_security_report(tmp_path, "masked", networks, masked=True).read_text(
        encoding="utf-8"
    )
    for marker in ("TICKET-42", "secret.cap", "RogueSSID", "aa:bb:cc:dd:ee:ff"):
        assert marker not in masked
    assert "private export" in masked


def test_scope_helpers_validate_and_time_out(tmp_path):
    from app.services.system.scope import (
        SessionScope,
        read_scope,
        scope_expired,
        scope_path,
        write_scope,
    )

    scope = SessionScope(
        operator="Operator",
        authorization_note="TICKET-42",
        targets=("Lab",),
        interface="wlan0",
        started="2026-01-01T10:00:00",
        time_limit_minutes=5,
    )
    assert scope.remaining_seconds(datetime(2026, 1, 1, 10, 2)) == 180
    assert scope_expired(scope, datetime(2026, 1, 1, 10, 6))
    assert "Operator" in scope.summary_line()

    path = scope_path(tmp_path)
    write_scope(path, scope)
    assert path.stat().st_mode & 0o777 == 0o600
    assert read_scope(path) == scope
    with pytest.raises(ValueError):
        SessionScope.from_dict(
            {"operator": "bad\x00name", "authorization_note": "", "targets": [], "interface": ""}
        )
