"""JSON/CSV export payloads, CSV shape and payload diffs."""

from __future__ import annotations

import csv
import json

import pytest

from reports.json_export import (
    SCHEMA,
    csv_rows,
    diff_payloads,
    export_payload,
    write_csv,
    write_json,
)
from wifi.evidence import EvidenceEntry, EvidenceManifest, manifest_digest


def _payload(networks=None, results=None):
    return export_payload(
        timestamp="2026-01-01T10:00:00",
        scope={"operator": "Operator", "targets": ["Lab"]},
        networks=networks
        if networks is not None
        else {"aa:bb:cc:dd:ee:ff": {"ssid": "Lab", "cipher": "WPA2", "clients": {"c"}, "channel": 6}},
        sessions=[
            {
                "kind": "handshake",
                "label": "Lab",
                "path": "/tmp/lab",
                "status": "captured",
                "hash_file": "/tmp/lab.22000",
                "detail": "",
            }
        ],
        evidence=EvidenceManifest(
            "2026-01-01T09:00:00",
            "session",
            "/tmp/lab",
            (EvidenceEntry("a.cap", "a" * 64, 10, "cap"),),
        ),
        rogue_findings=[],
        results=results
        if results is not None
        else [("wep_ptw", "aa:bb:cc:dd:ee:ff", "cracked", "key recovered")],
    )


def test_payload_has_schema_and_no_log_text():
    payload = _payload()
    assert payload["schema"] == "wifiangel/report/v1"
    assert SCHEMA == "wifiangel/report/v1"
    assert "log" not in payload and "logs" not in payload
    assert payload["results"][0] == {
        "module": "wep_ptw",
        "target": "aa:bb:cc:dd:ee:ff",
        "status": "cracked",
        "detail": "key recovered",
    }
    assert payload["evidence"]["digest"] == manifest_digest(
        EvidenceManifest(
            "2026-01-01T09:00:00",
            "session",
            "/tmp/lab",
            (EvidenceEntry("a.cap", "a" * 64, 10, "cap"),),
        )
    )


def test_json_file_has_sorted_keys_and_private_mode(tmp_path):
    payload = _payload()
    path = tmp_path / "report.json"
    write_json(path, payload)
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert list(stored) == sorted(stored)
    assert path.stat().st_mode & 0o777 == 0o600


def test_csv_rows_are_flat_and_include_section(tmp_path):
    rows = csv_rows(_payload())
    assert rows
    assert tuple(rows[0]) == ("section", "kind", "key", "name", "status", "detail")
    assert {row["section"] for row in rows} == {"network", "result"}

    path = tmp_path / "report.csv"
    write_csv(path, rows)
    with path.open(newline="", encoding="utf-8") as stream:
        header = next(csv.reader(stream))
    assert header == ["section", "kind", "key", "name", "status", "detail"]
    assert path.stat().st_mode & 0o777 == 0o600


def test_empty_csv_header_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        write_csv(tmp_path / "empty.csv", [])
    with pytest.raises(ValueError):
        write_csv(tmp_path / "empty.csv", [{}])


def test_diff_reports_added_removed_and_changed():
    older = _payload(
        networks={
            "aa": {"ssid": "Old", "cipher": "WPA2", "clients": {"c"}},
            "bb": {"ssid": "Gone", "cipher": "WPA2", "clients": {"c"}},
        },
        results=[("handshake_capture", "aa", "failed", "")],
    )
    newer = _payload(
        networks={
            "aa": {"ssid": "New", "cipher": "WPA3", "clients": {"c"}},
            "cc": {"ssid": "Added", "cipher": "WPA2", "clients": {"c"}},
        },
        results=[
            ("handshake_capture", "aa", "captured", ""),
            ("wep_ptw", "cc", "cracked", ""),
        ],
    )
    diff = diff_payloads(older, newer)
    assert diff["networks"]["added"] == ["cc"]
    assert diff["networks"]["removed"] == ["bb"]
    assert diff["networks"]["changed"][0]["key"] == "aa"
    assert "ssid" in diff["networks"]["changed"][0]["changes"]
    assert diff["results"]["added"] == ["wep_ptw:cc"]
    assert diff["results"]["changed"][0]["key"] == "handshake_capture:aa"
