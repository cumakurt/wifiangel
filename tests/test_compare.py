"""Report export loading, comparison rows and the comparison TUI."""

from __future__ import annotations

import json
import os
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from rich.console import Console

from app.services.tools import compare_service
from reports.json_export import SCHEMA, export_payload, write_json


def _payload(timestamp, networks=None, results=None):
    return export_payload(
        timestamp=timestamp,
        networks=networks or {},
        results=results or [],
    )


def _app(log_dir: Path) -> SimpleNamespace:
    return SimpleNamespace(
        console=Console(file=StringIO(), width=160),
        logger=SimpleNamespace(log_dir=log_dir),
    )


class TestLoadPayload:
    def test_loads_valid_payload(self, tmp_path):
        path = tmp_path / "wifiangel_report.json"
        write_json(path, _payload("2026-01-01T10:00:00"))
        payload = compare_service.load_payload(path)
        assert payload["schema"] == SCHEMA

    def test_rejects_symlink(self, tmp_path):
        real = tmp_path / "real.json"
        write_json(real, _payload("2026-01-01T10:00:00"))
        link = tmp_path / "link.json"
        link.symlink_to(real)
        with pytest.raises(ValueError):
            compare_service.load_payload(link)

    def test_rejects_wrong_schema(self, tmp_path):
        path = tmp_path / "report.json"
        path.write_text(json.dumps({"schema": "other/v9"}), encoding="utf-8")
        with pytest.raises(ValueError):
            compare_service.load_payload(path)

    def test_rejects_missing_and_oversized(self, tmp_path, monkeypatch):
        with pytest.raises(ValueError):
            compare_service.load_payload(tmp_path / "missing.json")
        monkeypatch.setattr(compare_service, "MAX_EXPORT_BYTES", 10)
        path = tmp_path / "big.json"
        path.write_text(json.dumps({"schema": SCHEMA, "padding": "x" * 64}), encoding="utf-8")
        with pytest.raises(ValueError):
            compare_service.load_payload(path)


class TestFindExports:
    def test_orders_newest_first_and_bounds(self, tmp_path):
        older = tmp_path / "a" / "wifiangel_report.json"
        newer = tmp_path / "b" / "wifiangel_report.json"
        write_json(older, _payload("2026-01-01T10:00:00"))
        write_json(newer, _payload("2026-01-02T10:00:00"))
        os.utime(older, (1_700_000_000, 1_700_000_000))
        os.utime(newer, (1_700_000_100, 1_700_000_100))
        assert compare_service.find_exports([tmp_path]) == (newer, older)
        assert compare_service.find_exports([tmp_path], limit=1) == (newer,)
        assert compare_service.find_exports([tmp_path / "missing"]) == ()


class TestComparePayloads:
    def _pair(self):
        older = _payload(
            "2026-01-01T10:00:00",
            networks={
                "aa": {"ssid": "Old", "cipher": "WPA2", "channel": 6},
                "bb": {"ssid": "Gone", "cipher": "WPA2", "channel": 1},
                "dd": {"ssid": "Stable", "cipher": "WPA2", "channel": 11},
            },
            results=[("handshake", "aa", "failed", "")],
        )
        newer = _payload(
            "2026-01-02T10:00:00",
            networks={
                "aa": {"ssid": "New", "cipher": "WPA3", "channel": 6},
                "cc": {"ssid": "Added", "cipher": "WPA2", "channel": 3},
                "dd": {"ssid": "Stable", "cipher": "WPA2", "channel": 11},
            },
            results=[("handshake", "aa", "captured", ""), ("wep", "cc", "cracked", "")],
        )
        return older, newer

    def test_reports_added_removed_changed_and_unchanged(self):
        older, newer = self._pair()
        rows = compare_service.compare_payloads(older, newer)
        by_key = {(row.section, row.key): row.change for row in rows}
        assert by_key[("networks", "cc")] == "added"
        assert by_key[("networks", "bb")] == "removed"
        assert by_key[("networks", "aa")] == "changed"
        assert by_key[("networks", "dd")] == "unchanged"
        assert by_key[("results", "wep:cc")] == "added"
        assert by_key[("results", "handshake:aa")] == "changed"

    def test_changes_come_before_unchanged_and_sort_by_section_key(self):
        older, newer = self._pair()
        rows = compare_service.compare_payloads(older, newer)
        changes = [row for row in rows if row.change != "unchanged"]
        unchanged = [row for row in rows if row.change == "unchanged"]
        assert rows == tuple(changes + unchanged)
        assert changes == sorted(changes, key=lambda row: (row.section, row.key))
        assert unchanged == sorted(unchanged, key=lambda row: (row.section, row.key))

    def test_summarize_counts_all_changes(self):
        older, newer = self._pair()
        summary = compare_service.summarize_rows(compare_service.compare_payloads(older, newer))
        assert summary == {"added": 2, "removed": 1, "changed": 2, "unchanged": 1}


class TestTrend:
    def test_regressed(self):
        older = _payload("2026-01-01", results=[("handshake", "aa", "captured", "")])
        newer = _payload("2026-01-02", results=[("handshake", "aa", "failed", "")])
        assert compare_service.assessment_trend(older, newer) == "0 new results, 0 resolved, 1 regressed"

    def test_resolved(self):
        older = _payload("2026-01-01", results=[("handshake", "aa", "failed", "")])
        newer = _payload("2026-01-02", results=[("handshake", "aa", "verified", "")])
        assert compare_service.assessment_trend(older, newer) == "0 new results, 1 resolved, 0 regressed"

    def test_new_results_and_unchanged(self):
        older = _payload("2026-01-01", results=[("handshake", "aa", "captured", "")])
        newer = _payload(
            "2026-01-02",
            results=[("handshake", "aa", "captured", ""), ("wep", "cc", "cracked", "")],
        )
        assert compare_service.assessment_trend(older, newer) == "1 new results, 0 resolved, 0 regressed"


class TestCompareSessionsTui:
    def test_prints_table_and_writes_comparison(self, tmp_path):
        older_path = tmp_path / "wifiangel_report.json"
        newer_path = tmp_path / "newer" / "wifiangel_report.json"
        newer_path.parent.mkdir()
        write_json(
            older_path,
            _payload("2026-01-01T10:00:00", networks={"aa": {"ssid": "Old"}}),
        )
        write_json(
            newer_path,
            _payload("2026-01-02T10:00:00", networks={"aa": {"ssid": "New"}, "cc": {"ssid": "Added"}}),
        )
        app = _app(tmp_path)
        with (
            patch.object(compare_service, "find_exports", return_value=(newer_path, older_path)),
            patch.object(compare_service.Prompt, "ask", side_effect=["2", "1"]),
            patch.object(compare_service.Confirm, "ask", return_value=True),
        ):
            compare_service.compare_sessions(app)

        output = app.console.file.getvalue()
        assert "Report comparison" in output
        assert "Trend:" in output
        written = list(newer_path.parent.glob("comparison_*.json"))
        assert len(written) == 1
        assert written[0].stat().st_mode & 0o777 == 0o600
        document = json.loads(written[0].read_text(encoding="utf-8"))
        assert document["schema"] == SCHEMA
        assert document["summary"]["added"] == 1

    def test_refuses_with_fewer_than_two_exports(self, tmp_path):
        app = _app(tmp_path)
        with patch.object(compare_service, "find_exports", return_value=()):
            compare_service.compare_sessions(app)
        assert "At least two report exports" in app.console.file.getvalue()
