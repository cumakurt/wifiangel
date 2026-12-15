"""Hash-file parsing, de-duplication and merge planning tests."""

from __future__ import annotations

from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from rich.console import Console

from app.services.tools import compare_service
from wifi import hashmerge
from wifi.hashmerge import (
    HashRecord,
    read_hash_file,
    merge_records,
    plan_merge,
    write_merged,
)

AP = "aa:bb:cc:dd:ee:ff"
OTHER_AP = "11:22:33:44:55:66"
CLIENT = "00:11:22:33:44:55"


def _pmkid_line(*, ap: str = AP, client: str = CLIENT, essid: str = "4c6162", digest: str = "a" * 32) -> str:
    return f"WPA*01*{digest}*{ap.replace(':', '')}*{client.replace(':', '')}*{essid}***"


def _eapol_line(*, ap: str = AP, client: str = CLIENT, essid: str = "4c6162", digest: str = "b" * 64) -> str:
    return f"WPA*02*{digest}*{ap.replace(':', '')}*{client.replace(':', '')}*{essid}"


def _app() -> SimpleNamespace:
    return SimpleNamespace(console=Console(file=StringIO(), width=120))


class TestParsing:
    def test_parses_pmkid_and_eapol_lines(self, tmp_path):
        path = tmp_path / "capture.22000"
        path.write_text(_pmkid_line() + "\n" + _eapol_line() + "\n", encoding="utf-8")
        records = read_hash_file(path)
        assert [record.kind for record in records] == ["pmkid", "eapol"]
        assert records[0].bssid == AP
        assert records[0].essid == "Lab"
        assert records[0].digest == "a" * 32
        assert records[1].line.startswith("WPA*02*")

    def test_invalid_lines_are_ignored(self, tmp_path):
        path = tmp_path / "capture.22000"
        path.write_text(
            "\n# comment\nnot-a-hash\nWPA*09*deadbeef***\nWPA*01*short***\n" + _pmkid_line() + "\n",
            encoding="utf-8",
        )
        records = read_hash_file(path)
        assert len(records) == 1
        assert records[0].kind == "pmkid"

    def test_essid_hex_decoding_and_raw_fallback(self, tmp_path):
        hex_path = tmp_path / "hex.22000"
        hex_path.write_text(_pmkid_line(essid="4c6162") + "\n", encoding="utf-8")
        raw_path = tmp_path / "raw.22000"
        raw_path.write_text(_pmkid_line(essid="Lab") + "\n", encoding="utf-8")
        assert read_hash_file(hex_path)[0].essid == "Lab"
        assert read_hash_file(raw_path)[0].essid == "Lab"

    def test_symlink_is_rejected(self, tmp_path):
        real = tmp_path / "capture.22000"
        real.write_text(_pmkid_line() + "\n", encoding="utf-8")
        link = tmp_path / "link.22000"
        link.symlink_to(real)
        with pytest.raises(ValueError):
            read_hash_file(link)

    def test_oversized_file_is_rejected(self, tmp_path, monkeypatch):
        monkeypatch.setattr(hashmerge, "MAX_HASH_BYTES", 16)
        path = tmp_path / "big.22000"
        path.write_text(_pmkid_line() + "\n" + _pmkid_line(digest="c" * 32) + "\n", encoding="utf-8")
        with pytest.raises(ValueError):
            read_hash_file(path)


class TestMerging:
    def test_dedup_by_exact_line(self):
        record = HashRecord(_pmkid_line(), "pmkid", AP, "Lab", "a" * 32)
        merged = merge_records([record, record])
        assert merged == (record,)

    def test_dedup_by_capture_when_digest_changes(self):
        first = HashRecord(_pmkid_line(digest="a" * 32), "pmkid", AP, "Lab", "a" * 32)
        second = HashRecord(_pmkid_line(digest="d" * 32), "pmkid", AP, "Lab", "d" * 32)
        merged = merge_records([first, second])
        assert len(merged) == 1
        assert merged[0].digest == "a" * 32

    def test_same_capture_with_different_client_is_kept(self):
        first = HashRecord(_pmkid_line(client=CLIENT), "pmkid", AP, "Lab", "a" * 32)
        second = HashRecord(_pmkid_line(client="66:77:88:99:aa:bb"), "pmkid", AP, "Lab", "d" * 32)
        assert len(merge_records([first, second])) == 2

    def test_order_is_grouped_by_bssid_then_kind(self):
        bb = HashRecord(_pmkid_line(ap=OTHER_AP), "pmkid", OTHER_AP, "Lab", "a" * 32)
        aa_eapol = HashRecord(_eapol_line(ap=AP), "eapol", AP, "Lab", "b" * 64)
        aa_pmkid = HashRecord(_pmkid_line(ap=AP), "pmkid", AP, "Lab", "c" * 32)
        merged = merge_records([bb, aa_pmkid, aa_eapol])
        assert [(record.bssid, record.kind) for record in merged] == [
            (OTHER_AP, "pmkid"),
            (AP, "eapol"),
            (AP, "pmkid"),
        ]

    def test_empty_write_is_refused(self, tmp_path):
        with pytest.raises(ValueError):
            write_merged(tmp_path / "empty.22000", [])

    def test_write_is_private_and_has_no_blank_trailing_line(self, tmp_path):
        record = HashRecord(_pmkid_line(), "pmkid", AP, "Lab", "a" * 32)
        target = tmp_path / "merged.22000"
        write_merged(target, [record])
        assert target.stat().st_mode & 0o777 == 0o600
        content = target.read_text(encoding="utf-8")
        assert content == record.line + "\n"

    def test_write_refuses_symlink(self, tmp_path):
        real = tmp_path / "real.22000"
        real.write_text("", encoding="utf-8")
        link = tmp_path / "link.22000"
        link.symlink_to(real)
        record = HashRecord(_pmkid_line(), "pmkid", AP, "Lab", "a" * 32)
        with pytest.raises(ValueError):
            write_merged(link, [record])


class TestPlan:
    def test_warns_for_empty_files_and_essid_conflicts(self, tmp_path):
        empty = tmp_path / "empty.22000"
        empty.write_text("# nothing\n", encoding="utf-8")
        good = tmp_path / "good.22000"
        good.write_text(
            _pmkid_line(essid="4c6162") + "\n" + _pmkid_line(essid="4c6163", client="66:77:88:99:aa:bb") + "\n",
            encoding="utf-8",
        )
        plan = plan_merge([empty, good])
        assert plan.inputs == (empty, good)
        assert len(plan.records) == 2
        assert plan.per_target == {AP: 2}
        assert any("no usable hash records" in warning for warning in plan.warnings)
        assert any("multiple ESSIDs" in warning for warning in plan.warnings)

    def test_missing_file_is_reported_not_raised(self, tmp_path):
        plan = plan_merge([tmp_path / "missing.22000"])
        assert plan.records == ()
        assert any("missing.22000" in warning for warning in plan.warnings)


class TestTui:
    def test_writes_merged_file(self, tmp_path):
        app = _app()
        (tmp_path / "one.22000").write_text(_pmkid_line() + "\n", encoding="utf-8")
        (tmp_path / "two.16800").write_text(_eapol_line() + "\n", encoding="utf-8")
        with (
            patch.object(compare_service, "HANDSHAKE_DIR", tmp_path),
            patch.object(compare_service.Confirm, "ask", return_value=True),
        ):
            target = compare_service.run_hash_merge(app)
        assert target is not None
        assert target.parent == tmp_path
        assert target.name.startswith("merged_") and target.suffix == ".22000"
        assert target.stat().st_mode & 0o777 == 0o600
        lines = target.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2

    def test_refuses_empty_plan(self, tmp_path):
        app = _app()
        (tmp_path / "only.22000").write_text("garbage\n", encoding="utf-8")
        with (
            patch.object(compare_service, "HANDSHAKE_DIR", tmp_path),
            patch.object(compare_service.Confirm, "ask", return_value=True),
        ):
            assert compare_service.run_hash_merge(app) is None
        assert not list(tmp_path.glob("merged_*.22000"))
