"""End-to-end checks for rehearsal, retention and report isolation."""

import io
import json
import os
import tarfile
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from app import offline
from app.report_library import read_library
from app.services.network.scan_store import snapshot_payload, write_snapshot
from app.services.system import bundle_service, retention_menu, schedule_service
from app.services.system.bootstrap_service import initialize_adapter
from app.services.system.lifecycle_service import cleanup_and_exit
from app.services.system.notes import NoteBook, notes_path, save
from app.services.system.retention import delete_candidates, plan_retention
from app.services.system.schedule import ScheduleSpec, load_history
from app.services.tools import analysis_service, compare_service, session_browser
from config import ConfigError, load_settings
from reports.bundle import verify_bundle
from reports.json_export import SCHEMA, export_payload
from tests.test_regressions import demo
from wifi.artifacts import evidence_path_for
from wifi.evidence import build_manifest, read_manifest, write_manifest
from wifi.sessions import LabSession


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    obj = demo(120)
    obj.logger.log_dir = Path("custom/20260101_090000_1234abcd")
    obj.logger.log_dir.mkdir(parents=True)
    obj.logger.scope = {"operator": "live operator"}
    obj.logger.results = [{"module": "current", "target": "current", "status": "ok"}]
    obj.logger.timestamp = "current"
    return obj


def session(root):
    return LabSession("logs", str(root), root.name, 1, "saved", "", "")


def test_rehearsal_startup_cannot_spawn_write_or_turn_live(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("WIFIANGEL_DRY_RUN", raising=False)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["1", "5", "19", "24", "3", "0", "0", "8", "0"]),
        patch("subprocess.Popen", side_effect=AssertionError),
        patch("app.main.check_root", side_effect=AssertionError),
    ):
        assert offline.main(["--dry-run"]) == 0
    assert list(tmp_path.iterdir()) == []
    assert "WIFIANGEL_DRY_RUN" not in os.environ


def test_rehearsal_blocks_system_recovery_and_retention(app):
    app.dry_run = True
    with patch("subprocess.run", side_effect=AssertionError):
        initialize_adapter(app, ())
    old = Path("handshake/old")
    old.mkdir(parents=True)
    os.utime(old, (0, 0))
    with (
        patch.object(retention_menu.Prompt, "ask", side_effect=["1", "0"]),
        patch.object(retention_menu.IntPrompt, "ask", side_effect=[1, 0]),
        patch.object(retention_menu.Confirm, "ask", side_effect=AssertionError),
    ):
        retention_menu.run_retention(app)
    assert old.exists()
    assert bundle_service.run_export_bundle(app) is None


def test_startup_recovery_failure_survives_cleanup(app):
    app.wifi_adapter.missing_tools = Mock(return_value=[])
    app.wifi_adapter.list_wireless_interfaces = Mock(return_value=["demo"])
    with patch("app.services.system.bootstrap_service.reconcile_previous_session", return_value=["failed"]):
        initialize_adapter(app, ())
    with pytest.raises(SystemExit) as exit_info:
        cleanup_and_exit(app)
    assert exit_info.value.code == 1


@pytest.mark.parametrize("change", ["scope", "nested", "replace", "pending", "evidence"])
def test_new_protection_or_changed_item_cancels_deletion(app, change):
    root = Path("handshake")
    old = root / "old"
    old.mkdir(parents=True)
    artifact = old / "file.cap"
    artifact.write_bytes(b"abc")
    os.utime(old, (0, 0))
    logs = app.logger.log_dir
    plan = plan_retention({"files": root}, older_than_days=1, reference_roots=(root, logs))
    assert not plan[0].protected
    if change == "scope":
        (old / "scope.json").write_text("{}")
    elif change == "nested":
        artifact.write_bytes(b"xyz")
    elif change == "replace":
        old.rename(root / "renamed")
        old.mkdir()
        artifact.write_bytes(b"abc")
        os.utime(old, (0, 0))
    elif change == "pending":
        Path("tmp").mkdir()
        Path("tmp/hashcat_jobs.json").write_text(
            json.dumps([{"status": "queued", "hash_file": str(artifact)}])
        )
    else:
        write_manifest(evidence_path_for(logs), build_manifest(root))
    result = delete_candidates(plan, roots=(root,), confirmed=True)
    assert result.failed and not result.removed and artifact.exists()
    if change in {"pending", "evidence"}:
        assert plan_retention({"files": root}, older_than_days=1, reference_roots=(root, logs))[0].protected


def test_all_deletable_entries_are_visible(app):
    root = Path("handshake")
    root.mkdir()
    for i in range(65):
        file = root / f"file{i:02d}.cap"
        file.touch()
        os.utime(file, (0, 0))
    plan = plan_retention({"files": root}, older_than_days=1)
    retention_menu._render_plan(app, plan, retention_menu.summarize(plan))
    assert "file64.cap" in app.console.file.getvalue()


@pytest.mark.parametrize("raw", ["truncated{", "{}", '{"entries":[]}'])
def test_verify_preserves_broken_baseline(app, raw):
    root = Path("saved")
    root.mkdir()
    target = evidence_path_for(root)
    target.write_text(raw)
    session_browser._verify_evidence(app, session(root))
    assert target.read_text() == raw
    assert "preserved" in app.console.file.getvalue()


def test_private_evidence_hashes_only_selected_files_under_cap(app, monkeypatch):
    root = Path("handshake")
    selected = root / "selected"
    selected.mkdir(parents=True)
    (root / "other.cap").touch()
    for i in range(4):
        (selected / f"{i}.cap").touch()
    app.report_attachments = [{"path": str(selected)}]
    monkeypatch.setattr(analysis_service, "EVIDENCE_FILE_LIMIT", 2)
    with patch("wifi.evidence.sha256_file", return_value="a" * 64) as digest:
        analysis_service._refresh_evidence_manifest(app)
    assert digest.call_count == 2
    manifest = read_manifest(evidence_path_for(app.logger.log_dir))
    assert [entry.relpath for entry in manifest.entries] == ["selected/0.cap", "selected/1.cap"]


def test_historical_export_uses_its_own_data_and_preserves_revisions(app):
    root = Path("auto_hack_sessions/old")
    root.mkdir(parents=True)
    notes = NoteBook()
    notes.add("aa:bb:cc:dd:ee:ff", "saved", "saved note")
    save(notes_path(root), notes)
    data = snapshot_payload(
        {"aa:bb:cc:dd:ee:ff": {"ssid": "saved"}}, captured_at=None, interface="", band=""
    )
    write_snapshot(root / "scan.json", data)
    session_browser._export_session(app, session(root))
    original = (root / "wifiangel_report.json").read_bytes()
    session_browser._export_session(app, session(root))
    assert (root / "wifiangel_report.json").read_bytes() == original
    exports = compare_service.find_exports(compare_service._export_roots(app))
    assert len(exports) == 2
    for file in exports:
        payload = compare_service.load_payload(file)
        assert payload["scope"] is None and payload["results"] == []
        assert [row["ssid"] for row in payload["networks"]] == ["saved"]
        assert payload["notes"][0]["text"] == "saved note"
        assert "saved note" in file.with_suffix(".csv").read_text()


def test_custom_root_and_current_session(app):
    Path("wifiangel.toml").write_text('[wifiangel]\nlogs_root = "custom"\n')
    root = app.logger.log_dir
    (root / "report.html").write_text("<h1>example</h1>")
    assert read_library().entries[0].path == root / "report.html"
    app.target_notes = NoteBook()
    app.target_notes.add("aa:bb:cc:dd:ee:ff", "current", "review")
    session_browser._export_session(app, session(root))
    payload = compare_service.load_payload(root / "wifiangel_report.json")
    assert payload["notes"][0]["text"] == "review"
    assert payload["scope"]["operator"] == "live operator"
    assert payload["results"][0]["target"] == "current"


def test_bundle_contains_only_explicit_attachments_and_current_logs(app):
    log = app.logger.log_dir
    (log / "main.log").write_text("current")
    (log / "previous.tar.gz").write_bytes(b"previous")
    Path("handshake").mkdir()
    for item in ("other", "selected"):
        Path(f"handshake/{item}.cap").touch()
    app.report_attachments = [{"path": "handshake/selected.cap"}]
    with (
        patch("rich.prompt.Prompt.ask", return_value="archive.tar.gz"),
        patch("rich.prompt.Confirm.ask", return_value=True),
    ):
        written = bundle_service.run_export_bundle(app)
    assert written and verify_bundle(written)[0]
    with tarfile.open(written) as archive:
        assert set(archive.getnames()) == {
            str(log / "main.log"),
            "handshake/selected.cap",
            "SHA256SUMS",
            "bundle_manifest.json",
        }


@pytest.mark.parametrize("sums", [b"", b"0" * 64 + b"  data\n"])
def test_incomplete_bundle_is_rejected(tmp_path, sums):
    path = tmp_path / "incomplete.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("SHA256SUMS", sums), ("data", b"other")):
            header = tarfile.TarInfo(name)
            header.size = len(data)
            tar.addfile(header, io.BytesIO(data))
    assert not verify_bundle(path)[0]


def test_duplicate_results_do_not_disappear():
    success = ("demo", "sample", "success", "")
    older = export_payload(timestamp="1", results=[success, ("demo", "sample", "failed", "")])
    newer = export_payload(timestamp="2", results=[success])
    rows = compare_service.compare_payloads(older, newer)
    assert sorted(row.change for row in rows) == ["removed", "unchanged"]


@pytest.mark.parametrize("value", [1, "no", [{}], [None], [{"bssid": []}]])
def test_bad_export_shapes_rejected(tmp_path, value):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"schema": SCHEMA, "networks": value}))
    with pytest.raises(ValueError):
        compare_service.load_payload(path)


def test_config_section_typo_rejected(tmp_path):
    path = tmp_path / "settings.toml"
    path.write_text("[wifiangell]\ndry_run=true\n")
    with pytest.raises(ConfigError):
        load_settings(path=path, env={})


def test_cancelled_export_is_recorded_as_cancelled(app):
    path = app.logger.log_dir / "schedules.json"
    app.generate_session_report = lambda: analysis_service.run_generate_session_report(app)
    with patch("rich.prompt.Prompt.ask", return_value="cancel"):
        status = schedule_service._execute(app, path, ScheduleSpec("Export", 5, ("export",)))
    assert status == "cancelled" and load_history(path)[0]["status"] == "cancelled"


def test_no_hardlinks_keeps_earlier_reports_and_evidence(app):
    root = app.logger.log_dir
    with patch.object(Path, "hardlink_to", side_effect=OSError("not supported")):
        session_browser._export_session(app, session(root))
        old = (root / "wifiangel_report.json").read_bytes()
        session_browser._export_session(app, session(root))
        target = evidence_path_for(root)
        manifest = build_manifest(root)
        write_manifest(target, manifest)
        with pytest.raises(FileExistsError):
            write_manifest(target, manifest)
    assert read_manifest(target) == manifest
    assert (root / "wifiangel_report.json").read_bytes() == old
    assert len(list(root.glob("wifiangel_report*.csv"))) == 2


def test_archive_rejects_unlisted_files_and_mismatching_manifest(tmp_path):
    from reports.bundle import plan_bundle, write_bundle
    from tests.test_bundle import _replace_member

    source = tmp_path / "sample.txt"
    source.write_bytes(b"test")
    plan = plan_bundle([source], root=tmp_path)
    one = write_bundle(plan, tmp_path / "one.tar.gz")
    two = write_bundle(plan, tmp_path / "two.tar.gz")
    _replace_member(one, "extra.txt", b"unexpected")
    _replace_member(two, "bundle_manifest.json", b'{"entries":[]}')
    assert not verify_bundle(one)[0]
    assert not verify_bundle(two)[0]


def test_browser_discovers_custom_log_sessions(app):
    with patch.object(session_browser.HashcatJobStore, "list_jobs", return_value=[]):
        rows = session_browser._load_sessions(app)
    assert [(row.status, row.path) for row in rows] == [("current", str(app.logger.log_dir))]


def test_cancelled_comparison_stops_the_schedule(app):
    path = app.logger.log_dir / "schedules.json"
    app.compare_sessions = Mock(side_effect=KeyboardInterrupt)
    app.generate_session_report = Mock()
    spec = ScheduleSpec("Compare", 5, ("compare", "export"))
    assert schedule_service._execute(app, path, spec) == "cancelled"
    app.generate_session_report.assert_not_called()
    assert schedule_service._last_run(load_history(path), spec.name) is None


def test_invalid_job_store_fails_closed(app):
    root = Path("handshake")
    root.mkdir()
    artifact = root / "old.cap"
    artifact.touch()
    os.utime(artifact, (0, 0))
    plan = plan_retention({"data": root}, older_than_days=1)
    Path("tmp").mkdir()
    Path("tmp/hashcat_jobs.json").write_text("{broken")
    result = delete_candidates(plan, roots=[root], confirmed=True)
    assert result.failed and artifact.exists()


def test_custom_log_root_is_checked_even_when_only_cleaning_files(app):
    Path("wifiangel.toml").write_text('[wifiangel]\nlogs_root = "custom"\n')
    root = Path("handshake")
    root.mkdir()
    artifact = root / "old.cap"
    artifact.touch()
    os.utime(artifact, (0, 0))
    write_manifest(evidence_path_for(app.logger.log_dir), build_manifest(root))
    plan = plan_retention({"data": root}, older_than_days=1)
    assert plan[0].protected


def test_cli_rejects_diagnostics_in_preview():
    with patch("subprocess.run", side_effect=AssertionError), pytest.raises(SystemExit) as exc:
        offline.main(["--dry-run", "--doctor"])
    assert exc.value.code == 2
