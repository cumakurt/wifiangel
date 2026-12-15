"""Deterministic checks for schedules, persistence and the operator screen."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from app.services.system import schedule_service
from app.services.system.schedule import (
    MAX_HISTORY,
    ScheduleSpec,
    ScheduleStore,
    Schedules,
    describe,
    history_path,
    is_due,
    load_history,
    next_run,
    plan_steps,
    record_run,
)
from app.ui import TUI_THEME

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class FakeLogger:
    def __init__(self, log_dir: Path):
        self.log_dir = log_dir
        self.info = Mock()
        self.error = Mock()


class FakeApp:
    def __init__(self, log_dir: Path, *, dry_run: bool = False):
        self.console = Console(file=StringIO(), width=140, theme=TUI_THEME, highlight=False)
        self.logger = FakeLogger(log_dir)
        self.dry_run = dry_run
        self.scan_networks = Mock()
        self.rogue_ap_detector = Mock()


def _spec(**overrides) -> ScheduleSpec:
    values = {
        "name": "Weekly lab",
        "interval_minutes": 10080,
        "steps": ("scan", "compare"),
        "targets": ("aa:bb:cc:dd:ee:ff",),
    }
    values.update(overrides)
    return ScheduleSpec(**values)


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": ""},
        {"name": "x" * 41},
        {"name": "bad\nname"},
        {"interval_minutes": 4},
        {"interval_minutes": 10081},
        {"interval_minutes": 1.5},
        {"interval_minutes": True},
        {"steps": ()},
        {"steps": ("scan", "scan")},
        {"steps": ("scan", "shell")},
        {"steps": "scan"},
        {"targets": ("bad\x00target",)},
        {"targets": "aa:bb:cc:dd:ee:ff"},
        {"enabled": 1},
    ],
)
def test_spec_validation_matrix(overrides):
    with pytest.raises(ValueError):
        _spec(**overrides)


def test_interval_bounds_and_normalization():
    assert _spec(interval_minutes=5).interval_minutes == 5
    assert _spec(interval_minutes=10080).interval_minutes == 10080
    spec = _spec(name="  Lab  ", steps=(" SCAN ", "compare"), targets=(" aa:bb ",))
    assert spec.name == "Lab"
    assert spec.steps == ("scan", "compare")
    assert spec.targets == ("aa:bb",)


def test_next_run_and_is_due_with_fixed_clocks():
    spec = _spec(interval_minutes=1440)
    assert next_run(spec, last_run=None, now=NOW) == NOW
    assert is_due(spec, None, NOW) is True

    last_run = NOW - timedelta(hours=24)
    assert next_run(spec, last_run=last_run, now=NOW) == NOW
    assert is_due(spec, last_run, NOW) is True
    assert is_due(spec, last_run, NOW - timedelta(seconds=1)) is False
    assert is_due(spec, last_run, NOW - timedelta(minutes=1)) is False


def test_describe_uses_human_intervals():
    assert describe(_spec(interval_minutes=30), None) == "every 30 min"
    assert describe(_spec(interval_minutes=60), None) == "every 1 hour"
    assert describe(_spec(interval_minutes=120), None) == "every 2 hours"
    assert describe(_spec(interval_minutes=1440), None) == "every 1 day"
    assert describe(_spec(interval_minutes=10080), None) == "every 7 days"


def test_store_round_trip_is_owner_only(tmp_path):
    path = ScheduleStore.path(tmp_path)
    first = _spec()
    second = _spec(name="Nightly", interval_minutes=60, steps=("export",), enabled=False)
    ScheduleStore.save(path, (first, second))

    assert path.stat().st_mode & 0o777 == 0o600
    assert ScheduleStore.load(path) == (first, second)
    assert Schedules.path(tmp_path) == path


def test_store_missing_and_corrupt_files_are_empty(tmp_path):
    path = ScheduleStore.path(tmp_path)
    assert ScheduleStore.load(path) == ()
    path.write_text("{not json", encoding="utf-8")
    assert ScheduleStore.load(path) == ()
    path.write_text(json.dumps({"schedules": [{"name": "", "interval_minutes": 5, "steps": ["scan"]}]}))
    assert ScheduleStore.load(path) == ()


def test_plan_refuses_live_radio_steps_in_dry_run():
    plans = plan_steps(("scan", "rogue_ap", "compare", "export"), dry_run=True)
    assert [plan.step for plan in plans] == ["scan", "rogue_ap", "compare", "export"]
    assert plans[0].blocked is True and plans[0].safe_in_dry_run is False
    assert plans[1].blocked is True and plans[1].safe_in_dry_run is False
    assert "refused in dry-run" in plans[0].summary()
    assert plans[2].blocked is False and plans[2].safe_in_dry_run is True
    assert plans[3].blocked is False and plans[3].safe_in_dry_run is True

    live = plan_steps(("scan",), dry_run=False)
    assert live[0].blocked is False


def test_history_is_bounded_and_stores_no_raw_output(tmp_path):
    path = ScheduleStore.path(tmp_path)
    spec = _spec(steps=("scan", "export"))
    for index in range(MAX_HISTORY + 5):
        started = NOW + timedelta(minutes=index)
        record_run(
            path,
            spec,
            started=started,
            finished=started + timedelta(seconds=2),
            result=f"ok-{index}",
        )

    runs = load_history(path)
    assert len(runs) == MAX_HISTORY
    assert runs[-1]["status"] == f"ok-{MAX_HISTORY + 4}"
    assert runs[0]["status"] == "ok-5"
    assert runs[0]["steps"] == ["scan", "export"]
    assert set(runs[0]) == {"schedule", "steps", "started", "finished", "status"}

    content = history_path(path).read_text(encoding="utf-8")
    assert "stdout" not in content and "stderr" not in content and "output" not in content
    assert history_path(path).stat().st_mode & 0o777 == 0o600


def test_tui_add_flow_persists_schedule(tmp_path):
    app = FakeApp(tmp_path)
    with (
        patch("rich.prompt.Prompt.ask", side_effect=["1", "Weekly lab", "scan, compare", "aa:bb", "0"]),
        patch("rich.prompt.IntPrompt.ask", return_value=30),
    ):
        schedule_service.run_schedule(app)

    schedules = ScheduleStore.load(ScheduleStore.path(tmp_path))
    assert schedules == (
        ScheduleSpec(
            name="Weekly lab",
            interval_minutes=30,
            steps=("scan", "compare"),
            targets=("aa:bb",),
        ),
    )


def test_tui_toggle_and_delete_flow(tmp_path):
    path = ScheduleStore.path(tmp_path)
    spec = _spec()
    ScheduleStore.save(path, (spec,))

    app = FakeApp(tmp_path)
    with patch("rich.prompt.Prompt.ask", side_effect=["2", "1", "0"]):
        schedule_service.run_schedule(app)
    assert ScheduleStore.load(path)[0].enabled is False

    with (
        patch("rich.prompt.Prompt.ask", side_effect=["3", "1", "0"]),
        patch("rich.prompt.Confirm.ask", return_value=True),
    ):
        schedule_service.run_schedule(app)
    assert ScheduleStore.load(path) == ()


def test_tui_runs_a_due_schedule_only_after_confirmation(tmp_path):
    path = ScheduleStore.path(tmp_path)
    spec = _spec(steps=("scan",))
    ScheduleStore.save(path, (spec,))
    app = FakeApp(tmp_path)

    with (
        patch.object(schedule_service, "_now", return_value=NOW),
        patch("rich.prompt.Prompt.ask", side_effect=["4", "0"]),
        patch("rich.prompt.Confirm.ask", return_value=False),
    ):
        schedule_service.run_schedule(app)
    app.scan_networks.assert_not_called()
    assert load_history(path) == ()

    with (
        patch.object(schedule_service, "_now", return_value=NOW),
        patch("rich.prompt.Prompt.ask", side_effect=["4", "0"]),
        patch("rich.prompt.Confirm.ask", return_value=True),
    ):
        schedule_service.run_schedule(app)
    app.scan_networks.assert_called_once()
    runs = load_history(path)
    assert len(runs) == 1
    assert runs[0]["status"] == "ok"


def test_tui_does_not_run_a_schedule_that_is_not_due(tmp_path):
    path = ScheduleStore.path(tmp_path)
    spec = _spec(steps=("scan",), interval_minutes=5)
    ScheduleStore.save(path, (spec,))
    record_run(path, spec, started=NOW, finished=NOW, result="ok")
    app = FakeApp(tmp_path)

    with (
        patch.object(schedule_service, "_now", return_value=NOW),
        patch("rich.prompt.Prompt.ask", side_effect=["4", "0"]),
        patch("rich.prompt.Confirm.ask", return_value=True) as confirm,
    ):
        schedule_service.run_schedule(app)
    app.scan_networks.assert_not_called()
    confirm.assert_not_called()
    assert len(load_history(path)) == 1


def test_tui_refuses_scan_in_dry_run_without_writing_history(tmp_path):
    path = ScheduleStore.path(tmp_path)
    spec = _spec(steps=("scan",), interval_minutes=5)
    ScheduleStore.save(path, (spec,))
    app = FakeApp(tmp_path, dry_run=True)

    with (
        patch.object(schedule_service, "_now", return_value=NOW),
        patch("rich.prompt.Prompt.ask", side_effect=["4", "0"]),
        patch("rich.prompt.Confirm.ask", return_value=True),
    ):
        schedule_service.run_schedule(app)
    app.scan_networks.assert_not_called()
    runs = load_history(path)
    assert runs == ()
    assert not history_path(path).exists()
    assert "refused in dry-run" in app.console.file.getvalue()
