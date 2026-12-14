"""Exercise the offline entry point, data model and keyboard flow using generated reports."""

import os
import subprocess
import sys
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console

from app.offline import main
from app.report_library import DAY_NS, Entry, Library, read_library, read_summary
from app.ui.report_dashboard import Browser, Dashboard, format_size, run_dashboard
from app.ui.theme import TUI_THEME
from reports import generate_security_report

ROOT = Path(__file__).resolve().parents[1]


def stored(base, folder, index, data="<h1>Demo</h1>"):
    path = base / folder / str(index) / f"report_{index}.html"
    path.parent.mkdir(parents=True)
    path.write_text(data, encoding="utf-8")
    os.utime(path, ns=(index * DAY_NS, index * DAY_NS))
    return path


def demo_library(count):
    return Library(
        tuple(Entry(Path(f"logs/{i}/report_{i}_masked.html"), i * DAY_NS, i * 5) for i in range(count))
    )


def terminal(width=80, height=24, interactive=True):
    return Console(
        file=StringIO(),
        theme=TUI_THEME,
        width=width,
        height=height,
        force_terminal=interactive,
        color_system=None,
        highlight=False,
    )


def test_order_uses_mtime_not_path_or_folder_and_age_boundary(tmp_path):
    oldest = stored(tmp_path, "logs", 8, "Longest record here")
    newest = stored(tmp_path, "auto_hack_sessions", 10, "New")
    middle = stored(tmp_path, "logs", 9, "Middle")
    library = read_library(tmp_path)
    assert [x.path for x in library.select()] == [newest, middle, oldest]
    assert [x.path for x in library.select(order="oldest")] == [oldest, middle, newest]
    assert [x.path for x in library.select(order="size")] == [oldest, middle, newest]
    assert [x.path for x in library.select("REPORT_10")] == [newest]
    assert [x.path for x in library.select(library.entries[0].date)] == [newest]
    with patch("app.report_library.time.time_ns", return_value=12 * DAY_NS):
        assert [x.path for x in read_library(tmp_path, older_than=3).entries] == [middle, oldest]


def test_permission_error_does_not_hide_readable_reports(tmp_path, monkeypatch, capsys):
    stored(tmp_path, "logs", 1)
    stored(tmp_path, "logs", 2)
    actual = os.scandir

    def fail_one(name):
        if Path(name).name == "1":
            raise PermissionError
        return actual(name)

    monkeypatch.chdir(tmp_path)
    with patch("app.report_library.os.scandir", side_effect=fail_one):
        assert main(["--offline"]) == 1
    out = capsys.readouterr()
    assert "report_2" in out.out and "Skipped entries 1" in out.err


def test_empty_folder_and_bad_parameters(tmp_path):
    assert read_library(tmp_path) == Library(())
    with pytest.raises(ValueError):
        read_library(tmp_path, older_than=-1)
    with pytest.raises(ValueError):
        Library(()).select(order="missing")


@pytest.mark.parametrize("count,size", [(12, 5), (8, 3), (6, 6), (1, 5), (100, 7), (501, 12)])
def test_pages_are_reversible_without_duplicates(count, size):
    browser = Browser(demo_library(count))
    pages = [browser.page(size)]
    while browser.move(1):
        pages.append(browser.page(size))
    assert sum(pages, ()) == browser.rows
    for page in reversed(pages[:-1]):
        assert browser.move(-1)
        assert browser.page(size) == page
    assert not browser.move(-1)


@pytest.mark.parametrize("width,height", [(36, 14), (40, 16), (60, 20), (64, 24), (80, 24), (120, 32)])
@pytest.mark.parametrize("tr", [True, False])
def test_screen_fits_both_languages(width, height, tr):
    console = terminal(width, height)
    ui = Dashboard(console, Browser(demo_library(500)), tr)
    ui.draw("x" * 150)
    lines = console.file.getvalue().splitlines()
    assert len(lines) < height
    assert max(map(len, lines)) <= width
    assert any(("Raporlar" if tr else "Reports") in line for line in lines)
    assert any("n/p" in line for line in lines)


def test_compare_saved_counts_and_refresh(tmp_path):
    sessions = tmp_path / "logs"
    for idx in (1, 2):
        folder = sessions / str(idx)
        folder.mkdir(parents=True)
        path = generate_security_report(
            folder, str(idx), networks={str(n): {"clients": {"A"}} for n in range(idx)}
        )
        os.utime(path, ns=(idx * DAY_NS, idx * DAY_NS))
    console = terminal()
    with (
        patch.object(
            console, "input", side_effect=["c", "2 1", "", "1", "", "/", "absent", "/", "", "s", "r", "0"]
        ),
        patch("app.ui.report_dashboard.read_library", wraps=read_library) as load,
        patch("app.ui.report_dashboard.read_summary", wraps=read_summary) as parse,
    ):
        assert run_dashboard(base=tmp_path, console=console, tr=True) == 0
    output = console.file.getvalue()
    assert "Karşılaştırma" in output and "+1" in output and "Rapor özeti" in output
    assert "Eşleşme yok" in output and "En eski" in output
    assert load.call_count == 2 and parse.call_count == 3


def test_malformed_metrics_are_not_counts(tmp_path):
    path = stored(tmp_path, "logs", 1, '<h1>Old</h1><div class="metrics"><div>Networks 6</div></div>')
    assert read_summary(path).counts is None
    console = terminal()
    ui = Dashboard(console, Browser(read_library(tmp_path)), False)
    entry = ui.browser.rows[0]
    ui.compare(entry, entry)
    assert "Summary counts unavailable" in console.file.getvalue()


@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_invalid_input_missing_file_and_interrupt(tmp_path, stop):
    path = stored(tmp_path, "logs", 1)
    console = terminal()
    commands = iter(["n", "?", "c", "1 1", "1"])

    def issue_command(*_):
        path.unlink(missing_ok=True)
        if "Cannot read" in console.file.getvalue():
            raise stop()
        return next(commands)

    with patch.object(console, "input", side_effect=issue_command):
        assert run_dashboard(console=console, base=tmp_path) == 0
    out = console.file.getvalue()
    for text in ("No such page", "Invalid selection", "Select two", "Cannot read"):
        assert text in out


def test_redirect_is_nonblocking_and_reads_no_html(tmp_path):
    stored(tmp_path, "logs", 1)
    console = terminal(interactive=False)
    with (
        patch.object(console, "input", side_effect=AssertionError),
        patch.object(Path, "open", side_effect=AssertionError),
    ):
        assert run_dashboard(console=console, base=tmp_path) == 0
    assert "1–1" in console.file.getvalue()


@pytest.mark.parametrize(
    "size,unit",
    [(0, "0 B"), (1024, "1.0 KiB"), (1024**2, "1.0 MiB"), (1024**3, "1.0 GiB"), (1024**4, "1.0 TiB")],
)
def test_sizes(size, unit):
    assert format_size(size) == unit


def test_cli_without_any_site_packages(tmp_path):
    report = stored(tmp_path, "logs", 1)
    result = subprocess.run(
        [sys.executable, "-BS", str(ROOT / "wifiangel.py"), "--offline", str(report)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0 and "Demo" in result.stdout


def test_dashboard_entry_point(tmp_path):
    stored(tmp_path, "logs", 2)
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "wifiangel.py"), "--dashboard", "--lang", "tr"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 0 and "Raporlar" in result.stdout and "1–1" in result.stdout


@pytest.mark.parametrize(
    "version,executable,expected",
    [
        ("3.0.0", True, 1),
        ("bad", True, 1),
        (sys.version.split()[0], False, 1),
        (sys.version.split()[0], True, 0),
    ],
)
def test_health_returns_actionable_exit_code(tmp_path, version, executable, expected):
    from app.offline import health

    (tmp_path / "pyvenv.cfg").write_text(f"version={version}\n")
    if executable:
        (tmp_path / "bin").mkdir()
        (tmp_path / "bin/python").symlink_to(sys.executable)
    assert health(tmp_path, True) == expected


def test_health_reports_missing_environment(tmp_path):
    from app.offline import health

    assert health(tmp_path, False) == 1


def test_reject_oversized_file_before_reading(tmp_path):
    path = stored(tmp_path, "logs", 1)
    with path.open("ab") as out:
        out.truncate(8 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="8 MiB"):
        read_summary(path)


def test_preview_does_not_allocate_8_mib_for_tiny_reports(tmp_path):
    path = stored(tmp_path, "logs", 1)
    from unittest.mock import MagicMock

    with path.open("rb") as handle:
        reader = MagicMock(wraps=handle)
        with patch.object(Path, "open") as open_report:
            open_report.return_value.__enter__.return_value = reader
            assert read_summary(path).lines == ("Demo",)
        reader.read.assert_called_once_with(path.stat().st_size + 1)


def test_report_change_during_preview_is_recoverable(tmp_path):
    from types import SimpleNamespace

    path = stored(tmp_path, "logs", 1)
    with (
        patch("app.report_library.os.fstat", return_value=SimpleNamespace(st_size=4)),
        pytest.raises(ValueError, match="changed"),
    ):
        read_summary(path)


def test_offline_home_launcher_skips_installers(tmp_path):
    import shutil

    # An explicit report command must not run the package installer.
    root = tmp_path / "workspace"
    root.mkdir()
    shutil.copy(ROOT / "run.sh", root)
    shutil.copy(ROOT / "wifiangel.py", root)
    (root / "app").symlink_to(ROOT / "app", target_is_directory=True)
    profile = root / ".venv"
    (profile / "bin").mkdir(parents=True)
    (profile / ".wifiangel-offline").touch()
    (profile / "bin/python").symlink_to(sys.executable)
    stored(root, "logs", 10)
    env = os.environ.copy()
    env.pop("FORCE_COLOR", None)
    env.pop("TTY_COMPATIBLE", None)
    result = subprocess.run(
        ["bash", str(root / "run.sh"), "--home", "--lang", "tr"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=5,
        env=env,
    )
    assert result.returncode == 0 and "Raporlar" in result.stdout and "1–1" in result.stdout
    assert "apt-get" not in result.stderr


def test_default_launch_preserves_invalid_environment(tmp_path):
    import shutil

    shutil.copy(ROOT / "run.sh", tmp_path)
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv/.wifiangel-offline").touch()
    result = subprocess.run(["bash", str(tmp_path / "run.sh")], capture_output=True, text=True, timeout=5)
    assert result.returncode == 1
    assert "Python environment mismatch" in result.stderr
    assert "apt-get" not in result.stderr
    assert "Raporlar" not in result.stdout


def test_missing_profile_interpreter_never_runs_installers(tmp_path):
    import shutil

    shutil.copy(ROOT / "run.sh", tmp_path)
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv/.wifiangel-offline").touch()
    result = subprocess.run(
        ["bash", str(tmp_path / "run.sh"), "--home"], capture_output=True, text=True, timeout=5
    )
    assert result.returncode == 1 and "Offline environment unavailable" in result.stderr
    assert "apt-get" not in result.stderr
