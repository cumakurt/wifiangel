"""Read-only report CLI. Only the optional interactive dashboard needs Rich."""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import os
import sys
from pathlib import Path

from app.privacy import log_line
from app.report_library import preview, read_library


def version() -> str:
    head = Path(__file__).resolve().parents[1] / ".git" / "HEAD"
    try:
        value = head.read_text().strip()
        if value.startswith("ref: refs/heads/"):
            value = (head.parent / value[5:]).read_text().strip()
        if len(value) in (40, 64) and all(c in "0123456789abcdef" for c in value):
            return "base " + value[:10]
    except (OSError, UnicodeError):
        return "development"
    return "development"


_PROBE = """
import importlib.util
import json
import sys

available = {k: importlib.util.find_spec(k) is not None for k in ("pip", "pytest")}
try:
    from rich.console import Console
    from rich.table import Table
except ImportError:
    available["rich"] = False
else:
    available["rich"] = True
print(json.dumps([sys.prefix, sys.version.split()[0], available]))
"""


def health(environment: Path, tr: bool) -> int:
    """Probe packages using the interpreter associated with this configuration."""
    python = environment / "bin/python"
    if (environment / ".wifiangel-offline").is_file():
        print("Çevrimdışı rapor profili" if tr else "Offline report profile")
    try:
        lines = (environment / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace").splitlines()
        if not python.is_file() or not os.access(python, os.X_OK):
            print("Python bulunamadı." if tr else "Missing Python executable.")
            return 1
        result = subprocess.run(
            [str(python), "-IB", "-c", _PROBE],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
            stdin=subprocess.DEVNULL,
        )
        prefix, version_str, installed = json.loads(result.stdout)
        if not isinstance(installed, dict) or not isinstance(version_str, str) or not isinstance(prefix, str):
            raise ValueError("Unexpected interpreter response")
    except FileNotFoundError:
        print("Yerel ortam yok." if tr else "No local environment.")
        return 1
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        print(
            ("Ortam denetlenemedi" if tr else "Environment check failed"), type(exc).__name__, file=sys.stderr
        )
        return 1

    recorded = next(
        (v.partition("=")[2].strip() for v in lines if v.partition("=")[0].strip() == "version"), "?"
    )
    print("Python", version_str)
    print(".venv", log_line(recorded))
    for name in ("rich", "pip", "pytest"):
        print(name, "✓" if installed.get(name) else "—")
    if Path(prefix).resolve() != environment.resolve():
        print("Python farklı bir ortam kullanıyor." if tr else "Unexpected Python environment.")
        return 1
    if recorded.split(".")[:2] != version_str.split(".")[:2]:
        print("Python sürümleri farklı." if tr else "Python versions differ.")
        return 1
    if not installed.get("rich"):
        print("Rapor paneli için Rich gerekiyor." if tr else "The dashboard requires Rich.")
        return 1
    return 0


_DOCTOR_TIMEOUT_SECONDS = 5


def _doctor_probe(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=_DOCTOR_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _doctor_tools(mapping) -> dict[str, bool]:
    tools: list[str] = []
    for group in mapping.values():
        for tool in group:
            if tool not in tools:
                tools.append(tool)
    return {tool: shutil.which(tool) is not None for tool in tools}


def _doctor_tool_lists() -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """Required/optional tool maps.

    The offline profile ships ``app/`` and ``wifiangel.py`` only, so a missing
    ``config`` package degrades to an empty tool list instead of breaking the
    whole diagnostic.
    """
    try:
        from config.defaults import OPTIONAL_SYSTEM_TOOLS, REQUIRED_SYSTEM_TOOLS
    except ImportError:
        return {}, {}
    return dict(REQUIRED_SYSTEM_TOOLS), dict(OPTIONAL_SYSTEM_TOOLS)


def doctor(tr: bool) -> int:
    """Read-only environment diagnosis that needs neither root nor the TUI."""
    try:
        from app.services.system.doctor_service import doctor_exit_code, doctor_report
    except ImportError as exc:
        print(("Ortam denetimi kullanılamıyor: " if tr else "Environment doctor unavailable: ") + str(exc))
        return 1

    required, optional = _doctor_tool_lists()
    try:
        is_root = os.geteuid() == 0
    except AttributeError:
        is_root = False
    try:
        from config.defaults import HANDSHAKE_DIR as capture_dir
    except ImportError:
        capture_dir = Path("handshake")
    disk_target = Path(capture_dir) if Path(capture_dir).is_dir() else Path(".")
    try:
        disk_free = shutil.disk_usage(disk_target).free
    except OSError:
        disk_free = 0
    try:
        has_pip = importlib.util.find_spec("pip") is not None
    except (ImportError, ValueError):
        has_pip = False
    facts = {
        "python_version": sys.version_info,
        "required": _doctor_tools(required),
        "optional": _doctor_tools(optional),
        "is_root": is_root,
        "rfkill": _doctor_probe(["rfkill", "list"]),
        "regulatory": _doctor_probe(["iw", "reg", "get"]),
        "iw_phy": _doctor_probe(["iw", "phy"]),
        "hashcat": _doctor_probe(["hashcat", "-I"]),
        "disk_free": disk_free,
        "venv": sys.prefix,
        "has_pip": has_pip,
    }
    print("Ortam denetimi" if tr else "Environment doctor")
    print(doctor_report(facts))
    return doctor_exit_code(facts)


def main(argv: list[str] | None = None) -> int | None:
    parser = argparse.ArgumentParser(description="WiFiAngel · offline reports and diagnostics")
    parser.add_argument("--version", action="version", version=f"WiFiAngel {version()}")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--offline", nargs="?", const="", metavar="REPORT.html", help="list saved reports or read summary"
    )
    group.add_argument("--home", action="store_true", help="open the offline main menu")
    group.add_argument("--dashboard", action="store_true", help="browse saved reports in the terminal")
    group.add_argument("--health", action="store_true", help="read-only Python environment check")
    group.add_argument("--doctor", action="store_true", help="read-only environment self-diagnosis")
    parser.add_argument(
        "--older-than", type=int, metavar="DAYS", help="list older reports for manual retention review"
    )
    parser.add_argument("--filter", default="", help="filter report paths by date or name")
    parser.add_argument(
        "--sort", choices=["newest", "oldest", "size"], help="sort by modification time or size"
    )
    parser.add_argument("--lang", choices=["en", "tr"], default="en", help="offline labels")
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="start the interactive app without executing any command",
    )
    args = parser.parse_args(argv)
    tr = args.lang == "tr"
    if args.older_than is not None and args.older_than < 0:
        parser.error("Gün sayısı negatif olamaz." if tr else "Age must be non-negative.")
    if (
        (args.filter or args.sort or args.older_than is not None)
        and args.offline != ""
        and not args.dashboard
    ):
        parser.error(
            "Filtreler için --offline veya --dashboard kullanın."
            if tr
            else "Filters require --dashboard or --offline without a file."
        )
    return _dispatch(args, parser, tr)


def _dispatch(args, parser, tr):
    environment = Path(__file__).resolve().parents[1] / ".venv"
    base = Path(os.environ.get("WIFIANGEL_REPORT_ROOT", "."))
    if args.health:
        return health(environment, tr)
    if args.doctor:
        return doctor(tr)
    if args.dashboard or args.home:
        return _dashboard(args, parser, tr, environment, base)
    if args.offline is None:
        if args.dry_run:
            from app.main import main as interactive

            return interactive(preview=True)
        parser.print_help()
        return
    return _reports(args, parser, tr, base)


def _reports(args, parser, tr, base):
    if args.offline:
        try:
            lines = preview(Path(args.offline), tr=tr)
            print("Rapor özeti" if tr else "Report summary")
            print(*lines, sep="\n")
        except (OSError, ValueError) as exc:
            parser.error(log_line(exc))
        return
    library = read_library(base, older_than=args.older_than)
    rows = library.select(args.filter, args.sort or "newest")
    print("Kayıtlı raporlar" if tr else "Saved reports", len(rows))
    if args.older_than is not None:
        print(f"Yaş ≥ {args.older_than} gün" if tr else f"Age ≥ {args.older_than} days")
    for row in rows:
        print(log_line(row.path))
    if library.skipped:
        print("Okunamayan kayıt" if tr else "Skipped entries", library.skipped, file=sys.stderr)
        return 1


def _dashboard(args, parser, tr, environment, base):
    try:
        from app.ui.report_dashboard import run_dashboard, run_home
    except ModuleNotFoundError as exc:
        if exc.name != "rich":
            raise
        parser.error(
            "Bu ekran Rich gerektirir. --offline kullanın."
            if tr
            else "Dashboard needs Rich. Use --offline."
        )
    if args.home:
        return run_home(tr=tr, base=base, check=lambda language: health(environment, language))
    return run_dashboard(
        tr=tr, base=base, query=args.filter, order=args.sort or "newest", older_than=args.older_than
    )
