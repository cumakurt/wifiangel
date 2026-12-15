"""Interactive evidence-bundle export for authorized-session handoff."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

from config.defaults import HANDSHAKE_DIR, LOGS_ROOT
from reports.bundle import plan_bundle, verify_bundle, write_bundle


def _log_dir(app) -> Path:
    logger = getattr(app, "logger", None)
    log_dir = getattr(logger, "log_dir", None)
    return Path(log_dir) if log_dir is not None else Path(LOGS_ROOT)


def _has_symlinked_directory(path: Path) -> bool:
    """True when the destination or any existing parent is a symbolic link."""
    for candidate in (path, *path.parents):
        try:
            if candidate.is_symlink():
                return True
        except OSError:
            return True
    return False


def _human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"


def run_export_bundle(app) -> Optional[Path]:
    """Prompt for a destination, write a verified bundle, and report the result."""
    from rich.prompt import Confirm, Prompt

    log_dir = _log_dir(app)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    default_destination = log_dir / f"wifiangel_bundle_{timestamp}.tar.gz"
    raw_destination = Prompt.ask(
        "Bundle destination",
        default=str(default_destination),
        console=app.console,
    ).strip()
    destination = Path(raw_destination or default_destination)

    if _has_symlinked_directory(destination.parent):
        app.console.print("[bold red]Refusing a destination under a symbolic link.[/]")
        return None

    sources = [path for path in (log_dir, Path(HANDSHAKE_DIR)) if Path(path).exists()]
    if not sources:
        app.console.print("[warning]No session logs or capture artifacts found to bundle.[/]")
        return None
    plan = plan_bundle(sources, root=Path.cwd())
    app.console.print(
        f"[info]Bundle plan:[/] {len(plan.entries)} file(s), {_human_bytes(plan.total_bytes)}, "
        f"{len(plan.skipped)} skipped"
    )
    for skipped in plan.skipped[:5]:
        app.console.print(f"  [dim]skipped {skipped}[/]")
    if not plan.entries:
        app.console.print("[warning]Nothing could be collected for the bundle.[/]")
        return None
    if not Confirm.ask(f"Write bundle to {destination}?", default=True, console=app.console):
        app.console.print("[info]Bundle export cancelled.[/]")
        return None

    try:
        written = write_bundle(plan, destination)
    except FileExistsError:
        app.console.print(f"[bold red]Refusing to overwrite existing file: {destination}[/]")
        return None
    except (OSError, ValueError) as exc:
        app.console.print(f"[bold red]Bundle export failed: {exc}[/]")
        return None

    ok, problems = verify_bundle(written)
    if ok:
        app.console.print(f"[success]Bundle written and verified: {written}[/]")
    else:
        app.console.print(f"[warning]Bundle written but verification reported problems: {written}[/]")
        for problem in problems[:5]:
            app.console.print(f"  [dim]{problem}[/]")
    return written


__all__ = ["run_export_bundle"]
