"""Interactive evidence-bundle export for authorized-session handoff."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

from app.preview import preview_action
from app.session_paths import session_dir
from config.defaults import HANDSHAKE_DIR
from reports.bundle import plan_bundle, verify_bundle, write_bundle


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


def _bundle_sources(app, log_dir):
    sources = [log_dir]
    for row in getattr(app, "report_attachments", ()) or ():
        if not isinstance(row, dict) or not row.get("path"):
            continue
        path = Path(row["path"])
        if (
            not _has_symlinked_directory(path)
            and path.resolve() != HANDSHAKE_DIR.resolve()
            and path.resolve().is_relative_to(HANDSHAKE_DIR.resolve())
        ):
            sources.append(path)
            app.console.print("Attached source", str(path), markup=False)
    return sources


def run_export_bundle(app) -> Optional[Path]:
    """Prompt for a destination, write a verified bundle, and report the result."""
    from rich.prompt import Confirm, Prompt

    if preview_action(app, "Bundle export"):
        return None
    log_dir = session_dir(app)
    if not log_dir or not log_dir.is_dir() or _has_symlinked_directory(log_dir):
        app.console.print("[warning]Current session directory unavailable.[/]")
        return None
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

    sources = _bundle_sources(app, log_dir)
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

    return _publish(app, plan, destination)


def _publish(app, plan, destination):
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
        return None
    return written


__all__ = ["run_export_bundle"]
