"""Browse handshake, auto-hack, MITM, and hashcat lab sessions."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.preview import preview_action
from app.session_paths import logs_root, session_dir, is_log_session
from app.ui import BORDER_STYLE
from app.ui.components import literal
from attacks.hashcat_jobs import HashcatJobStore
from config import (
    AUTO_HACK_SESSIONS_DIR,
    DEFAULT_WORDLIST,
    HANDSHAKE_DIR,
    TMP_DIR,
)
from reports.json_export import csv_rows, export_payload, write_export_pair
from wifi.artifacts import evidence_path_for
from wifi.evidence import (
    build_manifest,
    manifest_digest,
    read_manifest,
    verify_manifest,
    write_manifest,
)
from wifi.sessions import (
    HASH_SUFFIXES,
    KIND_MITM,
    LabSession,
    attach_session,
    discover_lab_sessions,
    pick_hash_file,
    revalidate_session,
)
from wifi.timeline import build_timeline


def run_session_browser(app) -> None:
    """Use one disk snapshot until refresh. Page numbers refer to visible rows."""
    if preview_action(app, "Session browser"):
        return
    all_rows = _load_sessions(app)
    matches = all_rows
    query = ""
    page = 0
    while True:
        size = max(1, app.console.height - 12)
        count = max(1, (len(matches) + size - 1) // size)
        page = min(page, count - 1)
        sessions = matches[page * size : (page + 1) * size]
        render_session_page(app, sessions, page, count, len(matches))
        choice = Prompt.ask("[heading]Option[/]", console=app.console).lower().strip()
        if choice == "0":
            return
        if choice == "1":
            all_rows = _load_sessions(app)
            matches = [r for r in all_rows if not query or query in _search_text(r)]
            continue
        if choice == "/":
            query = (
                Prompt.ask("Date, label or kind (empty resets)", default="", console=app.console)
                .strip()
                .casefold()
            )
            matches = [r for r in all_rows if not query or query in _search_text(r)]
            page = 0
            continue
        if choice == "6":
            manage_attachments(app)
            continue
        if choice == "n" and page + 1 < count:
            page += 1
            continue
        if choice == "p" and page:
            page -= 1
            continue
        if choice not in {"2", "3", "4", "5", "7", "8", "9"}:
            app.console.print("[warning]Choose a listed option or available page.[/]")
            continue
        session = _select_session(app, sessions)
        _session_action(app, session, choice)


def _session_action(app, session, choice):
    if not session:
        return
    if session.kind == "logs" and choice in {"3", "4", "5", "7"}:
        app.console.print("[warning]Log sessions support details, export and timeline only.[/]")
        return
    actions = {
        "2": _print_session_detail,
        "3": _revalidate,
        "4": _queue_hashcat,
        "5": _attach,
        "7": _verify_evidence,
        "8": _export_session,
        "9": _show_timeline,
    }
    actions[choice](app, session)


def render_session_page(app, sessions, page, count, total):
    _print_session_table(app, sessions)
    app.console.print(f"[heading]{total} sessions · {page + 1}/{count}[/]  n next  p previous  / filter")
    if app.console.width < 44:
        app.console.print(
            "1 Refresh 2 Details 3 Re-validate\n"
            "4 Queue 5 Attach 6 Manage 0 Back\n"
            "7 Verify 8 Export 9 Timeline"
        )
    else:
        app.console.print(
            "1 Refresh  2 Details  3 Re-validate  4 Queue  5 Attach\n"
            "6 Manage attachments  7 Verify evidence  8 Export  9 Timeline  0 Back"
        )


def _date_label(timestamp):
    try:
        return datetime.fromtimestamp(timestamp).date().isoformat()
    except (ValueError, OSError, TypeError, OverflowError):
        return "—"


def _search_text(item):
    date = _date_label(item.modified)
    return f"{date} {item.kind} {item.label}".casefold()


def manage_attachments(app):
    rows = app.report_attachments
    while rows:
        for i, item in enumerate(rows, 1):
            app.console.print(f"{i:>2}", literal(item.get("label") or "Unnamed"))
        choice = Prompt.ask("Remove number · clear all · 0 back", default="0", console=app.console)
        if choice == "0":
            return
        if choice == "clear":
            rows.clear()
        elif choice.isdecimal() and len(choice) < 9 and 1 <= int(choice) <= len(rows):
            rows.pop(int(choice) - 1)
        else:
            app.console.print("[warning]Invalid attachment number.[/]")
    app.console.print("[meta]No attachments.[/]")


def _load_sessions(app) -> list[LabSession]:
    store = HashcatJobStore(TMP_DIR / "hashcat_jobs.json")
    base = logs_root(app)
    sessions = discover_lab_sessions(
        handshake_dir=HANDSHAKE_DIR,
        auto_hack_dir=AUTO_HACK_SESSIONS_DIR,
        mitm_dir=base / "mitm",
        hashcat_jobs=store.list_jobs(),
    )
    if base.is_dir() and not base.is_symlink():
        for root in base.iterdir():
            if root.is_symlink() or not root.is_dir() or not is_log_session(root):
                continue
            status = "current" if root == session_dir(app) else "saved"
            sessions.append(
                LabSession("logs", str(root), root.name, root.stat().st_mtime, status, "", "Session logs")
            )
    return sorted(sessions, key=lambda item: item.modified, reverse=True)


def _print_session_table(app, sessions: list[LabSession]) -> None:
    width = app.console.width
    table = Table(
        title="[heading]Sessions[/]",
        box=box.SIMPLE_HEAD,
        expand=True,
        border_style=BORDER_STYLE,
        header_style="heading",
        padding=(0, 0 if width < 72 else 1),
    )
    table.add_column(
        "#", width=max(2, len(str(len(sessions)))), justify="right", no_wrap=True, style="menu.key"
    )
    if width >= 44:
        table.add_column("Date", width=10, no_wrap=True)
    if width >= 60:
        table.add_column("Kind", width=10, no_wrap=True)
    table.add_column("Label", ratio=1, no_wrap=True)
    table.add_column("Status", width=10 if width < 60 else 13, no_wrap=True)
    if not sessions:
        app.console.print("[meta]No sessions.[/]")
        return
    for index, session in enumerate(sessions, start=1):
        row = [str(index)]
        if width >= 44:
            row.append(_date_label(session.modified))
        if width >= 60:
            row.append(literal(session.kind))
        row.extend((literal(session.label), literal(session.status)))
        table.add_row(*row)
    app.console.print(table)


def _select_session(app, sessions: list[LabSession]) -> LabSession | None:
    if not sessions:
        app.console.print("[warning]No lab sessions to select.[/]")
        return None
    raw = Prompt.ask("Session number", console=app.console).strip()
    try:
        index = int(raw)
    except ValueError:
        app.console.print("[warning]Enter a session number from the table.[/]")
        return None
    if index < 1 or index > len(sessions):
        app.console.print("[warning]Session number is out of range.[/]")
        return None
    return sessions[index - 1]


def _print_session_detail(app, session: LabSession) -> None:
    table = Table(
        show_header=False, box=box.MINIMAL, border_style=BORDER_STYLE, title="[heading]Session[/]"
    )
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("Kind", literal(session.kind))
    table.add_row("Label", literal(session.label))
    table.add_row("Path", literal(session.path))
    table.add_row("Status", literal(session.status))
    table.add_row("Hash file", literal(session.hash_file or "-"))
    table.add_row("Detail", literal(session.detail or "-"))
    app.console.print(table)


def _revalidate(app, session: LabSession) -> None:
    result = revalidate_session(session)
    app.console.print(
        Panel(
            f"{result['status']} (score {result['score']})\n{result['path']}\n{result['detail']}",
            title="Re-validate",
            border_style=BORDER_STYLE,
            box=box.MINIMAL,
        )
    )


def _queue_hashcat(app, session: LabSession) -> None:
    if session.kind == KIND_MITM:
        app.console.print("[warning]MITM logs are not hashcat inputs.[/]")
        return
    hash_file = pick_hash_file(Path(session.path), session.hash_file)
    if not hash_file or Path(hash_file).suffix.lower() not in HASH_SUFFIXES:
        app.console.print(
            "[warning]No .22000/.16800 hash file on this session. Capture or convert first.[/]"
        )
        return
    if not DEFAULT_WORDLIST.exists():
        app.console.print(f"[warning]Default wordlist missing: {DEFAULT_WORDLIST}[/]")
        return
    store = HashcatJobStore(TMP_DIR / "hashcat_jobs.json")
    job = store.create_job(hash_file=Path(hash_file), wordlist=DEFAULT_WORDLIST, mode=22000, workload=3)
    app.console.print(f"[success]Hashcat job {job.job_id} queued for {Path(hash_file).name}[/]")


def _attach(app, session: LabSession) -> None:
    current = list(getattr(app, "report_attachments", []) or [])
    updated = attach_session(current, session)
    app.report_attachments = updated
    app.console.print(f"[success]Report attachments · {len(updated)}[/]", literal(session.label))


def _session_root(session: LabSession) -> Path:
    path = Path(session.path)
    return path if path.is_dir() else path.parent


def _timeline_session(session: LabSession) -> dict:
    return {
        "kind": session.kind,
        "label": session.label,
        "status": session.status,
        "detail": session.detail,
        "modified": session.modified,
    }


def _verify_evidence(app, session: LabSession) -> None:
    root = _session_root(session)
    if not root.is_dir():
        app.console.print("[warning]The session directory is missing; it was not modified.[/]")
        return
    if preview_action(app, "Evidence verification"):
        return
    if not Path(session.path).is_dir() or root.is_symlink():
        app.console.print("[warning]Select a session directory to verify its evidence.[/]")
        return
    manifest_path = evidence_path_for(root)
    manifest = read_manifest(manifest_path)
    if manifest is None:
        if manifest_path.exists() or manifest_path.is_symlink():
            app.console.print("[error]Invalid or unreadable evidence manifest. Original preserved.[/]")
            return
        manifest = build_manifest(root, session_id=root.name)
        try:
            write_manifest(manifest_path, manifest)
        except (OSError, ValueError) as exc:
            app.console.print(f"[warning]Could not write the evidence manifest: {exc}[/]")
            return
        app.console.print("[success]Evidence manifest written[/]", literal(manifest_path))
    else:
        app.console.print("[meta]Loaded existing evidence manifest[/]", literal(manifest_path))
    _show_verification(app, manifest, verify_manifest(manifest, root))


def _show_verification(app, manifest, result):
    app.console.print(
        f"matched {result.matched} · changed {len(result.changed)} · "
        f"missing {len(result.missing)} · extra {len(result.extra)}"
    )
    app.console.print("[meta]Manifest digest[/]", manifest_digest(manifest))
    if result.changed:
        app.console.print("[warning]WARNING · files changed since the manifest was written:[/]")
        for relpath in result.changed:
            app.console.print("  ", literal(relpath))
    if result.missing:
        app.console.print("[warning]Missing files:[/]")
        for relpath in result.missing:
            app.console.print("  ", literal(relpath))
    if result.extra:
        app.console.print("[meta]Extra files (tolerated, not part of the manifest):[/]")
        for relpath in result.extra:
            app.console.print("  ", literal(relpath))
    if not result.ok:
        app.console.print("[warning]Evidence verification failed. Files were not changed.[/]")


def _session_data(app, root: Path, *, directory: bool):
    from app.services.network.scan_store import read_snapshot, networks_from_payload, default_snapshot_path
    from app.services.system.notes import load, notes_path
    from app.services.system.scope import read_scope, scope_path
    from app.services.runtime_helpers import snapshot_networks

    if not directory:
        return {}
    scope = read_scope(scope_path(root))
    notes = load(notes_path(root)).all()
    evidence = read_manifest(evidence_path_for(root))
    active = session_dir(app)
    if active is not None and active.resolve() == root.resolve():
        notebook = getattr(app, "target_notes", None)
        return dict(
            networks=dict(snapshot_networks(app)),
            scope=scope or app.logger.scope,
            notes=notebook.all() if notebook is not None else notes,
            evidence=evidence,
            results=app.logger.results,
            rogue_findings=getattr(app, "rogue_findings", ()),
        )
    snapshot = read_snapshot(default_snapshot_path(root))
    if snapshot is None:
        app.console.print("[meta]No saved network snapshot. Missing fields remain empty.[/]")
    return dict(networks=networks_from_payload(snapshot), scope=scope, notes=notes, evidence=evidence)


def _export_session(app, session: LabSession) -> None:
    if preview_action(app, "Session export"):
        return
    if session.kind == KIND_MITM:
        app.console.print("[warning]MITM-only logs have no network or assessment rows to export.[/]")
        return
    root = _session_root(session)
    if not root.is_dir():
        app.console.print("[warning]The session directory is missing; nothing was exported.[/]")
        return
    selected = Path(session.path)
    if not selected.exists() or selected.is_symlink() or any(p.is_symlink() for p in selected.parents):
        app.console.print("[warning]Invalid session source. Nothing exported.[/]")
        return
    payload = export_payload(
        timestamp=datetime.now().astimezone().isoformat(timespec="seconds"),
        sessions=[session.to_report_row()],
        **_session_data(app, root, directory=selected.is_dir()),
    )
    rows = csv_rows(payload)
    if not rows:
        rows = [
            {
                "section": "session",
                "kind": session.kind,
                "key": session.path,
                "name": session.label,
                "status": session.status,
                "detail": session.detail,
            }
        ]
    try:
        json_path, csv_path = write_export_pair(root, payload, rows)
    except OSError as exc:
        app.console.print(f"[warning]Export failed: {exc}[/]")
        return
    app.console.print("[success]JSON export[/]", literal(json_path))
    app.console.print("[success]CSV export[/]", literal(csv_path))


def _show_timeline(app, session: LabSession) -> None:
    root = _session_root(session)
    events = build_timeline(
        log_dir=root,
        sessions=[_timeline_session(session)],
        manifest=read_manifest(evidence_path_for(root)),
        limit=200,
    )
    if not events:
        app.console.print(
            "[meta]No timestamped log lines, evidence manifest, or session row for this session.[/]"
        )
        return
    height = getattr(app.console, "height", None) or 24
    visible = events[-max(10, height - 8) :]
    table = Table(
        title="[heading]Timeline[/]",
        box=box.SIMPLE_HEAD,
        expand=True,
        border_style=BORDER_STYLE,
        header_style="heading",
        padding=(0, 0 if app.console.width < 72 else 1),
    )
    table.add_column("Time", width=19, no_wrap=True)
    table.add_column("Source", width=10, no_wrap=True)
    table.add_column("Kind", width=10, no_wrap=True)
    table.add_column("Text", ratio=1, no_wrap=True)
    for event in visible:
        table.add_row(
            event.at.isoformat(sep=" ", timespec="seconds"),
            literal(event.source),
            literal(event.kind),
            literal(event.text),
        )
    app.console.print(table)
