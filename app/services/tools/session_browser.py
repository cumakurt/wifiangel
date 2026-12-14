"""Browse handshake, auto-hack, MITM, and hashcat lab sessions."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.ui import BORDER_STYLE
from app.ui.components import literal
from attacks.hashcat_jobs import HashcatJobStore
from config import (
    AUTO_HACK_SESSIONS_DIR,
    DEFAULT_WORDLIST,
    HANDSHAKE_DIR,
    LOGS_ROOT,
    TMP_DIR,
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


def run_session_browser(app) -> None:
    """Use one disk snapshot until refresh. Page numbers refer to visible rows."""
    all_rows = _load_sessions()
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
            all_rows = _load_sessions()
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
        if choice not in {"2", "3", "4", "5"}:
            app.console.print("[warning]Choose a listed option or available page.[/]")
            continue
        session = _select_session(app, sessions)
        if not session:
            continue
        if choice == "2":
            _print_session_detail(app, session)
        elif choice == "3":
            _revalidate(app, session)
        elif choice == "4":
            _queue_hashcat(app, session)
        elif choice == "5":
            _attach(app, session)


def render_session_page(app, sessions, page, count, total):
    _print_session_table(app, sessions)
    app.console.print(f"[heading]{total} sessions · {page + 1}/{count}[/]  n next  p previous  / filter")
    app.console.print("1 Refresh  2 Details  3 Re-validate  4 Queue  5 Attach\n6 Manage attachments  0 Back")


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


def _load_sessions() -> list[LabSession]:
    store = HashcatJobStore(TMP_DIR / "hashcat_jobs.json")
    return discover_lab_sessions(
        handshake_dir=HANDSHAKE_DIR,
        auto_hack_dir=AUTO_HACK_SESSIONS_DIR,
        mitm_dir=LOGS_ROOT / "mitm",
        hashcat_jobs=store.list_jobs(),
    )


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
    table = Table(show_header=False, box=box.MINIMAL, border_style=BORDER_STYLE, title="[heading]Session[/]")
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
        app.console.print("[warning]No .22000/.16800 hash file on this session. Capture or convert first.[/]")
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
