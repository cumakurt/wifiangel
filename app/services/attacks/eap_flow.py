"""Attack 12 runner: capture an MSCHAPv2 exchange from the local EAP lab.

Scope: this only reads a capture taken from the project's own
``hostapd eap_server`` lab AP. It never joins, spoofs or relays to a real
802.1X network. The recovered secret is shown to the operator and written to a
private evidence file next to the handshake material.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Optional

from rich import box
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.services.attacks.eap_capture import (
    Mschapv2Credential,
    crack_credential,
    eap_evidence_path,
    extract_mschapv2_capture,
    write_credentials,
    write_evidence_manifest,
)
from app.services.attacks.handshake_engine import discover_capture_files
from app.ui import BORDER_STYLE
from config import DEFAULT_WORDLIST, HANDSHAKE_DIR, ROCKYOU_WORDLIST

EAP_CAPTURE_SUFFIXES = (".cap", ".pcap", ".pcapng")


def _print_lab_scope(app) -> None:
    app.console.print(
        Panel(
            "[info]This module reads an EAP lab capture only.[/]\n"
            "[dim]It expects the MSCHAPv2 exchange produced by this project's local "
            "hostapd eap_server lab AP (Attack 10). It does not join, spoof, relay to "
            "or authenticate against a real 802.1X network.[/]",
            title="[bold blue]EAP lab scope[/]",
            border_style=BORDER_STYLE,
            box=box.MINIMAL,
        )
    )


def _choose_capture(app) -> Optional[Path]:
    captures = [
        path
        for path in discover_capture_files(HANDSHAKE_DIR, suffixes=EAP_CAPTURE_SUFFIXES)
        if path.is_file()
    ]
    if captures:
        table = Table(show_header=True, header_style="bold magenta", box=box.MINIMAL, border_style=BORDER_STYLE)
        table.add_column("ID", style="cyan", justify="center")
        table.add_column("Capture", style="green")
        for index, path in enumerate(captures, 1):
            table.add_row(str(index), str(path))
        app.console.print(table)
        choice = Prompt.ask(
            "Select a capture (0 to type a path)",
            choices=["0"] + [str(index) for index in range(1, len(captures) + 1)],
            default="0",
        )
        if choice != "0":
            return captures[int(choice) - 1]
    raw = Prompt.ask("Capture file path").strip()
    path = Path(raw).expanduser()
    if not path.is_file():
        app.console.print(f"[bold red]Capture not found: {path}[/]")
        return None
    return path


def _choose_wordlist(app) -> Optional[Path]:
    app.console.print("\n[bold yellow]Select Wordlist:[/]")
    app.console.print(f"1. Default wordlist ({DEFAULT_WORDLIST})")
    app.console.print(f"2. rockyou ({ROCKYOU_WORDLIST})")
    app.console.print("3. Custom path")
    app.console.print("0. Cancel")
    choice = Prompt.ask("Choose wordlist option", choices=["0", "1", "2", "3"], default="0")
    if choice == "0":
        return None
    if choice == "1":
        candidate = DEFAULT_WORDLIST
    elif choice == "2":
        candidate = ROCKYOU_WORDLIST
    else:
        candidate = Path(Prompt.ask("Wordlist path").strip()).expanduser()
    if not candidate.is_file():
        app.console.print(f"[bold red]Wordlist not found: {candidate}[/]")
        return None
    return candidate


def _render_credentials(app, credentials: list[Mschapv2Credential], source: Path) -> None:
    table = Table(
        show_header=True,
        header_style="bold magenta",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        title="[bold blue]MSCHAPv2 exchanges[/]",
    )
    table.add_column("Identity", style="cyan")
    table.add_column("Peer challenge", style="green")
    table.add_column("NT response", style="yellow")
    for credential in credentials:
        table.add_row(*credential.summary())
    app.console.print(table)
    app.console.print(f"[meta]Source:[/] {source} · [meta]unique exchanges:[/] {len(credentials)}")


def run_eap_mschapv2_attack(app) -> None:
    """Extract MSCHAPv2 material from a lab capture and crack it offline."""
    app.console.clear()
    _print_lab_scope(app)

    capture = _choose_capture(app)
    if capture is None:
        app.logger.info("EAP lab capture: no capture selected")
        app.current_menu = "attack"
        return

    app.console.print(f"[info]Reading {capture}...[/]")
    try:
        credentials = list(extract_mschapv2_capture(capture))
    except FileNotFoundError as exc:
        app.console.print(f"[bold red]{exc}[/]")
        app.current_menu = "attack"
        return
    except ImportError:
        app.console.print("[bold red]Scapy is required to read captures. Install requirements.txt.[/]")
        app.current_menu = "attack"
        return
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        app.console.print(f"[bold red]Could not read the capture: {exc}[/]")
        app.logger.error("EAP capture read failed: %s", exc)
        app.current_menu = "attack"
        return

    if not credentials:
        app.console.print(
            "[warning]No MSCHAPv2 exchange found. The capture must include an EAP "
            "response from a client that associated with the lab AP.[/]"
        )
        app.current_menu = "attack"
        return

    _render_credentials(app, credentials, capture)

    evidence = eap_evidence_path()
    written = write_credentials(credentials, evidence)
    write_evidence_manifest(evidence, credentials, source=str(capture))
    app.console.print(f"[success]Evidence written[/] [cyan]{evidence}[/] ({written} line(s), mode 0600)")

    wordlist = _choose_wordlist(app)
    if wordlist is None:
        app.logger.info("EAP lab crack skipped: no wordlist")
        app.current_menu = "attack"
        return

    app.console.print("[info]Running an offline dictionary attack (asleap/john).[/]")
    recovered: list[tuple[str, str, str]] = []
    for credential in credentials:
        secret, tool = crack_credential(app, credential, wordlist)
        recovered.append((credential.identity or "(unknown)", secret, tool))
        if secret:
            app.logger.info("EAP lab credential recovered for identity via %s", tool)

    result = Table(
        show_header=True,
        header_style="bold magenta",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
        title="[bold blue]EAP lab results[/]",
    )
    result.add_column("Identity", style="cyan")
    result.add_column("Status", style="green")
    result.add_column("Secret / detail", style="yellow")
    for identity, secret, tool in recovered:
        if secret:
            result.add_row(identity, f"[success]RECOVERED ({tool})[/]", secret)
        else:
            result.add_row(identity, "[error]not recovered[/]", tool)
    app.console.print(result)

    if not any(secret for _, secret, _ in recovered):
        app.console.print(
            "[warning]No passphrase recovered. Keep the evidence file and retry with a "
            "larger wordlist; MSCHAPv2 is only as strong as the client passphrase.[/]"
        )
    recovered_count = sum(1 for _, secret, _ in recovered if secret)
    app.logger.info(
        "EAP lab run finished: %s of %s exchange(s) recovered",
        recovered_count,
        len(recovered),
    )
    recorder = getattr(app.logger, "record_result", None)
    if callable(recorder):
        recorder(
            "eap_mschapv2",
            str(capture),
            "recovered" if recovered_count else "failed",
            f"{recovered_count}/{len(recovered)} exchange(s), evidence {evidence.name}",
        )
    app.current_menu = "attack"
