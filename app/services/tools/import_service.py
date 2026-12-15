"""Import scan artifacts produced by external Wi-Fi tools."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

from rich import box
from rich.prompt import Confirm, Prompt
from rich.table import Table

from app.privacy import private_dir, write_private
from app.services.runtime_helpers import ensure_networks_lock
from app.ui import BORDER_STYLE
from app.ui.components import literal
from wifi import importers
from wifi.artifacts import sha256_file

MAX_IMPORT_NETWORKS = 5000
PROVENANCE_FILENAME = "imports.json"
RECENT_ARTIFACT_LIMIT = 5
SUMMARY_ROW_LIMIT = 20
_MAX_PROVENANCE_ENTRIES = 200
_MAX_PROVENANCE_BYTES = 1024 * 1024
_PROVENANCE_SOURCE = "import_external_evidence"
_SCAN_PATTERNS = ("*.netxml", "*.wigle.csv", "*.csv")
_SCAN_FILE_LIMIT = 20000


def run_import_external_evidence(app) -> None:
    """Import an external scan artifact after previewing and confirming the merge."""
    path = _prompt_for_path(app)
    if path is None:
        return
    try:
        fmt, networks = _load_networks(path)
    except (OSError, ValueError) as exc:
        app.console.print("[warning]Import failed:[/]", literal(exc))
        app.logger.warning("External import rejected: %s", exc)
        return

    _render_summary(app, networks, fmt)
    if not networks:
        app.console.print("[warning]No importable networks found in this artifact.[/]")
        return
    networks, dropped = _cap(networks)
    if dropped:
        _report_truncation(app, dropped)
    if not Confirm.ask(
        f"Merge {len(networks)} networks into this session?", default=False, console=app.console
    ):
        app.console.print("[meta]Import cancelled; nothing was merged.[/]")
        return

    try:
        merged, already_present = _merge(app, networks)
    except ValueError as exc:
        app.console.print("[warning]Import failed:[/]", literal(exc))
        app.logger.error("External import could not merge networks: %s", exc)
        return
    provenance = _write_provenance(app, path, fmt, len(networks))
    app.console.print(
        f"[success]Imported {merged} networks[/] · {already_present} already present"
    )
    if provenance is not None:
        app.console.print("[meta]Import provenance[/]", literal(provenance))
    app.logger.info("Imported %d external networks from %s (%s)", merged, path, fmt)


def import_file(app, path: Path) -> int:
    """Parse and merge one artifact without prompting; return the merged count."""
    path = Path(path)
    fmt, networks = _load_networks(path)
    networks, dropped = _cap(networks)
    if dropped:
        _report_truncation(app, dropped)
    merged, _ = _merge(app, networks)
    _write_provenance(app, path, fmt, len(networks))
    app.logger.info("Imported %d external networks from %s (%s)", merged, path, fmt)
    return merged


def _load_networks(path: Path) -> tuple[str, tuple[importers.ImportedNetwork, ...]]:
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link: {path}")
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    size = path.stat().st_size
    if size > importers.MAX_IMPORT_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes; the import limit is {importers.MAX_IMPORT_BYTES} bytes"
        )
    fmt = importers.detect_format(path)
    if fmt == importers.FORMAT_UNKNOWN:
        raise ValueError(f"Unrecognized scan artifact format: {path.name}")
    return fmt, importers.deduplicate(importers.parse_imported_file(path))


def _cap(
    networks: tuple[importers.ImportedNetwork, ...],
) -> tuple[tuple[importers.ImportedNetwork, ...], int]:
    if len(networks) <= MAX_IMPORT_NETWORKS:
        return networks, 0
    return networks[:MAX_IMPORT_NETWORKS], len(networks) - MAX_IMPORT_NETWORKS


def _report_truncation(app, dropped: int) -> None:
    verb = "was" if dropped == 1 else "were"
    message = (
        f"Only the first {MAX_IMPORT_NETWORKS} networks were imported; "
        f"{dropped} {verb} skipped."
    )
    console = getattr(app, "console", None)
    if console is not None:
        console.print(f"[warning]{message}[/]")
    app.logger.warning(message)


def _merge(app, networks: Iterable[importers.ImportedNetwork]) -> tuple[int, int]:
    """Fill missing fields only; a richer live record always wins."""
    merged = 0
    already_present = 0
    with ensure_networks_lock(app):
        records = getattr(app, "networks", None)
        if not isinstance(records, dict):
            raise ValueError("The network store is unavailable")
        for network in networks:
            row = network.to_network_dict()
            existing = records.get(network.bssid)
            if existing is None:
                records[network.bssid] = row
                merged += 1
                continue
            if not isinstance(existing, dict):
                already_present += 1
                continue
            filled = False
            for field, value in row.items():
                if _is_missing(existing, field):
                    existing[field] = value
                    filled = True
            if filled:
                merged += 1
            else:
                already_present += 1
    return merged, already_present


def _is_missing(record: dict[str, Any], field: str) -> bool:
    if field not in record:
        return True
    value = record[field]
    if value is None:
        return True
    if isinstance(value, str):
        stripped = value.strip()
        # A later scan may have resolved a cloaked SSID; the imported name is better.
        return not stripped or (field == "ssid" and stripped == importers.HIDDEN_SSID)
    if isinstance(value, (set, list, tuple, dict)):
        return not value
    return False


def _write_provenance(app, path: Path, fmt: str, count: int) -> Optional[Path]:
    """Append an import record and a digest; ``count`` is the accepted record count."""
    log_dir = getattr(getattr(app, "logger", None), "log_dir", None)
    if not isinstance(log_dir, (str, Path)):
        return None
    try:
        target = private_dir(Path(log_dir)) / PROVENANCE_FILENAME
        record = {
            "source": _PROVENANCE_SOURCE,
            "format": fmt,
            "path": str(path),
            "imported_at": _now_iso(),
            "count": int(count),
            "sha256": _sha256(path),
        }
        records = _read_provenance(target)
        records.append(record)
        del records[:-_MAX_PROVENANCE_ENTRIES]
        write_private(target, json.dumps(records, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    except OSError as exc:
        app.logger.warning("Could not write import provenance: %s", exc)
        return None
    return target


def _sha256(path: Path) -> str:
    try:
        return sha256_file(path)
    except OSError:
        # The provenance still records the attempt; a missing digest is explicit.
        return ""


def _read_provenance(target: Path) -> list[dict[str, Any]]:
    try:
        if target.is_symlink() or not target.is_file():
            return []
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read(_MAX_PROVENANCE_BYTES)
    except OSError:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _prompt_for_path(app) -> Optional[Path]:
    candidates = _recent_candidates()
    if candidates:
        app.console.print("[meta]Recent scan artifacts[/]")
        limit = max(20, app.console.width - 6)
        for index, path in enumerate(candidates, start=1):
            display = _display_path(path)
            if len(display) > limit:
                display = "…" + display[-(limit - 1) :]
            app.console.print(f"  {index}  ", literal(display))
        default = "1"
    else:
        app.console.print(
            "[meta]No recent scan artifacts found under the project or handshake/.[/]"
        )
        default = ""
    answer = Prompt.ask(
        "Scan artifact path or number", default=default, console=app.console
    ).strip()
    if not answer:
        return None
    if answer.isdecimal() and candidates and 1 <= int(answer) <= len(candidates):
        return candidates[int(answer) - 1]
    return Path(answer).expanduser()


def _recent_candidates(limit: int = RECENT_ARTIFACT_LIMIT) -> list[Path]:
    roots = (_project_root(), _project_root() / "handshake")
    seen: dict[str, Path] = {}
    scanned = 0
    for root in roots:
        if not root.is_dir():
            continue
        for pattern in _SCAN_PATTERNS:
            try:
                for path in root.rglob(pattern):
                    scanned += 1
                    if scanned > _SCAN_FILE_LIMIT:
                        break
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        key = str(path.resolve())
                    except OSError:
                        continue
                    if key not in seen:
                        seen[key] = path
            except OSError:
                # A permission error in one subtree must not hide the others.
                continue
    return sorted(seen.values(), key=_recency_key, reverse=True)[:limit]


def _recency_key(path: Path) -> tuple[int, str]:
    try:
        return (path.stat().st_mtime_ns, path.name.lower())
    except OSError:
        return (0, path.name.lower())


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(_project_root()))
    except (OSError, ValueError):
        return str(path)


def _render_summary(app, networks: tuple[importers.ImportedNetwork, ...], fmt: str) -> None:
    if not networks:
        return
    width = app.console.width
    table = Table(
        title=f"[heading]External networks · {fmt}[/]",
        box=box.SIMPLE_HEAD,
        expand=False,
        border_style=BORDER_STYLE,
        header_style="heading",
        padding=(0, 0 if width < 72 else 1),
    )
    table.add_column("SSID", max_width=28, overflow="ellipsis", no_wrap=True)
    table.add_column("BSSID", width=17, no_wrap=True)
    table.add_column("Ch", width=3, justify="right", no_wrap=True)
    table.add_column("Security", max_width=18, overflow="ellipsis", no_wrap=True)
    table.add_column("dBm", width=4, justify="right", no_wrap=True)
    table.add_column("Clients", width=7, justify="right", no_wrap=True)
    for network in networks[:SUMMARY_ROW_LIMIT]:
        table.add_row(
            literal(network.ssid),
            network.bssid,
            str(network.channel),
            literal(network.security),
            str(network.signal),
            str(network.clients),
        )
    app.console.print(table)
    if len(networks) > SUMMARY_ROW_LIMIT:
        app.console.print(f"[meta]… and {len(networks) - SUMMARY_ROW_LIMIT} more[/]")
