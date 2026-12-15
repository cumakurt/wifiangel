"""Finding-based regression comparison and hash-merge entry points.

Both tools operate on artifacts that already exist on disk: previously
exported report payloads and captured hash files. The pure helpers are kept
separate from the Rich prompts so they can be tested offline.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from rich import box
from rich.markup import escape as escape_markup
from rich.prompt import Confirm, Prompt
from rich.table import Table

from app.privacy import write_private
from app.ui import BORDER_STYLE
from app.session_paths import logs_root
from config import AUTO_HACK_SESSIONS_DIR, HANDSHAKE_DIR
from reports.json_export import SCHEMA, comparison_indexes, diff_payloads
from wifi.hashmerge import MergePlan, plan_merge, write_merged

MAX_EXPORT_BYTES = 8 * 1024 * 1024
EXPORT_FILENAME = "wifiangel_report.json"
MAX_HASH_FILES = 200
HASH_SUFFIXES = frozenset({".22000", ".16800"})

# Statuses that count as a successful result when comparing two reports.
RESULT_SUCCESS_STATUSES = frozenset({"recovered", "verified", "captured", "complete"})
# Statuses that count as a failure; anything else is treated as neutral.
RESULT_FAILURE_STATUSES = frozenset(
    {"failed", "error", "timeout", "locked", "denied", "rejected", "unsuccessful"}
)

CHANGE_STYLES = {
    "added": "green",
    "removed": "red",
    "changed": "yellow",
    "unchanged": "dim",
}


@dataclass(frozen=True)
class CompareRow:
    section: str
    key: str
    change: str
    detail: str


def load_payload(path: Path) -> dict[str, Any]:
    """Load one previously exported report payload, bounded and symlink-safe."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing symbolic link report: {path}")
    if not path.is_file():
        raise ValueError(f"Report not found: {path}")
    if path.stat().st_size > MAX_EXPORT_BYTES:
        raise ValueError(f"Report exceeds {MAX_EXPORT_BYTES} bytes: {path}")
    with path.open("rb") as stream:
        raw = stream.read(MAX_EXPORT_BYTES + 1)
    if len(raw) > MAX_EXPORT_BYTES:
        raise ValueError(f"Report exceeds {MAX_EXPORT_BYTES} bytes: {path}")
    try:
        data = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Report is not valid UTF-8: {path}") from exc
    try:
        payload = json.loads(data)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Report is not valid JSON: {path}") from exc
    _validate_payload(payload, path)
    return dict(payload)


def _validate_payload(payload, path):
    if not isinstance(payload, Mapping):
        raise ValueError(f"Report payload is not a JSON object: {path}")
    schema = payload.get("schema")
    if schema != SCHEMA:
        raise ValueError(f"Unexpected report schema {schema!r} in {path}; expected {SCHEMA!r}")
    if not isinstance(payload.get("timestamp", ""), str):
        raise ValueError("Invalid report timestamp")
    for section in ("networks", "results", "sessions", "notes", "rogue_findings"):
        rows = payload.get(section, [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f"Invalid report section: {section}")
        for row in rows:
            if any(isinstance(value, (dict, list)) for value in row.values()):
                raise ValueError(f"Invalid nested field in {section}")
            required = {"networks": ("bssid",), "results": ("module", "target")}.get(section, ())
            if any(not isinstance(row.get(field), str) for field in required):
                raise ValueError(f"Invalid row identifier in {section}")


def find_exports(roots: Iterable[Path], *, limit: int = 50) -> tuple[Path, ...]:
    """Return the newest exported report files under ``roots``, newest first."""
    if limit <= 0:
        return ()
    found: set[Path] = set()
    for root in roots:
        root = Path(root)
        if root.is_symlink() or not root.is_dir():
            continue
        for path in root.rglob("wifiangel_report*.json"):
            if not re.fullmatch(r"wifiangel_report(?:_[a-f0-9]{12})?\.json", path.name):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            found.add(path)
    ranked: list[tuple[float, str, Path]] = []
    for path in found:
        try:
            ranked.append((path.stat().st_mtime, str(path), path))
        except OSError:
            continue
    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return tuple(item[2] for item in ranked[:limit])


def _pretty(value: object) -> str:
    if value is None or value == "":
        return "-"
    return str(value)


def _describe_entry(row: Mapping[str, Any] | None) -> str:
    if not row:
        return "-"
    parts = [
        f"{field}={_pretty(row.get(field))}" for field in ("ssid", "module", "status") if row.get(field)
    ]
    return ", ".join(parts) or "-"


def _describe_changes(changes: Mapping[str, Mapping[str, Any]]) -> str:
    parts = []
    for field in sorted(changes):
        delta = changes[field]
        parts.append(f"{field}: {_pretty(delta.get('older'))} -> {_pretty(delta.get('newer'))}")
    return "; ".join(parts)


def compare_payloads(older: Mapping[str, Any], newer: Mapping[str, Any]) -> tuple[CompareRow, ...]:
    """Derive deterministic comparison rows from :func:`diff_payloads`."""
    diff = diff_payloads(older, newer)
    changed_rows: list[CompareRow] = []
    unchanged_rows: list[CompareRow] = []

    for section in ("networks", "results"):
        section_diff = diff.get(section, {})
        old_index, new_index = comparison_indexes(older, newer, section)

        for key in section_diff.get("added", []):
            changed_rows.append(CompareRow(section, key, "added", _describe_entry(new_index.get(key))))
        for key in section_diff.get("removed", []):
            changed_rows.append(CompareRow(section, key, "removed", _describe_entry(old_index.get(key))))
        for entry in section_diff.get("changed", []):
            changed_rows.append(
                CompareRow(section, entry["key"], "changed", _describe_changes(entry.get("changes", {})))
            )

        changed_keys = {entry["key"] for entry in section_diff.get("changed", [])}
        for key in sorted(set(old_index) & set(new_index)):
            if key in changed_keys:
                continue
            unchanged_rows.append(
                CompareRow(section, key, "unchanged", _describe_entry(new_index.get(key)))
            )

    changed_rows.sort(key=lambda row: (row.section, row.key))
    unchanged_rows.sort(key=lambda row: (row.section, row.key))
    return tuple(changed_rows + unchanged_rows)


def summarize_rows(rows: Iterable[CompareRow]) -> dict[str, int]:
    """Count rows per change type, always including all four keys."""
    summary = {"added": 0, "removed": 0, "changed": 0, "unchanged": 0}
    for row in rows:
        if row.change in summary:
            summary[row.change] += 1
    return summary


def assessment_trend(older: Mapping[str, Any], newer: Mapping[str, Any]) -> str:
    """Return the one-line result trend computed from result rows only."""
    diff = diff_payloads(older, newer).get("results", {})
    old_index, new_index = comparison_indexes(older, newer, "results")

    new_results = len(diff.get("added", []))
    resolved = 0
    regressed = 0
    for key in set(old_index) & set(new_index):
        old_status = str(old_index[key].get("status") or "").lower()
        new_status = str(new_index[key].get("status") or "").lower()
        if old_status in RESULT_SUCCESS_STATUSES and new_status in RESULT_FAILURE_STATUSES:
            regressed += 1
        elif old_status in RESULT_FAILURE_STATUSES and new_status in RESULT_SUCCESS_STATUSES:
            resolved += 1
    return f"{new_results} new results, {resolved} resolved, {regressed} regressed"


def _export_roots(app) -> tuple[Path, ...]:
    return tuple(dict.fromkeys((logs_root(app), HANDSHAKE_DIR, AUTO_HACK_SESSIONS_DIR)))


def _timestamp_slug(payload: Mapping[str, Any], path: Path) -> str:
    raw = str(payload.get("timestamp") or path.stem)
    # Keep ISO timestamps intact while stripping path separators and controls.
    slug = re.sub(r"[^0-9A-Za-z_.:+-]+", "_", raw).strip("_")
    return slug or "unknown"


def _export_table(exports: tuple[Path, ...], payloads: list[dict[str, Any]]) -> Table:
    table = Table(
        title="[bold blue]Report exports[/]",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
    )
    table.add_column("#", style="cyan", justify="right")
    table.add_column("Path", style="white")
    table.add_column("Date", style="yellow")
    table.add_column("Networks", style="green", justify="right")
    table.add_column("Results", style="green", justify="right")
    for index, (path, payload) in enumerate(zip(exports, payloads, strict=False), 1):
        table.add_row(
            str(index),
            escape_markup(str(path)),
            escape_markup(str(payload.get("timestamp") or "-")),
            str(len(payload.get("networks") or [])),
            str(len(payload.get("results") or [])),
        )
    return table


def _comparison_table(rows: tuple[CompareRow, ...]) -> Table:
    table = Table(
        title="[bold blue]Report comparison[/]",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
    )
    table.add_column("Section", style="cyan")
    table.add_column("Key", style="white")
    table.add_column("Change", style="magenta")
    table.add_column("Detail", style="white")
    for row in rows:
        style = CHANGE_STYLES.get(row.change, "white")
        table.add_row(
            escape_markup(row.section),
            escape_markup(row.key),
            f"[{style}]{escape_markup(row.change)}[/]",
            escape_markup(row.detail),
        )
    return table


def compare_sessions(app) -> str:
    """Interactively compare two exported reports and optionally save the diff."""
    exports = find_exports(_export_roots(app))
    if len(exports) < 2:
        app.console.print(f"[bold red]At least two report exports are required; found {len(exports)}.[/]")
        return "failed"

    valid: list[tuple[Path, dict[str, Any]]] = []
    for path in exports:
        try:
            valid.append((path, load_payload(path)))
        except (OSError, ValueError) as exc:
            app.console.print(f"[warning]Skipping {path}: {exc}[/]")

    if len(valid) < 2:
        app.console.print("[bold red]Fewer than two valid report exports were found.[/]")
        return "failed"

    paths = tuple(path for path, _ in valid)
    payloads = [payload for _, payload in valid]
    app.console.print(_export_table(paths, payloads))

    return _compare_selection(app, valid)


def _compare_selection(app, valid):
    older_choice = Prompt.ask("Older export index", default="2")
    newer_choice = Prompt.ask("Newer export index", default="1")
    try:
        older_index = int(older_choice)
        newer_index = int(newer_choice)
    except (TypeError, ValueError):
        app.console.print("[bold red]Export indexes must be numbers.[/]")
        return "failed"
    if not (1 <= older_index <= len(valid) and 1 <= newer_index <= len(valid)):
        app.console.print("[bold red]Export index is out of range.[/]")
        return "failed"
    if older_index == newer_index:
        app.console.print("[bold red]Choose two different exports to compare.[/]")
        return "failed"

    older_path, older_payload = valid[older_index - 1]
    newer_path, newer_payload = valid[newer_index - 1]
    if older_payload.get("schema") != newer_payload.get("schema"):
        app.console.print("[bold red]Report schemas differ; the exports cannot be compared.[/]")
        return "failed"

    rows = compare_payloads(older_payload, newer_payload)
    app.console.print(_comparison_table(rows))

    summary = summarize_rows(rows)
    app.console.print(
        f"[bold]Summary:[/] added {summary['added']}, removed {summary['removed']}, "
        f"changed {summary['changed']}, unchanged {summary['unchanged']}"
    )
    app.console.print(f"[bold]Trend:[/] {assessment_trend(older_payload, newer_payload)}")

    if getattr(app, "dry_run", False) or not Confirm.ask("Write the comparison JSON?", default=False):
        return "ok"

    older_label = _timestamp_slug(older_payload, older_path)
    newer_label = _timestamp_slug(newer_payload, newer_path)
    target = newer_path.parent / f"comparison_{older_label}_vs_{newer_label}.json"
    if target.exists() or target.is_symlink():
        app.console.print(f"[warning]Refusing to overwrite existing file: {target}[/]")
        return "failed"

    document = {
        "schema": SCHEMA,
        "older": {"path": str(older_path), "timestamp": older_payload.get("timestamp")},
        "newer": {"path": str(newer_path), "timestamp": newer_payload.get("timestamp")},
        "summary": summary,
        "trend": assessment_trend(older_payload, newer_payload),
        "rows": [
            {
                "section": row.section,
                "key": row.key,
                "change": row.change,
                "detail": row.detail,
            }
            for row in rows
        ],
    }
    write_private(target, json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    app.console.print(f"[success]Comparison written to {target}[/]")
    return "ok"


def find_hash_files(root: Path) -> tuple[Path, ...]:
    """Return a bounded, recursive list of mergeable hash files."""
    root = Path(root)
    if not root.is_dir():
        return ()
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if len(found) >= MAX_HASH_FILES:
            break
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() in HASH_SUFFIXES:
            found.append(path)
    return tuple(found)


def _hash_plan_table(plan: MergePlan) -> Table:
    table = Table(
        title="[bold blue]Hash merge plan[/]",
        box=box.MINIMAL,
        border_style=BORDER_STYLE,
    )
    table.add_column("BSSID", style="cyan")
    table.add_column("Records", style="green", justify="right")
    for bssid in sorted(plan.per_target):
        table.add_row(bssid, str(plan.per_target[bssid]))
    return table


def run_hash_merge(app) -> Path | None:
    """Merge captured hash files under ``HANDSHAKE_DIR`` into one private file."""
    root = Path(HANDSHAKE_DIR)
    inputs = find_hash_files(root)
    if not inputs:
        app.console.print(f"[bold red]No .22000/.16800 files found under {root}.[/]")
        return None

    plan = plan_merge(inputs)
    app.console.print(f"[info]{len(plan.inputs)} input file(s), {len(plan.records)} unique record(s).[/]")
    app.console.print(_hash_plan_table(plan))
    for warning in plan.warnings:
        app.console.print(f"[warning]{warning}[/]")

    if not plan.records:
        app.console.print("[bold red]No usable hash records to merge.[/]")
        return None

    if not Confirm.ask("Write the merged hash file?", default=False):
        return None

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = root / f"merged_{timestamp}.22000"
    if target.exists() or target.is_symlink():
        app.console.print(f"[warning]Refusing to overwrite existing file: {target}[/]")
        return None
    write_merged(target, plan.records)
    app.console.print(f"[success]Merged {len(plan.records)} record(s) into {target}[/]")
    return target
