"""Local report index and summary reader, independent of the terminal UI."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

from app.observations import UNKNOWN, display_count
from app.privacy import log_line
from app.session_paths import offline_logs

DAY_NS = 86_400_000_000_000


@dataclass(frozen=True, slots=True)
class Entry:
    path: Path
    modified_ns: int
    size: int

    @property
    def date(self) -> str:
        try:
            return (
                datetime.fromtimestamp(self.modified_ns // 1_000_000_000, timezone.utc)
                .astimezone()
                .strftime("%Y-%m-%d %H:%M")
            )
        except (OSError, ValueError, OverflowError):
            return "—"


@dataclass(frozen=True)
class Library:
    entries: tuple[Entry, ...]
    skipped: int = 0

    def select(self, query: str = "", order: str = "newest") -> tuple[Entry, ...]:
        rows = self.entries
        if query:
            needle = query.casefold()
            check_date = all(c in "0123456789-: " for c in needle)
            rows = tuple(
                row
                for row in rows
                if needle in str(row.path).casefold() or (check_date and needle in row.date)
            )
        if order == "newest":
            return rows
        if order == "oldest":
            return rows[::-1]
        if order == "size":
            return tuple(sorted(rows, key=lambda row: -row.size))
        raise ValueError("Invalid report order")


def _visit(folder, cutoff, found):
    skipped = 0
    try:
        with os.scandir(folder) as files:
            for report in files:
                name = report.name.lower()
                if not name.endswith(".html") or "report" not in name:
                    continue
                try:
                    if not report.is_file(follow_symlinks=False):
                        continue
                    stat = report.stat(follow_symlinks=False)
                except OSError:
                    skipped += 1
                    continue
                if cutoff is None or stat.st_mtime_ns <= cutoff:
                    found.append(Entry(Path(report.path), stat.st_mtime_ns, stat.st_size))
    except OSError:
        skipped += 1
    return skipped


def read_library(base: Path = Path("."), *, older_than: int | None = None) -> Library:
    """Stat matching reports once. Opening a report is a separate user action."""
    if older_than is not None and older_than < 0:
        raise ValueError("Negative age")
    cutoff = time.time_ns() - older_than * DAY_NS if older_than is not None else None
    found = []
    skipped = 0

    try:
        logs = offline_logs(base)
    except (OSError, ValueError, RuntimeError):
        return Library((), skipped=1)
    for root in dict.fromkeys((logs, base / "auto_hack_sessions")):
        if root.is_symlink():
            continue
        try:
            with os.scandir(root) as folders:
                for folder in folders:
                    try:
                        if folder.is_dir(follow_symlinks=False):
                            skipped += _visit(Path(folder.path), cutoff, found)
                    except OSError:
                        skipped += 1
        except FileNotFoundError:
            continue
        except OSError:
            skipped += 1
    found.sort(key=lambda row: (-row.modified_ns, str(row.path)))
    return Library(tuple(found), skipped)


_LIMIT = 8 * 1024 * 1024
_HEADER_LIMIT = 64 * 1024


@dataclass(frozen=True)
class Summary:
    lines: tuple[str, ...]
    counts: tuple[int, int | None, int] | None
    source: Entry | None = None
    header_only: bool = False


class _Summary(HTMLParser):
    """Read only summary text. Old reports may have plaintext password columns."""

    def __init__(self):
        super().__init__()
        self.hidden = 0
        self.metrics_depth = 0
        self.active = None
        self.lines = []
        self.row = []
        self.metrics = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "table", "noscript"}:
            self.hidden += 1
        elif not self.hidden and tag == "div":
            if self.metrics_depth:
                self.metrics_depth += 1
                if self.metrics_depth == 2:
                    self.active = tag
                    self.row = []
            elif ("class", "metrics") in attrs:
                self.metrics_depth = 1
        elif not self.hidden and tag in {"h1", "h2", "p", "footer"}:
            self.active = tag
            self.row = []

    def handle_data(self, data):
        if self.active and not self.hidden:
            self.row.append(data)

    def handle_endtag(self, tag):
        if tag in {"script", "style", "table", "noscript"}:
            self.hidden = max(0, self.hidden - 1)
            return
        if self.hidden:
            return
        if tag == "div" and self.metrics_depth:
            self.metrics_depth -= 1
        if tag == self.active:
            text = log_line("".join(self.row)).strip()
            if text and tag == "div":
                self.metrics.append(text)
            elif text:
                self.lines.append(text[:300])
            self.active = None


# The metric labels are localized, so parse the *value* and rely on the fixed
# order the report emits: networks, observed clients, attachments.
def _counts(metrics: list[str]) -> tuple[int, int | None, int] | None:
    if len(metrics) != 3:
        return None
    values: list[int | None] = []
    for index, text in enumerate(metrics):
        # Each card is "<label> <value>"; the value is the last token.
        token = text.rsplit(None, 1)[-1] if text.strip() else ""
        if token in {UNKNOWN, "—", "-"} and index == 1:
            values.append(None)
            continue
        if not token.isdecimal() or len(token) > 15:
            return None
        values.append(int(token))
    return values[0], values[1], values[2]


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) == (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns)


def read_summary(path: Path) -> Summary:
    if path.suffix.lower() != ".html" or path.is_symlink() or not path.is_file():
        raise ValueError("Select a local HTML report.")
    with path.open("rb") as stream:
        initial = os.fstat(stream.fileno())
        size = initial.st_size
        # Standard exports put all three counts before the first table.
        header_only = size > _LIMIT
        expected = _HEADER_LIMIT if header_only else size
        data = stream.read(expected if header_only else expected + 1)
        if len(data) != expected or not _same_file(initial, os.fstat(stream.fileno())):
            raise ValueError("Report changed while reading. Retry the preview.")
    if header_only:
        data = data.partition(b"<section>")[0]
    summary = _Summary()
    try:
        summary.feed(data.decode("utf-8", errors="replace"))
        summary.close()
    except AssertionError as exc:
        # HTMLParser raises for unsupported marked sections in older Python releases.
        raise ValueError("Invalid HTML report.") from exc
    counts = _counts(summary.metrics)
    if header_only and (counts is None or summary.metrics_depth):
        raise ValueError("Above 8 MiB, the preview requires standard summary counts in the report header.")
    if not _same_file(initial, path.stat()):
        raise ValueError("Report replaced while reading. Retry the preview.")
    if not summary.lines and counts is None:
        raise ValueError("No summary available.")
    return Summary(tuple(summary.lines), counts, Entry(path, initial.st_mtime_ns, size), header_only)


def preview(path: Path, *, tr: bool = False) -> list[str]:
    summary = read_summary(path)
    lines = list(summary.lines)
    if summary.counts is not None:
        labels = (
            ("Ağlar", "Gözlenen istemciler", "Ekler")
            if tr
            else ("Networks", "Observed clients", "Attachments")
        )
        lines[2:2] = [f"{k} {display_count(v)}" for k, v in zip(labels, summary.counts, strict=True)]
    if summary.header_only:
        lines.append("Büyük rapor · yalnızca başlık özeti" if tr else "Large report · header only")
    return lines
