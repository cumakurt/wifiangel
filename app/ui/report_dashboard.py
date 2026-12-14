"""Keyboard-driven browser for saved reports, with no device or network dependencies."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from app.observations import UNKNOWN, display_count
from app.privacy import log_line
from app.report_library import Entry, Library, Summary, read_library, read_summary
from app.ui.theme import BORDER_STYLE, TUI_THEME


def format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    for unit, scale in (("KiB", 1024), ("MiB", 1024**2), ("GiB", 1024**3)):
        if size < 1024 * scale:
            return f"{size / scale:.1f} {unit}"
    return f"{size / 1024**4:.1f} TiB"


@dataclass
class Browser:
    library: Library
    query: str = ""
    order: str = "newest"
    older_than: int | None = None
    offset: int = field(default=0, init=False)
    page_size: int = field(default=1, init=False)
    rows: tuple[Entry, ...] = field(init=False)
    total: int = field(init=False)

    def __post_init__(self) -> None:
        self.update()

    def update(self) -> None:
        self.rows = self.library.select(self.query, self.order)
        self.total = sum(row.size for row in self.rows)
        self.offset = 0

    def page(self, size: int) -> tuple[Entry, ...]:
        self.page_size = max(1, size)
        self.offset = self.offset // self.page_size * self.page_size
        return self.rows[self.offset : self.offset + self.page_size]

    def move(self, direction: int) -> bool:
        step = direction * self.page_size
        if 0 <= self.offset + step < len(self.rows):
            self.offset += step
            return True
        return False


class Dashboard:
    def __init__(self, console: Console, browser: Browser, tr: bool):
        self.console = console
        self.browser = browser
        self.tr = tr

    def msg(self, turkish: str, english: str) -> str:
        return turkish if self.tr else english

    def heading(self, title: str, detail: str) -> None:
        caption = Text.assemble(("WiFiAngel", "brand"), "  /  ", (title, "title"))
        self.console.print(caption, no_wrap=True, overflow="ellipsis")
        self.console.print(Text(detail, style="meta"), no_wrap=True, overflow="ellipsis")

    def _row_label(self, item: Entry, dense: bool) -> str:
        label = item.path.stem.removeprefix("report_")
        masked = label.endswith("_masked")
        label = label.removesuffix("_masked")
        if label in {"auto_hack_report", "report"}:
            label = item.path.parent.name
        prefix = self.msg("Özet · ", "Summary · ") if masked else ""
        available = self.console.width - (22 if dense else 48)
        if masked and (dense or len(label) + len(prefix) > available):
            prefix = "Σ "
        room = max(6, available - len(prefix))
        if len(label) > room:
            label = "…" + label[-(room - 1) :]
        label = prefix + label
        return label

    def draw(self, message="") -> None:
        console = self.console
        b = self.browser
        width = console.width
        dense = width < 64
        size = max(1, console.height - 12 - int(dense) - int(bool(b.library.skipped)))
        page = b.page(size)
        order = {
            "newest": self.msg("En yeni", "Newest"),
            "oldest": self.msg("En eski", "Oldest"),
            "size": self.msg("Boyut", "Size"),
        }[b.order]
        total = len(b.rows)
        start = b.offset + 1 if total else 0
        self.heading(
            self.msg("Raporlar", "Reports"),
            f"{start}–{b.offset + len(page)} / {total}  ·  {format_size(b.total)}  ·  {order}",
        )
        table = Table(
            box=box.SIMPLE_HEAD, expand=True, header_style="heading", padding=(0, 0 if dense else 1)
        )
        table.add_column("#", style="menu.key", width=max(2, len(str(total))), justify="right")
        table.add_column(self.msg("Tarih", "Date"), width=11 if dense else 16, no_wrap=True)
        table.add_column(self.msg("Rapor", "Report"), ratio=1, no_wrap=True)
        if not dense:
            table.add_column(self.msg("Boyut", "Size"), width=10, justify="right")
        for index, item in enumerate(page, start):
            label = self._row_label(item, dense)
            date = item.date[5:] if dense and len(item.date) == 16 else item.date
            row = [str(index), date, Text(log_line(label))]
            if not dense:
                row.append(format_size(item.size))
            table.add_row(*row)
        title = Text(self.msg("Çevrimdışı", "Offline"), style="heading")
        if b.older_than is not None:
            title.append(f" · ≥{b.older_than}" + self.msg(" gün", " days"))
        if b.query:
            title.append("  /  " + log_line(b.query))
        title.truncate(max(8, width - 8))
        if b.query or b.older_than is not None:
            empty = self.msg("Eşleşme yok. x ile sıfırla.", "No match. Press x to reset.")
        else:
            empty = self.msg("Kayıtlı rapor yok.", "No saved reports.")
        console.print(
            Panel(
                table if page else Text(empty),
                title=title,
                title_align="left",
                padding=(0, 1),
                border_style=BORDER_STYLE,
            )
        )
        if b.library.skipped:
            console.print(self.msg("Okunamayan kayıt", "Skipped entries"), b.library.skipped, style="warning")
        if message:
            console.print(Text(message, style="warning"), no_wrap=True, overflow="ellipsis")
        if not console.is_terminal:
            return
        console.print(
            self.msg("# aç   n/p sayfa   / ara   s sırala", "# open   n/p page   / find   s sort"),
            style="heading",
        )
        console.print(
            self.msg("c kıyasla  r yenile  x sıfırla  0 çık", "c compare  r refresh  x reset  0 exit")
            if width >= 40
            else self.msg("c kıyas  r yenile  x sıfırla  0 çık", "c diff  r load  x reset  0 exit")
        )

    def metrics(self, current: Summary, previous: Summary | None = None) -> None:
        if current.counts is None or (previous and previous.counts is None):
            self.console.print(
                self.msg("Bu raporda sayısal özet yok.", "Summary counts unavailable."), style="warning"
            )
            return
        labels = ("Ağlar", "İstemciler", "Ekler") if self.tr else ("Networks", "Clients", "Attachments")
        headers = [self.msg("Ölçüt", "Metric"), self.msg("Adet", "Count")]
        if previous:
            headers = [headers[0], "A", "B", "Δ"]
        table = Table(box=box.SIMPLE_HEAD, header_style="heading", expand=True, padding=(0, 0))
        for idx, header in enumerate(headers):
            table.add_column(header, justify="right" if idx else "left")
        for idx, label in enumerate(labels):
            value = current.counts[idx]
            if previous:
                base = previous.counts[idx]
                delta = UNKNOWN if value is None or base is None else f"{value - base:+d}"
                table.add_row(label, display_count(base), display_count(value), delta)
            else:
                table.add_row(label, display_count(value))
        self.console.print(table)

    def inspect(self, cmd: str) -> str:
        rows = self.browser.rows
        try:
            if cmd == "c":
                choices = self.console.input(self.msg("İki numara (A B) › ", "Two numbers (A B) › ")).split()
                items = [_pick(rows, key) for key in choices]
                if len(items) != 2 or None in items or items[0] == items[1]:
                    return self.msg("İki farklı satır seçin.", "Select two different rows.")
                self.compare(*items)
            elif entry := _pick(rows, cmd):
                self.open(entry)
            else:
                return self.msg("Geçersiz seçim.", "Invalid selection.")
        except (OSError, ValueError):
            return self.msg("Rapor okunamadı. Listeyi yenileyin.", "Cannot read report. Refresh the list.")
        self.console.input(self.msg("Enter ile dön › ", "Enter to return › "))
        return ""

    def open(self, entry: Entry) -> None:
        summary = read_summary(entry.path)
        source = summary.source or entry
        self.heading(self.msg("Rapor özeti", "Summary"), f"{source.date}  ·  {format_size(source.size)}")
        self._notice(entry, summary)
        self.console.print(Text(log_line(entry.path)))
        if summary.counts:
            self.metrics(summary)
        for line in summary.lines:
            self.console.print(Text(line))

    def _notice(self, entry: Entry, summary: Summary) -> None:
        if summary.source and entry != summary.source:
            self.console.print(
                self.msg(
                    "Dosya değişti. Güncel sürüm gösteriliyor. Listeyi r ile yenileyin.",
                    "File changed. Showing latest version. Press r to refresh the list.",
                ),
                style="warning",
            )
        if summary.header_only:
            self.console.print(
                self.msg("Büyük rapor · yalnızca başlık özeti", "Large report · header only"), style="meta"
            )

    def compare(self, first: Entry, second: Entry) -> None:
        previous, current = read_summary(first.path), read_summary(second.path)
        self.heading(self.msg("Karşılaştırma", "Compare"), self.msg("Fark (B − A)", "Change (B − A)"))
        self.console.print(Text("A  " + log_line(first.path)))
        self._notice(first, previous)
        self.console.print(Text("B  " + log_line(second.path)))
        self._notice(second, current)
        self.metrics(current, previous)


def _pick(rows: tuple[Entry, ...], raw: str) -> Entry | None:
    if raw.isdecimal() and len(raw) <= 9 and 1 <= int(raw) <= len(rows):
        return rows[int(raw) - 1]
    return None


def run_dashboard(
    *,
    tr: bool = False,
    query: str = "",
    order: str = "newest",
    older_than: int | None = None,
    console: Console | None = None,
    base: Path = Path("."),
) -> int:
    console = console or Console(theme=TUI_THEME, highlight=False)
    browser = None
    try:
        browser = Browser(read_library(base, older_than=older_than), query, order, older_than)
        ui = Dashboard(console, browser, tr)
        message = ""
        while True:
            ui.draw(message)
            if not console.is_terminal:
                return int(bool(browser.library.skipped))
            cmd = console.input("[menu.key]› [/]").strip().lower()
            message = ""
            if cmd in {"0", "q"}:
                return int(bool(browser.library.skipped))
            if cmd == "/":
                browser.query = console.input(ui.msg("Ara › ", "Find › ")).strip()
                browser.update()
            elif cmd in {"r", "x"}:
                if cmd == "x":
                    browser.query = ""
                    browser.older_than = None
                browser.library = read_library(base, older_than=browser.older_than)
                browser.update()
            elif cmd == "s":
                browser.order = {"newest": "oldest", "oldest": "size", "size": "newest"}[browser.order]
                browser.update()
            elif cmd in {"n", "p"}:
                if not browser.move(1 if cmd == "n" else -1):
                    message = ui.msg("Sayfa yok.", "No such page.")
            else:
                message = ui.inspect(cmd)
    except (EOFError, KeyboardInterrupt):
        console.print()
        return int(bool(browser and browser.library.skipped))


def run_home(*, tr: bool, base: Path, check: Callable[[bool], int], console: Console | None = None) -> int:
    """Offline entry point. A pipe receives one screen, never an input prompt."""
    console = console or Console(theme=TUI_THEME, highlight=False)
    if not console.is_terminal:
        return run_dashboard(tr=tr, base=base, console=console)
    status = 0
    try:
        while True:
            library = read_library(base)
            ui = Dashboard(console, Browser(library), tr)
            msg = ui.msg
            status = int(bool(library.skipped))
            items = (
                ("1", msg("Raporlar ve karşılaştırma", "Reports and comparison")),
                ("2", msg("Son raporun özeti", "Latest report summary")),
                ("3", msg("Ortamı denetle", "Check environment")),
                ("4", msg("Dil · English", "Language · Türkçe")),
                ("0", msg("Çıkış", "Exit")),
            )
            count = len(library.entries)
            content = Text.assemble(
                (msg("Çevrimdışı", "Offline"), "heading"),
                "  ·  ",
                f"{count} " + msg("rapor", "reports"),
                "  ·  ",
                format_size(ui.browser.total),
            )
            if library.skipped:
                content.append(
                    "\n" + msg("Okunamayan kayıt", "Skipped entries") + f" {library.skipped}", "warning"
                )
            content.append("\n")
            for key, label in items:
                content.append(f"\n {key}   ", "menu.key")
                content.append(label)
            console.print(
                Panel(
                    content,
                    title="[brand]WiFiAngel[/]",
                    title_align="left",
                    subtitle=msg("Ana menü", "Main menu"),
                    border_style=BORDER_STYLE,
                    width=min(68, console.width),
                )
            )
            cmd = console.input("[menu.key]› [/]").strip().lower()
            if cmd in {"0", "q"}:
                return status
            if cmd == "1":
                run_dashboard(tr=tr, base=base, console=console)
            elif cmd == "2":
                if not count:
                    console.print(msg("Kayıtlı rapor yok.", "No saved reports."), style="warning")
                elif warning := ui.inspect("1"):
                    console.print(warning, style="warning")
            elif cmd == "3":
                result = check(tr)
                console.print(
                    msg("Denetim başarısız.", "Check failed.")
                    if result
                    else msg("Ortam hazır.", "Environment ready."),
                    style="error" if result else "success",
                )
                console.input(msg("Enter ile dön › ", "Enter to return › "))
            elif cmd == "4":
                tr = not tr
            else:
                console.print(msg("Geçersiz seçim.", "Invalid selection."), style="warning")
    except (KeyboardInterrupt, EOFError):
        console.print()
        return status
