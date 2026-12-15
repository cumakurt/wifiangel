"""Self-contained, private HTML summaries. Never embed raw process output."""

from __future__ import annotations

from datetime import datetime
import os
from tempfile import TemporaryDirectory
from uuid import uuid4
from html import escape
from pathlib import Path

from app.defense import defense_for_module
from app.i18n import normalize_report_language, report_text
from app.observations import client_count, display_count, observation_rows
from app.privacy import log_line, write_private
from wifi.evidence import EvidenceManifest, manifest_digest
from wifi.playbook import recommend_assessment
from wifi.timeline import build_timeline

REPORT_CSS = """
:root{color-scheme:light dark;--bg:#f2f6fa;--paper:#fff;--ink:#14263b;--muted:#475b70;--edge:#d8e2ec;--accent:#00685c}
@media(prefers-color-scheme:dark){:root{--bg:#0b1420;--paper:#122234;--ink:#edf5ff;--muted:#b1c3d8;--edge:#2c435b;--accent:#5ce0ca}}
*{box-sizing:border-box}body{margin:auto;padding:clamp(14px,4vw,48px);max-width:1240px;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
header{border-top:5px solid var(--accent)}h1{font-size:clamp(24px,4vw,38px);letter-spacing:-.035em;margin:.55em 0 .15em}
h2{font-size:1.08rem;margin:0 0 1em}p,footer,small{color:var(--muted)}
section,.summary-box,.recommendations{padding:1.1rem;background:var(--paper);border:1px solid var(--edge);border-radius:12px;margin:1rem 0;overflow:auto}
table{border-collapse:collapse;width:100%;font-size:.9rem;font-variant-numeric:tabular-nums}
th,td{padding:.65rem .75rem;text-align:left;border-bottom:1px solid var(--edge);overflow-wrap:anywhere;vertical-align:top}
th,.success,strong{color:var(--accent)}th{white-space:nowrap}tr:hover{background:var(--bg)}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:.7rem}
.metrics div{background:var(--paper);border:1px solid var(--edge);border-radius:10px;padding:1rem}
.metrics strong{display:block;font-size:1.7rem}input{border:1px solid var(--edge);border-radius:8px;background:var(--paper);color:var(--ink);padding:.65rem;width:min(100%,30rem)}
[hidden]{display:none!important}
.toolbar{display:flex;gap:.7rem;align-items:center;flex-wrap:wrap;margin-top:1.4rem}
.toolbar label{flex:auto;display:flex;align-items:center;gap:.7rem}
.toolbar input{flex:auto;min-width:8rem;width:0;font:inherit}
button{padding:.65rem 1rem;background:var(--accent);color:var(--paper);border:none;border-radius:8px;font:inherit;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
output{color:var(--muted);font-variant-numeric:tabular-nums}
.scroll{overflow:auto}section h2{margin-bottom:.65rem}
tbody tr:nth-child(even){background:var(--bg)}
tbody tr:hover{outline:1px solid var(--accent);outline-offset:-1px}
@media screen and (max-width:700px){
  th,td{min-width:6rem;padding:.55rem}
  .toolbar label{flex-basis:100%}
  section{padding:.8rem}
}
@media print{
  :root{color-scheme:light;--bg:white;--paper:white;--ink:black;--muted:#333;--accent:#111;--edge:#bbb}
  body{padding:0}section,.scroll{overflow:visible}
  td,th{font-size:9pt;padding:3pt;white-space:normal}
  tr,.metrics{break-inside:avoid}h2{break-after:avoid}
  .toolbar label,button{display:none}
}
"""

REPORT_FILTER = """
const field = document.getElementById('filter');
const clear = document.getElementById('reset');
const statusLine = document.getElementById('count');
const rows = Array.from(document.querySelectorAll('tbody tr'), row => ({
  row, text: Array.from(row.cells, cell => cell.textContent).join(' ').toLowerCase()
}));
function update() {
  const q = field.value.trim().toLowerCase();
  let shown = 0;
  for (const {row, text} of rows) {
    const match = text.includes(q);
    if (match) shown++;
    if (row.hidden === match) row.hidden = !match;
  }
  statusLine.textContent = shown ? shown + ' of ' + rows.length + ' rows' : 'No matching rows';
  clear.disabled = !field.value;
}
if (rows.length) {
  document.getElementById('toolbar').hidden = false;
  field.addEventListener('input', update);
  clear.addEventListener('click', () => {
    field.value = '';
    update();
    field.focus();
  });
  update();
}
"""


def _tail(path: Path, max_lines=500, max_bytes=256 * 1024):
    try:
        with path.open("rb") as stream:
            start = max(0, stream.seek(0, 2) - max_bytes)
            stream.seek(max(0, start - 1))
            data = stream.read(max_bytes + 1)
    except FileNotFoundError:
        return [], False
    if start:
        data = data.partition(b"\n")[2]
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[-max_lines:], bool(start or len(lines) > max_lines)


def _row(values, tag="td"):
    cell = 'th scope="col"' if tag == "th" else tag
    return "<tr>" + "".join(f"<{cell}>{escape(log_line(str(v)))}</{tag}>" for v in values) + "</tr>"


def _section(title, headers, rows, note="", *, language="en"):
    title = report_text(title, language=language)
    headers = tuple(report_text(header, language=language) for header in headers)
    body = "".join(_row(row) for row in rows)
    if not body and not note:
        return ""
    table = ""
    if body:
        table = (
            f'<div class="scroll" tabindex="0" role="region" aria-label="{escape(title)}">'
            f"<table><thead>{_row(headers, 'th')}</thead><tbody>{body}</tbody></table></div>"
        )
    return f"<section><h2>{escape(title)}</h2>{note}{table}</section>"


def _fields(line):
    parts = line.split("\t", 2) if "\t" in line else line.split(" - ", 2)
    return parts if len(parts) == 3 else ("", "", line)


def _mapping(value):
    if isinstance(value, dict):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:
            return {}
        return dict(data) if isinstance(data, dict) else {}
    return {}


def _evidence_view(evidence):
    if evidence is None:
        return None
    data = _mapping(evidence)
    if not data and not isinstance(evidence, EvidenceManifest):
        return None
    raw_entries = data.get("entries")
    entries = []
    if isinstance(raw_entries, list):
        for item in raw_entries:
            entry = _mapping(item)
            if entry:
                entries.append(entry)
    entries.sort(key=lambda item: str(item.get("relpath", "")))
    digest = str(data.get("digest") or "")
    if not digest and isinstance(evidence, EvidenceManifest):
        digest = manifest_digest(evidence)
    return {
        "created": str(data.get("created") or ""),
        "entries": entries,
        "digest": digest,
    }


def _scope_section(scope, language="en"):
    data = _mapping(scope)
    if not data:
        return ""
    summary = getattr(scope, "summary_line", None)
    note = f"<p>{escape(summary())}</p>" if callable(summary) else ""
    targets = data.get("targets")
    target_text = ", ".join(str(item) for item in targets) if isinstance(targets, (list, tuple)) else ""
    limit = data.get("time_limit_minutes")
    rows = (
        (report_text("Operator", language=language), data.get("operator") or ""),
        (report_text("Authorization", language=language), data.get("authorization_note") or ""),
        (report_text("Targets", language=language), target_text),
        (report_text("Interface", language=language), data.get("interface") or ""),
        (report_text("Started", language=language), data.get("started") or ""),
        (
            report_text("Time limit", language=language),
            report_text("{minutes} min", language=language, minutes=limit)
            if limit
            else report_text("No limit", language=language),
        ),
        (
            report_text("Mode", language=language),
            report_text("Dry run", language=language)
            if data.get("dry_run")
            else report_text("Live", language=language),
        ),
    )
    return _section("Session scope", ("Field", "Value"), rows, note, language=language)


def _evidence_section(evidence, language="en"):
    view = _evidence_view(evidence)
    if view is None:
        return ""
    rows = (
        (
            entry.get("relpath", ""),
            entry.get("size", ""),
            str(entry.get("sha256", ""))[:12],
        )
        for entry in view["entries"]
    )
    digest = escape(view["digest"] or "-")
    note = (
        "<p>"
        + report_text(
            "Manifest digest: {digest} · Verification was not run in this HTML export; "
            "use the session browser to re-hash the files.",
            language=language,
            digest=digest,
        )
        + "</p>"
    )
    return _section("Capture evidence", ("File", "Size", "SHA-256"), rows, note, language=language)


def _notes_section(notes, language="en"):
    """Operator notes, one row per annotated target (private reports only)."""
    rows = []
    for item in notes or ():
        data = item if isinstance(item, dict) else _mapping(item)
        if not data:
            continue
        rows.append(
            (
                data.get("ssid") or "-",
                data.get("bssid") or "-",
                data.get("text") or "",
                data.get("created") or "",
            )
        )
    if not rows:
        return ""
    return _section(
        "Target notes", ("Network", "BSSID", "Note", "Created"), rows, language=language
    )


def _results_section(results, language="en"):
    rows = []
    for item in results or ():
        if isinstance(item, dict):
            data = item
        elif isinstance(item, (tuple, list)) and len(item) == 4:
            data = dict(zip(("module", "target", "status", "detail"), item, strict=False))
        else:
            data = _mapping(item)
        if data:
            rows.append(tuple(data.get(key, "") for key in ("module", "target", "status", "detail")))
    if not rows:
        return ""
    return _section(
        "Assessment results", ("Module", "Target", "Status", "Detail"), rows, language=language
    )


def _publish_export(path: Path, content: str) -> Path:
    """Publish a complete file without replacing an earlier export, even across processes."""
    with TemporaryDirectory(dir=path.parent, prefix=".export-") as folder:
        staged = Path(folder) / "complete"
        write_private(staged, content)
        candidate = path
        for _ in range(8):
            try:
                candidate.hardlink_to(staged)
                return candidate
            except FileExistsError:
                name = path.stem.removesuffix("_masked")
                suffix = "_masked" if path.stem.endswith("_masked") else ""
                candidate = path.with_name(f"{name}_{uuid4().hex[:12]}{suffix}.html")
            except OSError:
                # Some filesystems (FAT/exFAT, several network mounts) cannot
                # create hard links; fall back to an exclusive write so the
                # export still works without overwriting an earlier one.
                try:
                    fd = os.open(
                        candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                    )
                except FileExistsError:
                    name = path.stem.removesuffix("_masked")
                    suffix = "_masked" if path.stem.endswith("_masked") else ""
                    candidate = path.with_name(f"{name}_{uuid4().hex[:12]}{suffix}.html")
                    continue
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(content)
                return candidate
        raise FileExistsError("Could not allocate a unique report name.")


def _observation_table_rows(networks, masked):
    rows = []
    known_clients = set()
    incomplete = 0
    for index, (address, network) in enumerate(observation_rows(networks), 1):
        clients = network.get("clients")
        if clients is None:
            incomplete += 1
        else:
            known_clients.update(clients)
        seen = client_count(network)
        packets = display_count(network.get("data_packets"))
        if masked:
            rows.append((f"Network {index}", seen, packets))
        else:
            advice = recommend_assessment(network)
            rows.append(
                (
                    network.get("ssid") or "Unnamed",
                    address,
                    advice.akm_label,
                    network.get("cipher") or "Unknown",
                    seen,
                    packets,
                    advice.menu_label,
                    defense_for_module(advice.module_id).detection,
                )
            )
    return rows, known_clients, incomplete


def generate_security_report(
    log_dir: Path,
    timestamp: str,
    networks=None,
    lab_sessions=None,
    *,
    masked=True,
    scope=None,
    evidence=None,
    rogue_findings=None,
    results=None,
    notes=None,
    language: str | None = None,
) -> Path:
    language = normalize_report_language(language)
    networks = networks or {}
    sessions = lab_sessions or []
    if not timestamp or Path(timestamp).name != timestamp:
        raise ValueError("Invalid report identifier")
    path = log_dir / f"report_{timestamp}{'_masked' if masked else ''}.html"
    sections = []
    rows, known_clients, incomplete = _observation_table_rows(networks, masked)
    headers = (
        ("Network", "Observed clients", "Network packets")
        if masked
        else (
            "Network",
            "BSSID",
            "AKM",
            "Security",
            "Observed clients",
            "Network packets",
            "Module",
            "Defender guidance",
        )
    )
    sections.append(
        _section(
            "Network summary" if masked else "Assessment playbook",
            headers,
            rows,
            language=language,
        )
    )
    if masked:
        sections.append(
            _section(
                "Lab sessions",
                ("Entry",),
                [(f"Session {i}",) for i in range(1, len(sessions) + 1)],
                language=language,
            )
        )
        sections.append(
            _section(
                "Capture evidence",
                (),
                (),
                "<p>"
                + report_text(
                    "Evidence hashes are only included in a private export.", language=language
                )
                + "</p>",
                language=language,
            )
        )
    else:
        sections.append(_scope_section(scope, language=language))
        sections.append(_evidence_section(evidence, language=language))
        if rogue_findings:
            rogue_rows = []
            for finding in rogue_findings:
                data = _mapping(finding)
                if data:
                    rogue_rows.append(
                        tuple(
                            data.get(key, "")
                            for key in ("severity", "kind", "ssid", "bssid", "channel", "detail")
                        )
                    )
            sections.append(
                _section(
                    "Rogue AP findings",
                    ("Severity", "Kind", "SSID", "BSSID", "Channel", "Detail"),
                    rogue_rows,
                    language=language,
                )
            )
        sections.append(_results_section(results, language=language))
        sections.append(_notes_section(notes, language=language))
        sections.append(
            _section(
                "Lab sessions",
                ("Kind", "Label", "Status", "Detail"),
                ((s.get(k, "") for k in ("kind", "label", "status", "detail")) for s in sessions),
                language=language,
            )
        )
        for name, title, label in (
            ("main", "System events", "Level"),
            ("networks", "Network activity", "Network"),
            ("clients", "Client connections", "Client"),
            ("attacks", "Assessment events", "Event"),
        ):
            lines, limited = _tail(log_dir / f"{name}.log")
            note = (
                "<p>"
                + report_text(
                    "Partial history · {count} latest complete rows shown "
                    "(500 rows or 256 KiB maximum).",
                    language=language,
                    count=len(lines),
                )
                + "</p>"
                if limited
                else ""
            )
            sections.append(
                _section(title, ("Time", label, "Message"), map(_fields, lines), note, language=language)
            )
        events = build_timeline(log_dir=log_dir, sessions=sessions, manifest=evidence, limit=200)
        timeline_rows = (
            (event.at.isoformat(timespec="seconds"), event.source, event.kind, event.text)
            for event in events
        )
        timeline_note = (
            ""
            if events
            else "<p>" + report_text("No timestamped events were readable.", language=language) + "</p>"
        )
        sections.append(
            _section(
                "Timeline",
                ("Time", "Source", "Kind", "Text"),
                timeline_rows,
                timeline_note,
                language=language,
            )
        )
    metrics = (
        (report_text("Networks", language=language), len(rows)),
        (
            report_text("Observed clients", language=language),
            display_count(None if incomplete else len(known_clients)),
        ),
        (report_text("Attachments", language=language), len(sessions)),
    )
    note = ""
    if incomplete:
        note = (
            "<p>"
            + report_text(
                "Client counts unavailable for {count} network(s). "
                "Distinct clients in complete records only: {clients}.",
                language=language,
                count=incomplete,
                clients=len(known_clients),
            )
            + "</p>"
        )
    cards = "".join(f"<div>{name} <strong>{n}</strong></div>" for name, n in metrics)
    mode = report_text(
        "Masked summary · names, identifiers and logs omitted"
        if masked
        else "Private · contains local identifiers",
        language=language,
    )
    body = "".join(sections) or (
        "<section>" + report_text("No session data available.", language=language) + "</section>"
    )
    title = report_text("WiFiAngel · Session report", language=language)
    content = f"""<!doctype html><html lang="{language}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><style>{REPORT_CSS}</style></head>
<body><header><h1>{escape(title)}</h1><p>{datetime.now().astimezone().isoformat(timespec="seconds")} · {mode}</p></header>
<div class="metrics">{cards}</div>{note}
<div id="toolbar" class="toolbar" hidden>
<label>{report_text("Filter rows", language=language)} <input type="search" id="filter" placeholder="{report_text("Search this report", language=language)}"></label>
<button type="button" id="reset">{report_text("Reset", language=language)}</button>
<output id="count" for="filter" aria-live="polite"></output></div>
{body}<footer>{report_text("Counts reflect saved observations. A dash means missing or invalid data. Devices may have disconnected.", language=language)}</footer>
<script>{REPORT_FILTER}</script></body></html>"""
    return _publish_export(path, content)
