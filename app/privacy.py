"""Private storage and redaction shared by reports and application logs."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

_HEADER = re.compile(
    r"""(?ix)\b(?:proxy-authorization|authorization|set-cookie|cookie)\b["']?\s*[:=][^\r\n]*"""
)
_SECRET = re.compile(
    r"""(?ix)(\b(?:pass(?:word|wd|phrase)|pwd|(?:access_|refresh_)?token|secret|api[_-]?key|psk|pin|wpa[_-]passphrase)\b["']?\s*[:=])\s*"""
    r"""(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^,\s;&]+)"""
)
_BEARER = re.compile(r"(?i)\b(?:bearer|basic)\s+[^\s,;]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")


def redact_sensitive_text(value: object) -> str:
    text = _HEADER.sub(
        lambda m: re.split("[:=]", m[0], maxsplit=1)[0] + ":<redacted>", "" if value is None else str(value)
    )
    text = _SECRET.sub(r"\1<redacted>", text)
    return _BEARER.sub("<redacted>", text)


def log_line(value: object) -> str:
    return _CONTROL.sub(" ", redact_sensitive_text(value))


def private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError(f"Refusing symbolic link for private directory {path}")
    return path


def write_private(path: Path, content: str) -> None:
    """Replace a report only after writing the complete private file."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
