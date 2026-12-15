"""Resolve storage consistently for live sessions and offline listings."""

import os
import re
from pathlib import Path


def is_log_session(path: Path) -> bool:
    return bool(re.fullmatch(r"[0-9]{8}_[0-9]{6}(?:_[a-f0-9]{8})?", path.name))


def session_dir(app) -> Path | None:
    path = getattr(getattr(app, "logger", None), "log_dir", None)
    return Path(path) if isinstance(path, (str, Path)) else None


def logs_root(app) -> Path:
    directory = session_dir(app)
    if directory is not None:
        return directory.parent
    from config.defaults import LOGS_ROOT

    override = getattr(app, "logs_root", None)
    return Path(override) if isinstance(override, (str, Path)) else LOGS_ROOT


def offline_logs(base: Path) -> Path:
    try:
        from config.settings import CONFIG_ENV, CONFIG_FILENAME, load_settings
    except ImportError:  # Minimal offline installation.
        return base / "logs"

    candidate = base / CONFIG_FILENAME
    path = Path(os.environ[CONFIG_ENV]) if os.environ.get(CONFIG_ENV) else candidate
    if path.is_file() or os.environ.get(CONFIG_ENV):
        return base / load_settings(path=path).logs_root
    value = os.environ.get("WIFIANGEL_LOGS_ROOT", "logs").strip()
    if not value or "\n" in value or "\r" in value:
        raise ValueError("Invalid log directory")
    return base / Path(value).expanduser()
