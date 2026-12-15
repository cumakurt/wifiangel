"""Typed, validated settings with an explicit precedence order.

Precedence, lowest to highest:

1. ``config.defaults`` module constants (code defaults)
2. an optional TOML file (``WIFIANGEL_CONFIG`` or ``./wifiangel.toml``)
3. environment variables (``WIFIANGEL_<SETTING>``)
4. explicit keyword overrides passed by the caller

Only a small, documented set of values is configurable. Everything else stays
in ``config.defaults`` so a malformed file can never change attack behavior.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Optional

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - the project targets 3.10+
    tomllib = None  # type: ignore[assignment]

from . import defaults

ENV_PREFIX = "WIFIANGEL_"
CONFIG_ENV = "WIFIANGEL_CONFIG"
CONFIG_FILENAME = "wifiangel.toml"

# Bounds keep a bad file or environment from producing an unusable session.
_LIMITS = {
    "scan_band": {"abg", "abg6", "bg", "a"},
    "theme": {"dark", "light"},
}
_TIMEOUT_BOUNDS = {
    "command_timeout_seconds": (1.0, 300.0),
    "scan_interval_seconds": (0.2, 60.0),
    "watchdog_interval_seconds": (1.0, 120.0),
}
_COUNT_BOUNDS = {
    "capture_timeout_seconds": (10, 86_400),
    "auto_hack_capture_seconds": (30, 86_400),
}
_PATH_SETTINGS = {"wordlist", "rockyou_wordlist", "logs_root", "tmp_dir", "handshake_dir", "auto_hack_dir"}


class ConfigError(ValueError):
    """Raised when a configuration source is present but invalid."""


@dataclass(frozen=True)
class Settings:
    """Resolved runtime settings."""

    scan_band: str = "abg"
    theme: str = "dark"
    dry_run: bool = False
    command_timeout_seconds: float = 15.0
    scan_interval_seconds: float = 1.05
    watchdog_interval_seconds: float = 5.0
    capture_timeout_seconds: int = defaults.HANDSHAKE_CAPTURE_TIMEOUT_SECONDS
    auto_hack_capture_seconds: int = 180
    wordlist: Path = defaults.DEFAULT_WORDLIST
    rockyou_wordlist: Path = defaults.ROCKYOU_WORDLIST
    logs_root: Path = defaults.LOGS_ROOT
    tmp_dir: Path = defaults.TMP_DIR
    handshake_dir: Path = defaults.HANDSHAKE_DIR
    auto_hack_dir: Path = defaults.AUTO_HACK_SESSIONS_DIR
    source: str = "defaults"

    def as_dict(self) -> dict[str, Any]:
        payload = {}
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            payload[name] = str(value) if isinstance(value, Path) else value
        return payload


def config_path(explicit: Optional[Path] = None, *, env: Mapping[str, str] | None = None) -> Optional[Path]:
    """Return the TOML path to load, or None when no file was requested."""
    environment = os.environ if env is None else env
    if explicit is not None:
        return Path(explicit)
    from_env = environment.get(CONFIG_ENV)
    if from_env:
        return Path(from_env)
    candidate = Path(CONFIG_FILENAME)
    return candidate if candidate.is_file() else None


def load_settings(
    *,
    path: Optional[Path] = None,
    env: Mapping[str, str] | None = None,
    overrides: Optional[Mapping[str, Any]] = None,
) -> Settings:
    """Resolve settings from defaults, file, environment and explicit overrides.

    Raises ``ConfigError`` when a source contains an unknown key or an invalid
    value, so a typo is loud instead of silently ignored.
    """
    environment = os.environ if env is None else env
    settings = Settings()
    sources = ["defaults"]

    resolved_path = config_path(path, env=environment)
    if resolved_path is not None:
        file_values = read_config_file(resolved_path)
        settings = _apply(settings, file_values, source=f"file:{resolved_path}")
        sources.append(f"file:{resolved_path}")

    env_values = values_from_env(environment)
    if env_values:
        settings = _apply(settings, env_values, source="environment")
        sources.append("environment")

    if overrides:
        settings = _apply(settings, dict(overrides), source="overrides")
        sources.append("overrides")

    return replace(settings, source="+".join(sources))


def read_document(path: Path) -> dict[str, Any]:
    """Parse a whole TOML file (settings plus any operator sections)."""
    target = Path(path)
    if not target.is_file():
        raise ConfigError(f"Configuration file not found: {target}")
    if target.is_symlink():
        raise ConfigError(f"Refusing symbolic link for configuration file: {target}")
    try:
        text = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"Could not read {target}: {exc}") from exc
    return _parse_toml(text, source=str(target))


def read_config_file(path: Path) -> dict[str, Any]:
    """Parse a TOML settings file; a missing file is an error here."""
    raw = read_document(path)
    table = raw.get("wifiangel", {})
    if not isinstance(table, dict):
        raise ConfigError(f"[wifiangel] in {path} must be a table")
    return _flatten(table)


def _parse_toml(text: str, *, source: str) -> dict[str, Any]:
    """Parse TOML with ``tomllib`` when present, else the supported subset.

    Python 3.10 has no ``tomllib``. The fallback accepts exactly the shape this
    project documents: ``[section]`` headers, ``key = value`` with a quoted
    string, integer, float or boolean, plus ``#`` comments. Anything else is a
    loud error instead of a quietly different interpretation.
    """
    if tomllib is not None:
        try:
            return tomllib.loads(text)
        except Exception as exc:  # TOMLDecodeError, without importing it eagerly
            raise ConfigError(f"Invalid TOML in {source}: {exc}") from exc
    return _parse_toml_subset(text, source=source)


def _parse_toml_subset(text: str, *, source: str) -> dict[str, Any]:
    root: dict[str, Any] = {}
    table = root
    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[[") and line.endswith("]]"):
            name = line[2:-2].strip()
            if not name:
                raise ConfigError(f"Invalid array table header on line {number} of {source}")
            parent = root
            parts = [part.strip() for part in name.split(".")]
            for part in parts[:-1]:
                nested = parent.setdefault(part, {})
                if not isinstance(nested, dict):
                    raise ConfigError(
                        f"Table {name} conflicts with a value on line {number} of {source}"
                    )
                parent = nested
            bucket = parent.setdefault(parts[-1], [])
            if not isinstance(bucket, list):
                raise ConfigError(
                    f"Array table {name} conflicts with a non-list value on line {number} of {source}"
                )
            entry: dict[str, Any] = {}
            bucket.append(entry)
            table = entry
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            if not name or any(part.strip() == "" for part in name.split(".")):
                raise ConfigError(f"Invalid table header on line {number} of {source}")
            table = root
            for part in name.split("."):
                key = part.strip()
                nested = table.setdefault(key, {})
                if not isinstance(nested, dict):
                    raise ConfigError(f"Table {name} conflicts with a value on line {number} of {source}")
                table = nested
            continue
        key, separator, value = line.partition("=")
        if not separator:
            raise ConfigError(f"Expected key = value on line {number} of {source}")
        table[key.strip()] = _parse_scalar(value.strip(), number=number, source=source)
    return root


def _parse_scalar(value: str, *, number: int, source: str) -> Any:
    if value.startswith("["):
        return _parse_array(value, number=number, source=source)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        raise ConfigError(
            f"Unsupported value on line {number} of {source}: {value!r} "
            "(use a quoted string, integer, float or boolean)"
        ) from None


def _parse_array(value: str, *, number: int, source: str) -> list[Any]:
    """Parse a one-line array of strings/numbers (no nesting, no trailing commas)."""
    if not value.endswith("]"):
        raise ConfigError(f"Unterminated array on line {number} of {source}")
    body = value[1:-1].strip()
    if not body:
        return []
    items: list[Any] = []
    current: list[str] = []
    quote = ""
    for char in body:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
            continue
        if char == ",":
            items.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if quote:
        raise ConfigError(f"Unterminated string on line {number} of {source}")
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return [_parse_scalar(item, number=number, source=source) for item in items if item != ""]


def values_from_env(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Map ``WIFIANGEL_<SETTING>`` variables to setting names."""
    environment = os.environ if env is None else env
    known = set(Settings.__dataclass_fields__)
    values: dict[str, Any] = {}
    for name in sorted(known):
        variable = f"{ENV_PREFIX}{name.upper()}"
        if variable in environment:
            values[name] = environment[variable]
    return values


def _flatten(table: Mapping[str, Any]) -> dict[str, Any]:
    """Collapse nested tables to their leaf keys.

    Section names are purely organizational (``[wifiangel.paths]``), so
    ``wordlist`` inside it means the same setting as at the top level. A leaf
    that appears twice is an error rather than a silent last-wins.
    """
    flat: dict[str, Any] = {}
    for key, value in table.items():
        if isinstance(value, dict):
            nested = _flatten(value)
            overlap = sorted(set(nested) & set(flat))
            if overlap:
                raise ConfigError(f"Duplicate setting(s) across sections: {', '.join(overlap)}")
            flat.update(nested)
            continue
        flat[str(key)] = value
    return flat


def _apply(settings: Settings, values: Mapping[str, Any], *, source: str) -> Settings:
    known = set(Settings.__dataclass_fields__) - {"source"}
    unknown = sorted(set(values) - known)
    if unknown:
        raise ConfigError(f"Unknown setting(s) in {source}: {', '.join(unknown)}")
    changes: dict[str, Any] = {}
    for name, raw in values.items():
        try:
            changes[name] = _coerce(name, raw)
        except ConfigError as exc:
            raise ConfigError(f"{source}: {exc}") from None
    return replace(settings, **changes)


def _coerce(name: str, raw: Any) -> Any:
    # Settings are scalars; an array here means the key was used for something
    # else (operator commands live in [[commands]]).
    if isinstance(raw, (list, tuple, dict)):
        raise ConfigError(f"{name} expects a single value, not a list or table")
    if name in _PATH_SETTINGS:
        text = str(raw).strip()
        if not text:
            raise ConfigError(f"{name} must not be empty")
        if "\n" in text or "\r" in text:
            raise ConfigError(f"{name} must not contain line breaks")
        return Path(text).expanduser()
    if name in _LIMITS:
        text = str(raw).strip().lower()
        if text not in _LIMITS[name]:
            allowed = ", ".join(sorted(_LIMITS[name]))
            raise ConfigError(f"{name} must be one of: {allowed}")
        return text
    if name == "dry_run":
        return _as_bool(raw)
    if name in _TIMEOUT_BOUNDS:
        return _as_float(name, raw, _TIMEOUT_BOUNDS[name])
    if name in _COUNT_BOUNDS:
        return _as_int(name, raw, _COUNT_BOUNDS[name])
    raise ConfigError(f"{name} is not configurable")


def _as_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Expected a boolean, got {raw!r}")


def _as_float(name: str, raw: Any, bounds: tuple[float, float]) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a number") from None
    low, high = bounds
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value


def _as_int(name: str, raw: Any, bounds: tuple[int, int]) -> int:
    try:
        value = int(float(raw))
    except (TypeError, ValueError):
        raise ConfigError(f"{name} must be a number") from None
    low, high = bounds
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value
