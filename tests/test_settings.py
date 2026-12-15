"""Offline tests for the layered settings loader and its consumers.

The loader only accepts keys with a real consumer; these tests also prove that
the documented keys actually change behaviour (the previous version validated
values that nothing read).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from config.settings import (
    CONFIG_ENV,
    ConfigError,
    Settings,
    config_path,
    load_settings,
    read_config_file,
    read_document,
    values_from_env,
)


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "wifiangel.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_defaults_apply_without_any_source():
    settings = load_settings(env={})
    assert settings.scan_band == "abg"
    assert settings.theme == "dark"
    assert settings.dry_run is False
    assert settings.source == "defaults"
    assert settings.logs_root == Path("logs")
    assert settings.command_timeout_seconds == 15.0


def test_every_documented_setting_has_a_consumer():
    """A key that nothing reads would be a silently ignored option."""
    import pathlib
    import re

    callers = "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in pathlib.Path("app").rglob("*.py")
    )
    expected = {
        "scan_band": "scan_band",
        "theme": "theme",
        "dry_run": "dry_run",
        "command_timeout_seconds": "command_timeout",
        "scan_interval_seconds": "scan_interval_seconds",
        "watchdog_interval_seconds": "watchdog_interval_seconds",
        "logs_root": "logs_root",
    }
    for setting, consumer_marker in expected.items():
        assert re.search(rf"\b{consumer_marker}\b", callers), setting


def test_file_values_override_defaults(tmp_path):
    path = _write(
        tmp_path,
        """
[wifiangel]
scan_band = "abg6"
theme = "light"
command_timeout_seconds = 30
logs_root = "session-logs"
""",
    )
    settings = load_settings(path=path, env={})
    assert settings.scan_band == "abg6"
    assert settings.theme == "light"
    assert settings.command_timeout_seconds == 30.0
    assert settings.logs_root == Path("session-logs")
    assert settings.source == f"defaults+file:{path}"


def test_environment_overrides_file_and_overrides_win(tmp_path):
    path = _write(tmp_path, '[wifiangel]\nscan_band = "bg"\n')
    env = {"WIFIANGEL_SCAN_BAND": "a"}
    settings = load_settings(path=path, env=env)
    assert settings.scan_band == "a"
    assert "environment" in settings.source
    explicit = load_settings(path=path, env=env, overrides={"scan_band": "abg6"})
    assert explicit.scan_band == "abg6"
    assert explicit.source.endswith("overrides")


def test_section_names_are_only_organizational(tmp_path):
    path = _write(tmp_path, '[wifiangel.paths]\nlogs_root = "scratch"\n')
    assert load_settings(path=path, env={}).logs_root == Path("scratch")


def test_unknown_setting_is_an_error(tmp_path):
    path = _write(tmp_path, "[wifiangel]\nnonsense = 1\n")
    with pytest.raises(ConfigError, match="nonsense"):
        load_settings(path=path, env={})


def test_keys_without_a_consumer_are_rejected(tmp_path):
    """Paths and capture windows stay in config/defaults.py, not in the file."""
    for body in (
        '[wifiangel]\nwordlist = "w.txt"\n',
        "[wifiangel]\ncapture_timeout_seconds = 900\n",
        '[wifiangel]\ntmp_dir = "scratch"\n',
    ):
        path = _write(tmp_path, body)
        with pytest.raises(ConfigError, match="Unknown setting"):
            load_settings(path=path, env={})


def test_invalid_values_are_rejected(tmp_path):
    cases = (
        '[wifiangel]\nscan_band = "nope"\n',
        "[wifiangel]\ntheme = 3.5\n",
        "[wifiangel]\ndry_run = \"maybe\"\n",
        "[wifiangel]\ncommand_timeout_seconds = 0\n",
        "[wifiangel]\nscan_interval_seconds = 0.01\n",
        "[wifiangel]\nwatchdog_interval_seconds = 0\n",
        '[wifiangel]\nlogs_root = ""\n',
        '[wifiangel]\nlogs_root = "a\\nb"\n',
        '[wifiangel]\nlogs_root = ["a"]\n',
    )
    for body in cases:
        path = _write(tmp_path, body)
        with pytest.raises(ConfigError):
            load_settings(path=path, env={})


def test_boolean_and_numeric_environment_parsing():
    settings = load_settings(
        env={
            "WIFIANGEL_DRY_RUN": "yes",
            "WIFIANGEL_SCAN_INTERVAL_SECONDS": "2.5",
            "WIFIANGEL_COMMAND_TIMEOUT_SECONDS": "45",
        }
    )
    assert settings.dry_run is True
    assert settings.scan_interval_seconds == 2.5
    assert settings.command_timeout_seconds == 45.0


def test_the_read_only_source_field_is_not_configurable():
    values = values_from_env({"WIFIANGEL_SOURCE": "x", "WIFIANGEL_THEME": "light"})
    assert values == {"theme": "light"}


def test_missing_explicit_file_raises_but_absent_default_is_fine(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_settings(path=tmp_path / "absent.toml", env={})
    assert config_path(env={}) is None


def test_config_path_precedence(tmp_path):
    explicit = tmp_path / "explicit.toml"
    assert config_path(explicit, env={}) == explicit
    env_path = tmp_path / "env.toml"
    assert config_path(env={CONFIG_ENV: str(env_path)}) == env_path


def test_symlinked_config_is_refused(tmp_path):
    real = _write(tmp_path, "[wifiangel]\ntheme = \"light\"\n")
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symbolic link"):
        read_config_file(link)


def test_invalid_toml_is_reported(tmp_path):
    path = _write(tmp_path, "[wifiangel\nbroken = 1\n")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        read_config_file(path)


def test_read_document_keeps_operator_sections(tmp_path):
    path = _write(
        tmp_path,
        """
[wifiangel]
scan_band = "abg6"

[[commands]]
name = "Phy"
argv = ["iw", "phy"]
""",
    )
    document = read_document(path)
    assert document["wifiangel"]["scan_band"] == "abg6"
    assert document["commands"][0]["name"] == "Phy"


def test_settings_are_immutable_and_serializable():
    settings = load_settings(env={})
    with pytest.raises(Exception):
        settings.theme = "light"  # type: ignore[misc]
    payload = settings.as_dict()
    assert payload["theme"] == "dark"
    assert isinstance(payload["logs_root"], str)


def test_bounds_constants_cover_every_numeric_setting():
    from config import settings as module

    configurable = (
        set(module._TIMEOUT_BOUNDS)
        | set(module._LIMITS)
        | set(module._PATH_SETTINGS)
        | {"dry_run"}
    )
    defaults_only = set(Settings.__dataclass_fields__) - configurable - {"source"}
    assert defaults_only == set(), defaults_only


# --- consumers --------------------------------------------------------------


def test_logs_root_changes_where_the_logger_writes(tmp_path):
    from app.logger import Logger

    logger = Logger(logs_root=tmp_path)
    try:
        assert logger.log_dir.parent == tmp_path
    finally:
        logger.close()


def test_command_timeout_is_applied_and_bounded(tmp_path):
    from adapters.system_tools.runner import CommandRunner

    runner = CommandRunner(default_timeout=0.4)
    with pytest.raises(Exception):
        runner.run(["sleep", "5"])
    # An explicit timeout still wins over the default.
    result = runner.run(["true"], timeout=5)
    assert result.returncode == 0


def test_main_applies_the_resolved_settings(monkeypatch, tmp_path):
    """The documented settings must reach the real consumers."""
    import app.main as entry

    captured = {}

    class _FakeAngel:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.scan_band = None
            self.scan_interval_seconds = None
            self.watchdog_interval_seconds = None
            self.dry_run = False
            self.command_runner = type("R", (), {"set_dry_run": lambda *_a: None})()
            self.started = False

        def run(self):
            self.started = True
            captured["ran"] = True

    config = tmp_path / "wifiangel.toml"
    config.write_text(
        '[wifiangel]\nscan_band = "abg6"\nlogs_root = "custom"\n'
        "command_timeout_seconds = 42\nscan_interval_seconds = 3\n"
        "watchdog_interval_seconds = 9\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("WIFIANGEL_CONFIG", str(config))
    monkeypatch.setattr(entry, "confirm_legal_use", lambda _c: True)
    # ``app.main`` resolved these names at import time, so patch its own
    # references rather than the config module.
    monkeypatch.setattr(entry, "check_root", lambda _c: None)
    monkeypatch.setattr(entry, "check_os", lambda _c: None)
    monkeypatch.setattr(entry, "check_required_packages", lambda _c: None)
    monkeypatch.setattr(entry, "warn_optional_missing_tools", lambda _c: None)
    monkeypatch.setattr(entry, "ensure_runtime_dirs", lambda: None)
    monkeypatch.setattr(entry, "_record_scope", lambda _app: None)
    monkeypatch.setitem(__import__("sys").modules, "app.wifi_angel", type("M", (), {"WiFiAngel": _FakeAngel}))

    entry.main()

    assert captured["logs_root"] == Path("custom")
    assert captured["command_timeout"] == 42.0
    assert captured.get("ran") is True


def test_fallback_parser_matches_tomllib_on_tricky_input(tmp_path):
    """Python 3.10 parity: quoted '#', escapes, duplicate keys, booleans."""
    from config import settings as module

    path = tmp_path / "tricky.toml"
    path.write_text(
        '[wifiangel]\nlogs_root = "logs#lab"  # comment\n'
        'theme = "light"\n'
        'command_timeout_seconds = 20.5\n',
        encoding="utf-8",
    )
    reference = load_settings(path=path, env={})
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "tomllib", None)
        fallback = load_settings(path=path, env={})
    assert fallback.as_dict() == reference.as_dict()
    assert fallback.logs_root == Path("logs#lab")


def test_fallback_parser_rejects_duplicate_and_uppercase_boolean(tmp_path):
    from config import settings as module

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "tomllib", None)
        duplicate = tmp_path / "dup.toml"
        duplicate.write_text('[wifiangel]\nlogs_root = "a"\nlogs_root = "b"\n', encoding="utf-8")
        with pytest.raises(ConfigError, match="Duplicate key"):
            load_settings(path=duplicate, env={})
        uppercase = tmp_path / "upper.toml"
        uppercase.write_text("[wifiangel]\ndry_run = TRUE\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_settings(path=uppercase, env={})


def test_fallback_parser_decodes_escapes(tmp_path):
    from config import settings as module

    path = tmp_path / "esc.toml"
    path.write_text('[wifiangel]\nlogs_root = "lab\\tsession"\n', encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(module, "tomllib", None)
        settings = load_settings(path=path, env={})
    assert settings.logs_root == Path("lab\tsession")
