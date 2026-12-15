"""Offline tests for the layered settings loader."""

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
    assert settings.wordlist == Path("wordlists/1mil-AD-passwords.txt")


def test_file_values_override_defaults(tmp_path):
    path = _write(
        tmp_path,
        """
[wifiangel]
scan_band = "abg6"
theme = "light"
command_timeout_seconds = 30
wordlist = "lists/lab.txt"
""",
    )
    settings = load_settings(path=path, env={})
    assert settings.scan_band == "abg6"
    assert settings.theme == "light"
    assert settings.command_timeout_seconds == 30.0
    assert settings.wordlist == Path("lists/lab.txt")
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


def test_nested_tables_flatten_to_prefixed_names(tmp_path):
    path = _write(tmp_path, '[wifiangel.paths]\nwordlist = "w.txt"\ntmp_dir = "scratch"\n')
    settings = load_settings(path=path, env={})
    assert settings.wordlist == Path("w.txt")
    assert settings.tmp_dir == Path("scratch")


def test_unknown_setting_is_an_error(tmp_path):
    path = _write(tmp_path, '[wifiangel]\nnonsense = 1\n')
    with pytest.raises(ConfigError, match="nonsense"):
        load_settings(path=path, env={})


def test_invalid_values_are_rejected(tmp_path):
    cases = (
        '[wifiangel]\nscan_band = "nope"\n',
        "[wifiangel]\ntheme = 3.5\n",
        "[wifiangel]\ndry_run = \"maybe\"\n",
        "[wifiangel]\ncommand_timeout_seconds = 0\n",
        "[wifiangel]\ncapture_timeout_seconds = 5\n",
        '[wifiangel]\nwordlist = ""\n',
        '[wifiangel]\nwordlist = "a\\nb"\n',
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
            "WIFIANGEL_CAPTURE_TIMEOUT_SECONDS": "900",
        }
    )
    assert settings.dry_run is True
    assert settings.scan_interval_seconds == 2.5
    assert settings.capture_timeout_seconds == 900


def test_missing_explicit_file_raises_but_absent_default_is_fine(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_settings(path=tmp_path / "absent.toml", env={})
    assert config_path(env={}) is None


def test_config_path_precedence(tmp_path, monkeypatch):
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


def test_values_from_env_only_reads_known_settings():
    values = values_from_env({"WIFIANGEL_THEME": "light", "WIFIANGEL_OTHER": "x"})
    assert values == {"theme": "light"}


def test_settings_are_immutable_and_serializable():
    settings = load_settings(env={})
    with pytest.raises(Exception):
        settings.theme = "light"  # type: ignore[misc]
    payload = settings.as_dict()
    assert payload["theme"] == "dark"
    assert isinstance(payload["wordlist"], str)


def test_bounds_constants_cover_every_numeric_setting():
    from config import settings as module

    numeric = set(module._TIMEOUT_BOUNDS) | set(module._COUNT_BOUNDS)
    configurable = numeric | set(module._LIMITS) | set(module._PATH_SETTINGS) | {"dry_run"}
    defaults_only = set(Settings.__dataclass_fields__) - configurable - {"source"}
    assert defaults_only == set(), defaults_only


def test_fallback_toml_subset_matches_supported_syntax(tmp_path, monkeypatch):
    """Python 3.10 has no tomllib; the subset parser must read the same file."""
    from config import settings as module

    body = """
# leading comment
[wifiangel]
scan_band = "abg6"   # trailing comment
dry_run = true
command_timeout_seconds = 12.5
capture_timeout_seconds = 900
wordlist = 'lists/lab.txt'

[wifiangel.paths]
tmp_dir = "scratch"
"""
    path = _write(tmp_path, body)
    reference = load_settings(path=path, env={})
    monkeypatch.setattr(module, "tomllib", None)
    fallback = load_settings(path=path, env={})
    assert fallback.as_dict() == reference.as_dict()


def test_fallback_parser_rejects_unsupported_values(tmp_path, monkeypatch):
    from config import settings as module

    monkeypatch.setattr(module, "tomllib", None)
    # Arrays parse (operator commands need them) but a scalar setting must not
    # accept one.
    path = _write(tmp_path, "[wifiangel]\nwordlist = [1, 2]\n")
    with pytest.raises(ConfigError, match="single value"):
        load_settings(path=path, env={})
    broken = _write(tmp_path, "[wifiangel]\nbroken line\n")
    with pytest.raises(ConfigError, match="key = value"):
        load_settings(path=broken, env={})
    nested = _write(tmp_path, "[wifiangel]\nwordlist = [[1]]\n")
    with pytest.raises(ConfigError):
        load_settings(path=nested, env={})
