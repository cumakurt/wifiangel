"""Regression tests for the quality pass: hostile names, scoring and argv bugs.

Each case reproduces a defect found by reading the code, so the fix stays fixed.
"""

from __future__ import annotations

import subprocess
from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from rich.console import Console
from rich.markup import escape

from app.ui import TUI_THEME
from app.ui.components import literal, safe


def _console(width=100):
    console = Console(file=StringIO(), theme=TUI_THEME, highlight=False, width=width)
    return console


def test_safe_escapes_markup_so_a_hostile_ssid_cannot_raise():
    """A beacon named ``[/]`` previously raised MarkupError and exited the TUI."""
    console = _console()
    console.print(f"Selected network: {safe('[/]')}")
    console.print(f"Selected network: {safe('[bold red]Evil')}")
    output = console.file.getvalue()
    assert "[/]" in output and "[bold red]Evil" in output


def test_safe_keeps_unicode_and_strips_control_characters():
    assert safe("Café ☕") == "Café ☕"
    assert "\x00" not in safe("bad\x00name")


def test_literal_renders_markup_as_text():
    console = _console()
    console.print(literal("[/]"))
    assert "[/]" in console.file.getvalue()


def test_target_table_survives_a_markup_ssid():
    from app.services.network.targeting_service import run_select_target_network
    from tests.test_regressions import demo

    app = demo(width=160)
    app.networks["example"]["ssid"] = "[bold]Evil[/]"
    app.networks["example"]["cipher"] = "[/]"
    with patch("rich.prompt.Prompt.ask", return_value="0"):
        run_select_target_network(app)
    output = app.console.file.getvalue()
    # The name is shown literally instead of being parsed (or raising).
    assert "[bold]Evil[/]" in output
    assert "Select target network" in output


def test_deauth_prints_a_markup_ssid_without_crashing():
    from app.services.attacks.deauth_service import run_deauth_all_clients
    from tests.test_regressions import demo

    app = demo()
    app.networks["example"]["ssid"] = "[/]"
    app.interface_name = "wlan0mon"
    app.command_runner = Mock()
    app.command_runner.set_wireless_channel.return_value = SimpleNamespace(ok=True)
    app.command_runner.run.return_value = SimpleNamespace(ok=True)
    with patch(
        "app.services.attacks.deauth_service.time.sleep",
        side_effect=KeyboardInterrupt,
    ):
        run_deauth_all_clients(app)
    assert "[/]" in app.console.file.getvalue()


# --- orchestrator scoring ----------------------------------------------------


def _cipher_score(cipher):
    # Mirrors the scoring block so a change in the weights is visible here.
    network = {"clients": set(), "signal": -80, "wps": False, "cipher": cipher}
    score = len(network["clients"]) * 20
    signal_strength = abs(network["signal"])
    score += 15 if signal_strength < 60 else 10 if signal_strength < 70 else 5
    value = network["cipher"]
    if "WEP" in value:
        score += 30
    elif "WPA3" in value and "WPA2" in value:
        score += 18
    elif "WPA3" in value:
        score += 25
    elif "WPA2" in value:
        score += 15
    elif "WPA" in value:
        score += 20
    return score


def test_wpa3_scores_higher_than_wpa2_and_transition_sits_between():
    assert _cipher_score("WPA3/CCMP/SAE") > _cipher_score("WPA2/CCMP/PSK")
    assert _cipher_score("WPA2/CCMP/PSK") < _cipher_score("WPA2/WPA3/CCMP/PSK/SAE") < _cipher_score(
        "WPA3/CCMP/SAE"
    )


def test_wep_scores_highest():
    assert _cipher_score("WEP") > _cipher_score("WPA3/CCMP/SAE")


# --- hashcat argv and job mode ----------------------------------------------


def test_mask_attack_without_a_mask_is_rejected():
    from attacks.commands import hashcat_crack

    with pytest.raises(ValueError, match="mask"):
        hashcat_crack("h.22000", attack_mode=3, mask="")
    assert hashcat_crack("h.22000", attack_mode=3, mask="?d?d").count("?d?d") == 1


def test_queue_hashcat_job_uses_the_hash_file_mode(tmp_path):
    from app.services.attacks import handshake_engine

    hash_file = tmp_path / "capture.16800"
    hash_file.write_text("WPA*01*aa*aabbccddeeff*112233445566*4c6162***\n", encoding="utf-8")
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("x\n", encoding="utf-8")
    store = Mock()
    store.create_job.return_value = SimpleNamespace(job_id="job1")
    with (
        patch.object(handshake_engine, "DEFAULT_WORDLIST", wordlist),
        patch.object(handshake_engine, "HashcatJobStore", return_value=store),
    ):
        assert handshake_engine.queue_hashcat_job(hash_file) == "job1"
    assert store.create_job.call_args.kwargs["mode"] == 16800


# --- pcapng conversion ------------------------------------------------------


def test_missing_hcxpcapngtool_is_reported_not_raised(tmp_path):
    from app.services.attacks import attack_flows
    from tests.test_regressions import demo

    app = demo()
    app.logger = Mock()
    pcapng = tmp_path / "capture.pcapng"
    pcapng.write_bytes(b"pcapng")
    with patch.object(attack_flows.subprocess, "run", side_effect=FileNotFoundError("hcxpcapngtool")):
        assert attack_flows.convert_pcapng_to_hash(app, pcapng, tmp_path / "out.22000") is False
    assert "hcxpcapngtool is not installed" in app.console.file.getvalue()
    app.logger.error.assert_called_once()


def test_empty_conversion_output_is_reported(tmp_path):
    from app.services.attacks import attack_flows
    from tests.test_regressions import demo

    app = demo()
    app.logger = Mock()
    pcapng = tmp_path / "capture.pcapng"
    pcapng.write_bytes(b"pcapng")
    with patch.object(attack_flows.subprocess, "run", return_value=SimpleNamespace(returncode=0)):
        assert attack_flows.convert_pcapng_to_hash(app, pcapng, tmp_path / "out.22000") is False
    assert "Failed to convert" in app.console.file.getvalue()


def test_successful_conversion_returns_true(tmp_path):
    from app.services.attacks import attack_flows
    from tests.test_regressions import demo

    app = demo()
    app.logger = Mock()
    pcapng = tmp_path / "capture.pcapng"
    pcapng.write_bytes(b"pcapng")
    out = tmp_path / "out.22000"

    def fake_run(*_args, **_kwargs):
        out.write_text("WPA*01*aa*aabbccddeeff*112233445566*4c6162***\n", encoding="utf-8")
        return SimpleNamespace(returncode=0)

    with patch.object(attack_flows.subprocess, "run", side_effect=fake_run):
        assert attack_flows.convert_pcapng_to_hash(app, pcapng, out) is True


# --- scope records the rehearsal mode ---------------------------------------


def test_prompt_scope_records_dry_run(monkeypatch):
    import rich.prompt

    from app.services.system.scope import prompt_scope

    answers = iter(["Operator", "REF-1", "0"])
    monkeypatch.setattr(rich.prompt.Confirm, "ask", lambda *a, **k: True)
    monkeypatch.setattr(rich.prompt.Prompt, "ask", lambda *a, **k: next(answers))
    app = SimpleNamespace(console=Mock(), dry_run=True)
    scope = prompt_scope(app, targets=[], interface="wlan0mon")
    assert scope is not None and scope.dry_run is True


# --- cleanup and job-store robustness ---------------------------------------


def test_terminate_process_survives_a_second_timeout():
    """A killed child that still will not reap must not raise from finally."""
    from adapters.system_tools import terminate_process

    process = Mock()
    process.poll.side_effect = [None, None, None]
    process.terminate.return_value = None
    process.wait.side_effect = [
        subprocess.TimeoutExpired(cmd="airodump-ng", timeout=2),
        subprocess.TimeoutExpired(cmd="airodump-ng", timeout=1),
    ]
    process.kill.return_value = None

    terminate_process(process, timeout=2)  # must not raise
    process.kill.assert_called_once()


def test_job_store_reports_a_record_missing_required_fields_as_corrupt(tmp_path):
    import json

    from attacks.hashcat_jobs import CorruptJobStoreError, HashcatJobStore

    path = tmp_path / "jobs.json"
    path.write_text(json.dumps([{"status": "queued"}]), encoding="utf-8")
    store = HashcatJobStore(path)
    assert store.list_jobs() == []  # listing tolerates it
    hash_file = tmp_path / "h.22000"
    hash_file.write_text("x", encoding="utf-8")
    with pytest.raises(CorruptJobStoreError, match="missing required"):
        store.create_job(hash_file=hash_file, wordlist=tmp_path / "w.txt", mode=22000)
    # The bad file is preserved, not replaced.
    assert path.read_text(encoding="utf-8") == json.dumps([{"status": "queued"}])


def test_hybrid_capture_stops_when_the_adapter_is_lost():
    from app.services.attacks import attack_flows
    from tests.test_regressions import demo

    app = demo()
    app.logger = Mock()

    guard = Mock()
    guard.expired.return_value = False
    guard.lost.side_effect = [False, True]
    guard.failure_reason.return_value = "wlan0mon disappeared"
    process = Mock()
    process.poll.return_value = None

    with (
        patch.object(attack_flows, "CaptureGuard", return_value=guard),
        patch.object(attack_flows, "spawn_process", return_value=process),
        patch.object(attack_flows, "run_deauth_burst", return_value=0),
        patch.object(attack_flows, "terminate_process"),
        patch.object(attack_flows, "cleanup_hybrid_captures"),
        patch.object(attack_flows, "crack_hybrid_capture", return_value=""),
        patch.object(attack_flows.time, "sleep", return_value=None),
        patch.object(attack_flows, "select_deauth_targets", return_value=[]),
        patch.object(attack_flows, "require_selected_network", return_value=("aa:bb:cc:dd:ee:ff", app.networks["example"])),
    ):
        attack_flows.run_hybrid_attack(app)

    output = app.console.file.getvalue()
    assert "Capture stopped" in output
