"""Regression tests for the capture/crack audit findings.

All cases are offline: subprocesses, clocks and prompts are replaced by fakes.
"""

from __future__ import annotations

from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rich.console import Console

from app.services.attacks import attack_flows
from app.services.attacks.auto_hack_orchestrator import classify_selected_networks
from app.services.attacks.attack_flows import (
    HYBRID_DEAUTH_MAX_TARGETS,
    cleanup_hybrid_captures,
    select_deauth_targets,
)
from app.services.attacks.handshake_engine import discover_capture_files, pmkid_file_contains_bssid
from attacks.hashcat_jobs import CorruptJobStoreError, HashcatJobStore


TARGET_BSSID = "AA:BB:CC:DD:EE:FF"
OTHER_BSSID = "11:22:33:44:55:66"


class _Logger:
    def __init__(self):
        self.messages: list[str] = []

    def _record(self, msg, *args, **kwargs):
        self.messages.append(str(msg))

    info = _record
    warning = _record
    error = _record
    debug = _record


def _app(**overrides):
    app = SimpleNamespace(
        interface_name="wlan0mon",
        console=Console(file=StringIO(), width=120),
        logger=_Logger(),
        networks={},
        current_menu="attack",
    )
    for key, value in overrides.items():
        setattr(app, key, value)
    return app


class _Completed:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


class PmkidVerificationTests(unittest.TestCase):
    def test_accepts_target_ap_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.22000"
            path.write_text(
                f"WPA*01*{'0' * 32}*aabbccddeeff*112233445566*4c6162***\n",
                encoding="utf-8",
            )
            self.assertTrue(pmkid_file_contains_bssid(path, TARGET_BSSID))

    def test_rejects_unrelated_ap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.22000"
            path.write_text(
                f"WPA*01*{'0' * 32}*{OTHER_BSSID.replace(':', '')}*112233445566*4c6162***\n",
                encoding="utf-8",
            )
            self.assertFalse(pmkid_file_contains_bssid(path, TARGET_BSSID))

    def test_matches_ap_field_only_not_client_or_pmkid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.22000"
            # Target MAC appears as the client field; the AP field is another BSSID.
            path.write_text(
                f"WPA*01*{'0' * 32}*{OTHER_BSSID.replace(':', '')}*{TARGET_BSSID.replace(':', '')}*4c6162***\n",
                encoding="utf-8",
            )
            self.assertFalse(pmkid_file_contains_bssid(path, TARGET_BSSID))

    def test_ignores_empty_or_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.22000"
            empty.write_text("", encoding="utf-8")
            self.assertFalse(pmkid_file_contains_bssid(empty, TARGET_BSSID))
            self.assertFalse(pmkid_file_contains_bssid(Path(tmp) / "missing.22000", TARGET_BSSID))

    def test_pmkid_attack_passes_channel_and_does_not_pipe_stdout(self):
        process = SimpleNamespace(poll=lambda: 1, returncode=1)
        recorded = {}

        def fake_spawn(_app, command, **kwargs):
            recorded["command"] = command
            recorded["kwargs"] = kwargs
            return process

        network = {"ssid": "Lab", "channel": 6, "clients": set(), "cipher": "WPA2"}
        app = _app(selected_network=TARGET_BSSID, networks={TARGET_BSSID: network})
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(attack_flows, "HANDSHAKE_DIR", Path(tmp)),
                patch.object(attack_flows, "spawn_process", side_effect=fake_spawn),
                patch.object(attack_flows, "terminate_process"),
            ):
                attack_flows.run_pmkid_attack(app)

        self.assertEqual(recorded["command"][:2], ["hcxdumptool", "-i"])
        self.assertIn("-c", recorded["command"])
        self.assertIn("6", recorded["command"])
        self.assertIs(recorded["kwargs"]["stdout"], subprocess.DEVNULL)

    def test_pmkid_attack_rejects_hash_for_another_ap(self):
        process = SimpleNamespace(poll=lambda: 1, returncode=0)
        network = {"ssid": "Lab", "channel": 6, "clients": set(), "cipher": "WPA2"}
        app = _app(selected_network=TARGET_BSSID, networks={TARGET_BSSID: network})
        polls = iter([None, 0])

        def fake_convert(_pcapng, hash_file):
            hash_file.write_text(
                f"WPA*01*{'0' * 32}*{OTHER_BSSID.replace(':', '')}*112233445566*4c6162***\n",
                encoding="utf-8",
            )
            return True

        process.poll = lambda: next(polls, 0)
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(attack_flows, "HANDSHAKE_DIR", Path(tmp)),
                patch.object(attack_flows, "spawn_process", return_value=process),
                patch.object(attack_flows, "_convert_pmkid_capture", side_effect=fake_convert),
                patch.object(attack_flows, "terminate_process"),
                patch.object(attack_flows.time, "sleep", return_value=None),
            ):
                attack_flows.run_pmkid_attack(app)

        output = app.console.file.getvalue()
        self.assertIn("without capturing PMKID", output)


class HybridCrackTests(unittest.TestCase):
    def test_hybrid_crack_uses_pmkid_hash_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hash_file = root / "pmkid.22000"
            hash_file.write_text("hash", encoding="utf-8")
            word = root / "words.txt"
            word.write_text("labpass1\n", encoding="utf-8")
            commands = []

            def fake_run(command, **_kwargs):
                commands.append(command)
                return _Completed(stdout="aabbccddeeff:112233445566:labpass1")

            app = _app()
            with patch.object(attack_flows.subprocess, "run", side_effect=fake_run):
                password = attack_flows.crack_hybrid_capture(
                    app, None, hash_file, wordlist=word, bssid=TARGET_BSSID
                )

        self.assertEqual(password, "labpass1")
        self.assertEqual(commands[0][0], "hashcat")
        self.assertIn("-m", commands[0])

    def test_hybrid_crack_skips_missing_wordlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = _app()
            with patch.object(attack_flows.subprocess, "run") as run:
                password = attack_flows.crack_hybrid_capture(
                    app, None, Path(tmp) / "missing.22000", wordlist=Path(tmp) / "nope.txt"
                )
        self.assertEqual(password, "")
        run.assert_not_called()


class AutoHackEvaluationTests(unittest.TestCase):
    def test_bound_output_keeps_only_the_tail(self):
        from app.services.attacks import auto_hack_flow

        huge = "x" * (auto_hack_flow.MAX_CAPTURED_OUTPUT_CHARS + 5_000)
        with patch.object(
            auto_hack_flow.subprocess, "run", return_value=_Completed(stdout=huge)
        ):
            returncode, stdout = auto_hack_flow._bounded_run(["aircrack-ng", "x"], timeout=5)

        self.assertEqual(returncode, 0)
        self.assertEqual(len(stdout), auto_hack_flow.MAX_CAPTURED_OUTPUT_CHARS)

    def test_timeout_returns_no_output(self):
        from app.services.attacks import auto_hack_flow

        with patch.object(
            auto_hack_flow.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd="aircrack-ng", timeout=1),
        ):
            returncode, stdout = auto_hack_flow._bounded_run(["aircrack-ng", "x"], timeout=1)

        self.assertEqual(returncode, -1)
        self.assertEqual(stdout, "")


class CaptureDiscoveryTests(unittest.TestCase):
    def test_discovers_session_subdirectories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "Lab_aabbccddeeff_20260101_120000"
            nested.mkdir()
            (nested / "capture_x-01.cap").write_bytes(b"pcap")
            (root / "handshake_root.cap").write_bytes(b"pcap")
            (nested / "manifest.json").write_text("{}", encoding="utf-8")

            found = discover_capture_files(root, suffixes=(".cap",))

        self.assertEqual([path.name for path in found], ["capture_x-01.cap", "handshake_root.cap"])

    def test_filters_by_suffix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.22000").write_text("hash", encoding="utf-8")
            (root / "b.cap").write_bytes(b"pcap")
            (root / "c.pcapng").write_bytes(b"pcapng")

            hashes = discover_capture_files(root, suffixes=(".22000", ".16800"))
            captures = discover_capture_files(root, suffixes=(".cap",))

        self.assertEqual([path.name for path in hashes], ["a.22000"])
        self.assertEqual([path.name for path in captures], ["b.cap"])


class HashcatJobStoreTests(unittest.TestCase):
    def test_corrupt_store_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = HashcatJobStore(root / "jobs.json")
            store.path.write_text("{not-json", encoding="utf-8")
            hash_file = root / "hash.22000"
            wordlist = root / "words.txt"
            hash_file.write_text("hash", encoding="utf-8")
            wordlist.write_text("password123\n", encoding="utf-8")

            with self.assertRaises(CorruptJobStoreError):
                store.create_job(hash_file=hash_file, wordlist=wordlist)
            with self.assertRaises(CorruptJobStoreError):
                store.update_status("missing", "complete")

            self.assertEqual(store.path.read_text(encoding="utf-8"), "{not-json")

    def test_non_list_store_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = HashcatJobStore(root / "jobs.json")
            store.path.write_text('{"jobs": []}', encoding="utf-8")
            hash_file = root / "hash.22000"
            wordlist = root / "words.txt"
            hash_file.write_text("hash", encoding="utf-8")
            wordlist.write_text("password123\n", encoding="utf-8")

            with self.assertRaises(CorruptJobStoreError):
                store.create_job(hash_file=hash_file, wordlist=wordlist)

            self.assertEqual(store.path.read_text(encoding="utf-8"), '{"jobs": []}')


class HybridFlowTests(unittest.TestCase):
    def test_deauth_targets_are_capped_and_sorted(self):
        clients = {f"00:00:00:00:00:{index:02x}" for index in range(12)}
        self.assertEqual(len(select_deauth_targets(clients)), HYBRID_DEAUTH_MAX_TARGETS)
        self.assertEqual(select_deauth_targets(clients), sorted(clients)[:HYBRID_DEAUTH_MAX_TARGETS])
        self.assertEqual(select_deauth_targets(set()), [])

    def test_cleanup_keeps_target_captures_and_drops_foreign_ones(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefix = "handshake_Lab_20260101_120000"
            target_cap = root / f"{prefix}-01.cap"
            foreign_cap = root / f"{prefix}-02.cap"
            keep_cap = root / f"{prefix}.cap"
            for path in (target_cap, foreign_cap, keep_cap):
                path.write_bytes(b"pcap")
            (root / f"{prefix}-01.csv").write_text("csv", encoding="utf-8")

            def fake_run(command, **_kwargs):
                stdout = f"BSSID {TARGET_BSSID} channel 6" if "01.cap" in command[-1] else "BSSID other"
                return _Completed(stdout=stdout)

            with patch.object(attack_flows.subprocess, "run", side_effect=fake_run):
                cleanup_hybrid_captures(root, prefix, TARGET_BSSID, keep=keep_cap)

            self.assertTrue(target_cap.exists())
            self.assertTrue(keep_cap.exists())
            self.assertFalse(foreign_cap.exists())
            self.assertFalse((root / f"{prefix}-01.csv").exists())

    def test_hybrid_deauth_runs_before_capture_and_radio_is_serialized(self):
        events: list[str] = []
        airodump_proc = SimpleNamespace(polls=0)
        pmkid_proc = SimpleNamespace()

        def airodump_poll():
            airodump_proc.polls += 1
            return None if airodump_proc.polls < 3 else 1

        airodump_proc.poll = airodump_poll
        airodump_proc.terminate = lambda: events.append("terminate:airodump")
        airodump_proc.wait = lambda timeout=None: 0
        pmkid_proc.terminate = lambda: events.append("terminate:hcxdumptool")
        pmkid_proc.wait = lambda timeout=None: 0

        class _Runner:
            def which(self, _name):
                return "/usr/bin/hcxdumptool"

            def popen(self, command, **_kwargs):
                name = command[0]
                events.append(f"popen:{name}")
                return airodump_proc if name == "airodump-ng" else pmkid_proc

        def fake_run(command, **_kwargs):
            events.append(f"run:{command[0]}")
            return _Completed()

        def fake_terminate(process, **_kwargs):
            if process is not None:
                events.append("terminate:airodump" if process is airodump_proc else "terminate:hcxdumptool")
                process.poll = lambda: 0

        clients = {f"00:00:00:00:00:{index:02x}" for index in range(9)}
        network = {
            "ssid": "Lab",
            "channel": 6,
            "cipher": "WPA2",
            "clients": clients,
            "signal": -50,
        }
        app = _app(
            selected_network=TARGET_BSSID,
            networks={TARGET_BSSID: network},
            command_runner=_Runner(),
        )

        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(attack_flows, "HANDSHAKE_DIR", Path(tmp)),
                patch.object(attack_flows.subprocess, "run", side_effect=fake_run),
                patch.object(attack_flows, "terminate_process", side_effect=fake_terminate),
                patch.object(attack_flows.time, "sleep", return_value=None),
            ):
                attack_flows.run_hybrid_attack(app)

        deauth_events = [event for event in events if event == "run:aireplay-ng"]
        self.assertEqual(len(deauth_events), HYBRID_DEAUTH_MAX_TARGETS + 1)
        self.assertLess(events.index("run:aireplay-ng"), events.index("popen:airodump-ng"))
        self.assertLess(events.index("popen:airodump-ng"), events.index("popen:hcxdumptool"))
        self.assertLess(events.index("terminate:airodump"), events.index("popen:hcxdumptool"))
        self.assertNotIn("popen:hcxdumptool", events[: events.index("terminate:airodump")])


class DictionaryOutputTests(unittest.TestCase):
    def test_output_is_bounded_and_drained_after_terminate(self):
        events: list[tuple] = []

        class _Stdout:
            def __init__(self):
                self.lines = iter(["Progress: 12.50%\n"] + ["filler output line\n"] * 500)

            def readline(self):
                return next(self.lines, "")

            def read(self, size=-1):
                events.append(("read", size))
                return "tail"

            def close(self):
                return None

        class _Process:
            stdout = _Stdout()
            returncode = 0

            def poll(self):
                return 0 if events else None

            def terminate(self):
                events.append(("terminate",))

            def wait(self, timeout=None):
                return 0

        process = _Process()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cap = root / "capture-01.cap"
            cap.write_bytes(b"pcap")
            word = root / "words.txt"
            word.write_text("password123\n", encoding="utf-8")
            wordlist = word

            responses = iter(["1", "1", "3", str(word)])

            def fake_ask(*_args, **_kwargs):
                return next(responses)

            def fake_run(command, **_kwargs):
                return _Completed(stdout="WPA (1 handshake) aa:bb:cc:dd:ee:ff")

            app = _app(selected_network=TARGET_BSSID, networks={TARGET_BSSID: {"ssid": "Lab"}})
            with (
                patch.object(attack_flows, "HANDSHAKE_DIR", root),
                patch.object(attack_flows.Prompt, "ask", side_effect=fake_ask),
                patch.object(attack_flows.subprocess, "run", side_effect=fake_run),
                patch.object(attack_flows.subprocess, "Popen", return_value=process),
            ):
                attack_flows.run_dictionary_attack(app)

            self.assertTrue(wordlist.exists())
            # Output is consumed by the bounded queue reader, never by an
            # unbounded post-terminate pipe read.
            self.assertFalse(any(event[0] == "read" and event[1] == -1 for event in events))
            self.assertIn(("terminate",), events)


class OrchestratorSkipTests(unittest.TestCase):
    def test_skips_record_playbook_reason_instead_of_dropping_silently(self):
        scored = [
            (
                TARGET_BSSID,
                {"ssid": "Lab", "channel": 6, "cipher": "WPA2", "clients": {"11:22:33:44:55:66"}},
                70,
            ),
            (
                "22:33:44:55:66:77",
                {"ssid": "NoStations", "channel": 1, "cipher": "WPA2", "clients": set()},
                20,
            ),
            (
                "33:44:55:66:77:88",
                {"ssid": "Enterprise", "channel": 11, "cipher": "WPA2-802.1X", "clients": {"aa"}},
                30,
            ),
        ]

        assessable, skipped = classify_selected_networks(scored, [1, 2, 3])

        self.assertEqual([bssid for bssid, _ in assessable], [TARGET_BSSID])
        self.assertEqual(len(skipped), 2)
        self.assertTrue(all(entry["reason"] for entry in skipped))
        self.assertEqual({entry["ssid"] for entry in skipped}, {"NoStations", "Enterprise"})

    def test_unselected_networks_are_not_reported_as_skipped(self):
        scored = [
            (TARGET_BSSID, {"ssid": "Lab", "channel": 6, "cipher": "WPA2", "clients": {"11:22"}}, 70),
            ("22:33:44:55:66:77", {"ssid": "Other", "channel": 1, "cipher": "WPA2", "clients": set()}, 20),
        ]

        assessable, skipped = classify_selected_networks(scored, [1])

        self.assertEqual([bssid for bssid, _ in assessable], [TARGET_BSSID])
        self.assertEqual(skipped, [])


if __name__ == "__main__":
    unittest.main()
