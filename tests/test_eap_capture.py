"""Offline tests for the EAP/MSCHAPv2 lab capture helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from app.services.attacks import eap_capture


def _mschapv2_payload(*, peer=b"\x11" * 16, nt=b"\x22" * 24, opcode=2, value_size=49) -> bytes:
    """EAP-MSCHAPv2: type, opcode, id, length(2), value size, then 49 bytes."""
    return (
        bytes((26, opcode, 7, 0, 53, value_size))
        + peer
        + b"\x00" * 8
        + nt
        + b"\x00" * 1
    )


def test_parse_mschapv2_payload_extracts_challenge_and_response():
    payload = _mschapv2_payload()
    assert eap_capture.parse_mschapv2_payload(payload) == ("11" * 16, "22" * 24)


def test_parse_rejects_success_opcode_and_zero_response():
    assert eap_capture.parse_mschapv2_payload(_mschapv2_payload(opcode=3)) is None
    assert eap_capture.parse_mschapv2_payload(_mschapv2_payload(nt=b"\x00" * 24)) is None
    assert eap_capture.parse_mschapv2_payload(_mschapv2_payload(value_size=48)) is None
    assert eap_capture.parse_mschapv2_payload(b"") is None


def test_find_mschapv2_in_frame_scans_arbitrary_link_layers():
    frame = b"\x00" * 40 + _mschapv2_payload() + b"\x00" * 10
    assert eap_capture.find_mschapv2_in_frame(frame) == ("11" * 16, "22" * 24)
    assert eap_capture.find_mschapv2_in_frame(b"\x00" * 200) is None


def test_find_identity_in_frame_reads_eap_response_identity():
    identity = b"labuser"
    eap_length = 4 + 1 + len(identity)
    frame = b"\x01\x01" + eap_length.to_bytes(2, "big") + b"\x01" + identity
    assert eap_capture.find_identity_in_frame(frame) == "labuser"
    assert eap_capture.find_identity_in_frame(b"\x01\x01\x00\x04") is None


def test_credential_john_line_and_summary():
    credential = eap_capture.Mschapv2Credential(identity="labuser", challenge="AB" * 16, response="CD" * 24)
    assert credential.john_line() == f"labuser:$MSCHAPv2${'AB' * 16}${'CD' * 24}"
    identity, challenge, response = credential.summary()
    assert identity == "labuser"
    assert challenge.endswith("…") and response.endswith("…")
    assert len(challenge) < len(credential.challenge)


def test_write_credentials_is_owner_only(tmp_path):
    path = tmp_path / "evidence.txt"
    count = eap_capture.write_credentials(
        [eap_capture.Mschapv2Credential("labuser", "AB" * 16, "CD" * 24)],
        path,
    )
    assert count == 1
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_text(encoding="utf-8").startswith("labuser:$MSCHAPv2$")


def test_evidence_path_uses_a_private_directory(tmp_path):
    path = eap_capture.eap_evidence_path(base=tmp_path)
    assert path.parent.is_dir()
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_asleap_and_john_command_builders(tmp_path):
    wordlist = tmp_path / "words.txt"
    assert eap_capture.build_asleap_command("AA", "BB", wordlist) == [
        "asleap",
        "-C",
        "AA",
        "-R",
        "BB",
        "-W",
        str(wordlist),
    ]
    assert eap_capture.build_john_command(wordlist) == [
        "john",
        "--format=mschapv2",
        str(wordlist),
    ]


def test_parse_asleap_and_john_passwords():
    assert eap_capture.parse_asleap_password("filler\npassword: labpass1\n") == "labpass1"
    assert eap_capture.parse_asleap_password("no match here") == ""
    assert eap_capture.parse_john_password("labuser:labpass1\n", "labuser") == "labpass1"
    assert eap_capture.parse_john_password("other:secretpw\n", "labuser") == ""


class _Runner:
    def __init__(self, *, tools=("asleap",), stdout="", returncode=0):
        self.tools = set(tools)
        self.stdout = stdout
        self.returncode = returncode
        self.calls = []

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.tools else None

    def run(self, command, **kwargs):
        self.calls.append(list(command))
        return SimpleNamespace(ok=self.returncode == 0, returncode=self.returncode, stdout=self.stdout, stderr="")


def test_crack_credential_uses_installed_tool(tmp_path):
    app = SimpleNamespace(logger=Mock(), command_runner=_Runner(stdout="password: labpass1"))
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("labpass1\n", encoding="utf-8")
    credential = eap_capture.Mschapv2Credential("labuser", "AB" * 16, "CD" * 24)

    secret, tool = eap_capture.crack_credential(app, credential, wordlist)
    assert (secret, tool) == ("labpass1", "asleap")
    assert app.command_runner.calls[0][0] == "asleap"


def test_crack_credential_reports_missing_wordlist_and_tools(tmp_path):
    app = SimpleNamespace(logger=Mock(), command_runner=_Runner(tools=()))
    credential = eap_capture.Mschapv2Credential("labuser", "AB" * 16, "CD" * 24)

    secret, detail = eap_capture.crack_credential(app, credential, tmp_path / "missing.txt")
    assert secret == "" and "wordlist" in detail

    wordlist = tmp_path / "words.txt"
    wordlist.write_text("x\n", encoding="utf-8")
    secret, detail = eap_capture.crack_credential(app, credential, wordlist)
    assert secret == "" and "cracker" in detail


def test_crack_credential_survives_tool_errors(tmp_path):
    class _Failing(_Runner):
        def run(self, command, **kwargs):
            raise subprocess.SubprocessError("boom")

    app = SimpleNamespace(logger=Mock(), command_runner=_Failing())
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("x\n", encoding="utf-8")
    credential = eap_capture.Mschapv2Credential("labuser", "AB" * 16, "CD" * 24)

    assert eap_capture.crack_credential(app, credential, wordlist) == ("", "no installed cracker produced a password")


def test_manifest_is_written_without_secrets(tmp_path):
    path = tmp_path / "evidence.txt"
    credential = eap_capture.Mschapv2Credential("labuser", "AB" * 16, "CD" * 24)
    eap_capture.write_evidence_manifest(path, [credential], source="/tmp/capture.pcapng")

    manifest = (tmp_path / "evidence.json").read_text(encoding="utf-8")
    assert "/tmp/capture.pcapng" in manifest
    assert "labuser" in manifest
    assert credential.john_line() not in manifest
