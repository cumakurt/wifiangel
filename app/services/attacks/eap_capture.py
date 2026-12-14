"""EAP/MSCHAPv2 capture and offline cracking for the local EAP lab.

The local ``hostapd eap_server`` lab AP in this project uses PEAP/TTLS with
MSCHAPv2. A client that associates with that lab AP produces a standard
MSCHAPv2 challenge/response exchange, which is what this module extracts from a
capture and hands to an offline cracker (``asleap`` or John the Ripper).

Only the lab AP's own exchange is captured here: the activity is passive
extraction from a pcap plus an offline dictionary run. No frame is transmitted
and no upstream RADIUS is contacted.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

from app.privacy import private_dir, write_private
from app.safety import sanitize_filename
from config import HANDSHAKE_DIR, TMP_DIR

EAP_TYPE_IDENTITY = 1
EAP_TYPE_MSCHAPV2 = 26
EAP_MSCHAPV2_OPCODE_RESPONSE = 2
MSCHAPV2_VALUE_SIZE = 49
EAP_HEADER_LEN = 5
# EAP type, MSCHAPv2 opcode, MS-CHAP id, MS length (2 bytes), value size.
MSCHAPV2_HEADER_LEN = 6
_CAPTURE_SUFFIXES = (".cap", ".pcap", ".pcapng")
_ASLEAP_TIMEOUT_SECONDS = 900
_MAX_FRAMES = 200_000
_PRINTABLE_IDENTITY = re.compile(r"^[\x20-\x7e]{1,128}$")


@dataclass(frozen=True)
class Mschapv2Credential:
    """One MSCHAPv2 response, as needed by offline crackers."""

    identity: str
    challenge: str
    response: str

    def john_line(self) -> str:
        return f"{self.identity or 'unknown'}:$MSCHAPv2${self.challenge}${self.response}"

    def summary(self) -> tuple[str, str, str]:
        """Masked display row: identity, shortened challenge, shortened response."""
        return (
            self.identity or "(identity not seen)",
            f"{self.challenge[:8]}…",
            f"{self.response[:8]}…",
        )


def _hex(raw: bytes) -> str:
    return raw.hex().upper()


def parse_mschapv2_payload(payload: bytes) -> Optional[tuple[str, str]]:
    """Return (challenge, response) hex from an MSCHAPv2 Response payload.

    ``payload`` starts at the EAP type byte and must contain the fixed-size
    response layout: type, opcode, ms-chap id, length, value-size, peer
    challenge, reserved, NT response, flags.
    """
    data = bytes(payload or b"")
    if len(data) < MSCHAPV2_HEADER_LEN + MSCHAPV2_VALUE_SIZE:
        return None
    if data[0] != EAP_TYPE_MSCHAPV2 or data[1] != EAP_MSCHAPV2_OPCODE_RESPONSE:
        return None
    value_size = data[5]
    if value_size != MSCHAPV2_VALUE_SIZE:
        return None
    body = data[MSCHAPV2_HEADER_LEN:]
    peer_challenge = body[0:16]
    nt_response = body[24:48]
    if len(peer_challenge) != 16 or len(nt_response) != 24:
        return None
    if not any(nt_response):
        return None
    return _hex(peer_challenge), _hex(nt_response)


def find_mschapv2_in_frame(frame: bytes) -> Optional[tuple[str, str]]:
    """Scan raw frame bytes for an EAP-MSCHAPv2 response and return its values.

    Search is a byte scan rather than a full protocol stack parse so it works
    regardless of link type (radiotap, Ethernet, cooked capture) and on
    reassembled fragments as long as the EAP payload is contiguous.
    """
    data = bytes(frame or b"")
    marker = bytes((EAP_TYPE_MSCHAPV2, EAP_MSCHAPV2_OPCODE_RESPONSE))
    start = data.find(marker)
    while start != -1:
        parsed = parse_mschapv2_payload(data[start:])
        if parsed:
            return parsed
        start = data.find(marker, start + 1)
    return None


def find_identity_in_frame(frame: bytes) -> Optional[str]:
    """Return the EAP-Response/Identity string when a frame contains one."""
    data = bytes(frame or b"")
    marker = bytes((EAP_TYPE_IDENTITY,))
    for offset in range(len(data) - EAP_HEADER_LEN):
        if data[offset : offset + 1] != marker:
            continue
        # The EAP header precedes the type byte; require a plausible code/id.
        header = data[max(0, offset - 4) : offset]
        if len(header) < 4:
            continue
        eap_length = int.from_bytes(header[2:4], "big")
        if not 4 < eap_length <= 1024:
            continue
        identity = data[offset + 1 : offset + 1 + (eap_length - EAP_HEADER_LEN)]
        try:
            text = identity.decode("utf-8", errors="strict").strip("\x00")
        except UnicodeDecodeError:
            continue
        if _PRINTABLE_IDENTITY.match(text):
            return text
    return None


def extract_mschapv2_capture(path: Path, *, max_frames: int = _MAX_FRAMES) -> tuple[Mschapv2Credential, ...]:
    """Read a pcap/pcapng and return unique MSCHAPv2 credentials."""
    from scapy.all import rdpcap  # imported lazily: optional at runtime

    capture = Path(path)
    if not capture.is_file():
        raise FileNotFoundError(f"Capture not found: {capture}")
    packets = rdpcap(str(capture))
    identity: Optional[str] = None
    found: dict[tuple[str, str], Mschapv2Credential] = {}
    for index, packet in enumerate(packets):
        if index >= max_frames:
            break
        raw = bytes(packet)
        if identity is None:
            identity = find_identity_in_frame(raw)
        parsed = find_mschapv2_in_frame(raw)
        if not parsed:
            continue
        challenge, response = parsed
        found.setdefault(
            (challenge, response),
            Mschapv2Credential(identity=identity or "", challenge=challenge, response=response),
        )
    return tuple(found.values())


def eap_evidence_path(*, base: Optional[Path] = None, when: Optional[datetime] = None) -> Path:
    root = private_dir(Path(base) if base is not None else HANDSHAKE_DIR / "eap")
    stamp = (when or datetime.now()).strftime("%Y%m%d_%H%M%S")
    return root / f"mschapv2_{stamp}.txt"


def write_credentials(credentials: Iterable[Mschapv2Credential], path: Path) -> int:
    """Write John-compatible lines; one per credential. Returns the count."""
    lines = [credential.john_line() for credential in credentials]
    write_private(path, "\n".join(lines) + ("\n" if lines else ""))
    return len(lines)


def build_asleap_command(challenge: str, response: str, wordlist: Path) -> list[str]:
    return ["asleap", "-C", challenge, "-R", response, "-W", str(wordlist)]


def build_john_command(hash_file: Path) -> list[str]:
    return ["john", "--format=mschapv2", str(hash_file)]


def parse_asleap_password(output: str) -> str:
    """Return the recovered secret from asleap output, or an empty string."""
    for line in str(output or "").splitlines():
        match = re.search(r"(?:password|passphrase|key)\s*[:=]\s*(\S+)", line, re.IGNORECASE)
        if match:
            secret = match.group(1).strip()
            if 1 <= len(secret) <= 64:
                return secret
    return ""


def parse_john_password(output: str, identity: str) -> str:
    """Return ``password (identity)`` style John output's password."""
    for line in str(output or "").splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue
        name, _, secret = stripped.partition(":")
        if identity and name.strip() != identity:
            continue
        secret = secret.strip()
        if 1 <= len(secret) <= 64:
            return secret
    return ""


def crack_credential(
    app,
    credential: Mschapv2Credential,
    wordlist: Path,
    *,
    prefer: str = "asleap",
) -> tuple[str, str]:
    """Run the offline cracker and return (password, tool used or error text)."""
    if not wordlist.is_file():
        return "", "wordlist not found"
    tools = ("asleap", "john") if prefer == "asleap" else ("john", "asleap")
    for tool in tools:
        if app.command_runner.which(tool) is None:
            continue
        if tool == "asleap":
            command = build_asleap_command(credential.challenge, credential.response, wordlist)
        else:
            evidence = TMP_DIR / f"mschapv2_{sanitize_filename(credential.identity or 'unknown', fallback='eap')}.txt"
            write_credentials((credential,), evidence)
            command = build_john_command(evidence)
        try:
            result = app.command_runner.run(
                command,
                capture_output=True,
                text=True,
                timeout=_ASLEAP_TIMEOUT_SECONDS,
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            app.logger.warning("%s could not run: %s", tool, exc)
            continue
        output = f"{getattr(result, 'stdout', '')}\n{getattr(result, 'stderr', '')}"
        secret = (
            parse_asleap_password(output)
            if tool == "asleap"
            else parse_john_password(output, credential.identity)
        )
        if secret:
            return secret, tool
    return "", "no installed cracker produced a password"


def write_evidence_manifest(path: Path, credentials: Iterable[Mschapv2Credential], *, source: str) -> None:
    """Small sidecar so a capture/credential pair stays auditable."""
    payload = {
        "source": str(source),
        "created": datetime.now().isoformat(timespec="seconds"),
        "credentials": [
            {"identity": item.identity, "john_line_sha256": _sha256(item.john_line())}
            for item in credentials
        ],
    }
    write_private(path.with_suffix(".json"), json.dumps(payload, indent=2, sort_keys=True))


def _sha256(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()
