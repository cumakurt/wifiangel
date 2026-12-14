"""Capture/verification helpers extracted from WiFiAngel controller."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

from attacks.commands import aircrack_check
from attacks.parsers import has_aircrack_handshake

# hcxdumptool/hcxpcapngtool line format:
# WPA*01*<pmkid>*<mac_ap>*<mac_sta>*<essid_hex>***
_PMKID_RECORD_RE = re.compile(r"^WPA\*01\*[0-9a-fA-F]+\*([0-9a-fA-F]{12})\*", re.MULTILINE)
_NUMBERED_HANDSHAKE_RE = re.compile(r"(?<!\d)([1-9]\d*)\s+handshake", re.IGNORECASE)


def normalize_mac(value: str) -> str:
    """Lowercase hex-only MAC form used by hash/record files."""
    return re.sub(r"[^0-9a-fA-F]", "", value or "").lower()


def pmkid_ap_macs(content: str) -> set[str]:
    """Access point MACs of the PMKID records (WPA*01) in a 22000 file."""
    return {match.group(1).lower() for match in _PMKID_RECORD_RE.finditer(content)}


def pmkid_matches_target(content: str, bssid: str) -> bool:
    """True only when a PMKID record belongs to the requested access point."""
    target = normalize_mac(bssid)
    return bool(target) and target in pmkid_ap_macs(content)


def stream_output_to_file(process, file) -> None:
    """Stream subprocess stdout to file without crashing caller threads."""
    try:
        if process and process.stdout and not process.stdout.closed:
            for line in iter(process.stdout.readline, ""):
                if line and file and not file.closed:
                    try:
                        file.write(line)
                        file.flush()
                    except (ValueError, IOError):
                        break
    except Exception:
        pass
    finally:
        if process and process.stdout and not process.stdout.closed:
            try:
                process.stdout.close()
            except Exception:
                pass


def verify_handshake(cap_file, bssid, logger, ssid=None) -> bool:
    """Verify a WPA handshake using multiple tools when available."""
    try:
        logger.info(f"Verifying handshake in {cap_file}")
        aircrack_result = subprocess.run(
            aircrack_check(cap_file),
            capture_output=True,
            text=True,
            timeout=30,
        )

        pyrit_verification = False
        try:
            pyrit_cmd = ["pyrit", "-r", str(cap_file), "analyze"]
            pyrit_result = subprocess.run(pyrit_cmd, capture_output=True, text=True, timeout=30)
            if _NUMBERED_HANDSHAKE_RE.search(pyrit_result.stdout or ""):
                pyrit_verification = True
                logger.info("Pyrit verified handshake")
        except Exception:
            logger.debug("Pyrit verification failed or not available")

        cowpatty_verification = False
        if ssid:
            try:
                cowpatty_cmd = ["cowpatty", "-c", "-r", str(cap_file), "-s", ssid]
                cowpatty_result = subprocess.run(cowpatty_cmd, capture_output=True, text=True, timeout=30)
                if "Collected all necessary data to mount crack against WPA" in cowpatty_result.stdout:
                    cowpatty_verification = True
                    logger.info("Cowpatty verified handshake")
            except Exception:
                logger.debug("Cowpatty verification failed or not available")

        has_handshake = False
        if has_aircrack_handshake(aircrack_result.stdout, bssid):
            has_handshake = True
            logger.info("Aircrack-ng verified handshake")

        verified = has_handshake or pyrit_verification or cowpatty_verification
        if verified:
            logger.info("Handshake verification successful")
            return True

        logger.warning("Handshake verification failed")
        return False
    except Exception as exc:
        logger.error(f"Error verifying handshake: {str(exc)}")
        return False


def verify_pmkid(pmkid_file, bssid, logger) -> bool:
    """Verify a PMKID record exists for the target access point only."""
    try:
        logger.info(f"Verifying PMKID in {pmkid_file}")

        pmkid_path = Path(pmkid_file)
        if not pmkid_path.exists() or pmkid_path.stat().st_size == 0:
            logger.warning("PMKID file is empty or does not exist")
            return False

        with open(pmkid_path, "r", errors="ignore") as f:
            content = f.read()

        if pmkid_matches_target(content, bssid):
            logger.info("PMKID verification successful - target AP record present")
            return True

        captured = pmkid_ap_macs(content)
        if captured:
            logger.warning(
                "PMKID file contains records for other access points only (expected %s)",
                normalize_mac(bssid),
            )
        else:
            logger.warning("PMKID verification failed - no PMKID record in file")
        return False
    except Exception as exc:
        logger.error(f"Error verifying PMKID: {str(exc)}")
        return False


