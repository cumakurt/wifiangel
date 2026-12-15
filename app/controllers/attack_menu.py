"""Attack-related menu controllers."""

from __future__ import annotations

import subprocess

from rich.prompt import Prompt

from app.i18n import current_language, t
from app.services.runtime_helpers import selected_network_record
from app.ui import render_menu_panel, target_banner
from app.services.tools.technical_service import run_hashcat_job_manager
from wifi.playbook import recommend_assessment

# Attack options that require the capture radio to stay in monitor mode.
# Dictionary cracking (4) reads files; Evil Twin (7), MITM (8) and the SAE lab
# (13) manage the adapter themselves, so they are intentionally not listed.
_MONITOR_REQUIRED = {"1", "2", "3", "5", "6", "11"}


def _ensure_monitor_mode(app, choice: str) -> bool:
    """Refuse capture-only modules unless the radio is actually monitoring."""
    if choice not in _MONITOR_REQUIRED:
        return True
    try:
        if app.wifi_adapter.is_monitor_mode(app.interface_name):
            return True
    except (OSError, RuntimeError) as exc:
        app.logger.warning("Adapter mode probe failed: %s", exc)
        return True
    app.console.print("[warning]Monitor mode is required for this module.[/]")
    app.console.print("[info]Enabling monitor mode automatically...[/]")
    if not app.start_monitor_mode():
        app.console.print("[error]Could not enable monitor mode; module not started.[/]")
        return False
    return True


def _sae_menu(app) -> None:
    """Choose between passive SAE capture and the local downgrade lab."""
    from app.services.attacks.sae_flow import run_sae_attack, run_sae_downgrade_lab

    while True:
        language = current_language(app)
        render_menu_panel(
            app.console,
            heading=t("WPA3/SAE lab", language=language),
            items=[
                ("1", t("Passive SAE/PMKID capture", language=language)),
                ("2", t("Transition downgrade lab (local AP)", language=language)),
                ("0", t("Back", language=language)),
            ],
        )
        choice = Prompt.ask(
            f"[heading]{t('Option', language=language)}[/]", console=app.console
        )
        if choice == "0":
            return
        if choice == "1":
            # The passive capture needs the radio in monitor mode; use the
            # handshake key because "13" is deliberately not in the gate set
            # (the downgrade lab manages the adapter itself).
            if _ensure_monitor_mode(app, "3"):
                run_sae_attack(app)
            return
        if choice == "2":
            run_sae_downgrade_lab(app)
            return
        app.console.print("[warning]Choose a listed number.[/]")


def run_attack_menu(app) -> None:
    while True:
        language = current_language(app)
        record = selected_network_record(app)
        playbook = None
        if record:
            bssid, network = record
            playbook = recommend_assessment(network)
            target_banner(app.console, str(network["ssid"]), bssid, playbook)
        elif app.selected_network:
            app.selected_network = None

        render_menu_panel(
            app.console,
            heading=t("Attack techniques", language=language),
            items=[
                ("1", t("WPA / WPA2 / WPA3 handshake capture", language=language)),
                ("2", t("Deauthentication attack", language=language)),
                ("3", t("PMKID capture", language=language)),
                ("4", t("Dictionary attack", language=language)),
                ("5", t("Hybrid (handshake + PMKID)", language=language)),
                ("6", t("WPS attack", language=language)),
                ("7", t("Evil twin lab", language=language)),
                ("8", t("Man-in-the-middle toolkit", language=language)),
                ("9", t("Hashcat job manager", language=language)),
                ("10", t("EAP lab AP (hostapd)", language=language)),
                ("11", t("WEP PTW / ARP replay", language=language)),
                ("12", t("EAP/MSCHAPv2 lab capture + crack", language=language)),
                ("13", t("WPA3/SAE capture + downgrade lab", language=language)),
                ("0", t("Back to main menu", language=language)),
            ],
        )

        choice = Prompt.ask(
            f"[heading]{t('Option', language=language)}[/]", console=app.console
        )
        actions = {
            "1": app.capture_handshake,
            "2": app.show_deauth_menu,
            "3": app.pmkid_attack,
            "4": app.dictionary_attack,
            "5": app.hybrid_attack,
            "6": app.wps_attack,
            "7": app.evil_twin_attack,
            "8": app.mitm_attack,
            "9": lambda: run_hashcat_job_manager(app),
            "10": app.eap_lab_ap,
            "11": app.wep_attack,
            "12": app.eap_mschapv2_attack,
            "13": lambda: _sae_menu(app),
        }
        if choice == "0":
            app.current_menu = "main"
            return
        action = actions.get(choice)
        if action is None:
            app.console.print("[warning]Choose a listed number.[/]")
            continue
        if not _ensure_monitor_mode(app, choice):
            continue
        try:
            action()
        except (OSError, ValueError, RuntimeError, AttributeError, subprocess.SubprocessError) as exc:
            app.logger.error("Attack module %s failed: %s", choice, exc)
            app.console.print("[error]Attack module unavailable. See the session log.[/]")


def run_deauth_menu(app) -> None:
    while True:
        language = current_language(app)
        render_menu_panel(
            app.console,
            heading=t("Deauthentication", language=language),
            items=[
                ("1", t("Broadcast: all associated clients", language=language)),
                ("2", t("Single client MAC", language=language)),
                ("0", t("Back", language=language)),
            ],
        )

        choice = Prompt.ask(
            f"[heading]{t('Option', language=language)}[/]", console=app.console
        )
        actions = {"1": app.deauth_all_clients, "2": app.deauth_single_client}
        if choice == "0":
            break
        action = actions.get(choice)
        if action is None:
            app.console.print("[warning]Choose a listed number.[/]")
            continue
        try:
            action()
        except (OSError, ValueError, RuntimeError, AttributeError, subprocess.SubprocessError) as exc:
            app.logger.error("Deauth module %s failed: %s", choice, exc)
            app.console.print("[error]Deauth module unavailable. See the session log.[/]")
