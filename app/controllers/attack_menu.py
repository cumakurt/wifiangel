"""Attack-related menu controllers."""

from __future__ import annotations

from rich.prompt import Prompt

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
        render_menu_panel(
            app.console,
            heading="WPA3/SAE lab",
            items=[
                ("1", "Passive SAE/PMKID capture"),
                ("2", "Transition downgrade lab (local AP)"),
                ("0", "Back"),
            ],
        )
        choice = Prompt.ask("[heading]Option[/]")
        if choice == "0":
            return
        if choice == "1":
            if _ensure_monitor_mode(app, "13"):
                run_sae_attack(app)
            return
        if choice == "2":
            run_sae_downgrade_lab(app)
            return
        app.console.print("[warning]Choose a listed number.[/]")


def run_attack_menu(app) -> None:
    while True:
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
            heading="Attack techniques",
            items=[
                ("1", "WPA / WPA2 / WPA3 handshake capture"),
                ("2", "Deauthentication attack"),
                ("3", "PMKID capture"),
                ("4", "Dictionary attack"),
                ("5", "Hybrid (handshake + PMKID)"),
                ("6", "WPS attack"),
                ("7", "Evil twin lab"),
                ("8", "Man-in-the-middle toolkit"),
                ("9", "Hashcat job manager"),
                ("10", "EAP lab AP (hostapd)"),
                ("11", "WEP PTW / ARP replay"),
                ("12", "EAP/MSCHAPv2 lab capture + crack"),
                ("13", "WPA3/SAE capture + downgrade lab"),
                ("0", "Back to main menu"),
            ],
        )

        choice = Prompt.ask("[heading]Option[/]")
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
        if action:
            if _ensure_monitor_mode(app, choice):
                action()


def run_deauth_menu(app) -> None:
    while True:
        render_menu_panel(
            app.console,
            heading="Deauthentication",
            items=[
                ("1", "Broadcast: all associated clients"),
                ("2", "Single client MAC"),
                ("0", "Back"),
            ],
        )

        choice = Prompt.ask("[heading]Option[/]")
        actions = {"1": app.deauth_all_clients, "2": app.deauth_single_client}
        if choice == "0":
            break
        action = actions.get(choice)
        if action:
            action()
