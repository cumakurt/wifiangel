"""Clean up only resources changed by this session."""

from __future__ import annotations

import subprocess
import sys

from cleanup import remove_evil_twin_nat, remove_mitm_nat


def stop_scan(app) -> bool:
    app.scanning = False
    worker = getattr(app, "scan_thread", None)
    if worker is not None:
        worker.join(timeout=6)
        if worker.is_alive():
            app.console.print("[error]Background work is still stopping. Please wait.[/]")
            return False
        app.scan_thread = None
    return True


def has_pending_restore(app):
    return bool(
        getattr(app, "_lab_nat_pending", False)
        or getattr(app, "_mitm_out_iface", None)
        or getattr(app.wifi_adapter, "pending_restore", None)
    )


def _release_resources(app, problems):
    def attempt(name, action, *, retry=False):
        for index in range(2 if retry else 1):
            try:
                action()
                return True
            except (
                RuntimeError,
                OSError,
                ValueError,
                subprocess.SubprocessError,
                KeyboardInterrupt,
            ) as exc:
                if (
                    retry
                    and index == 0
                    and not isinstance(exc, (KeyboardInterrupt, PermissionError, ValueError))
                ):
                    app.logger.warning("Retrying recovery of %s after %s", name, exc)
                    continue
                problems.append(name)
                app.logger.error(f"Failed to restore {name}: {exc}")
                return False

    runner = getattr(app, "command_runner", None)
    if runner is not None:
        attempt("child processes", runner.close, retry=True)
    if getattr(app, "dry_run", False):
        if has_pending_restore(app):
            problems.append("live resources pending in rehearsal")
        return
    _restore_live(app, attempt)


def _restore_live(app, attempt):
    if getattr(app, "_lab_nat_pending", False) and attempt("lab firewall", remove_evil_twin_nat):
        app._lab_nat_pending = False
    out = getattr(app, "_mitm_out_iface", None)
    if out and attempt("session firewall", lambda: remove_mitm_nat(out_iface=out)):
        app._mitm_out_iface = None
    if getattr(app.wifi_adapter, "pending_restore", None):
        attempt("adapter state", app.wifi_adapter.restore_session, retry=True)


def cleanup_and_exit(app, exit_code: int = 0) -> None:
    previous = getattr(app, "_cleanup_exit_code", None)
    if isinstance(previous, int):
        sys.exit(int(previous or exit_code))
    problems = []
    if getattr(app, "_recovery_failed", False):
        problems.append("earlier recovery error")
    try:
        if not stop_scan(app):
            problems.append("background work")
    except (RuntimeError, OSError, KeyboardInterrupt) as exc:
        problems.append("background work")
        app.logger.error("Background shutdown failed: %s", exc)

    _release_resources(app, problems)
    if not problems:
        app.logger.info("Session resources released")
    if close := getattr(app.logger, "close", None):
        try:
            close()
        except (OSError, KeyboardInterrupt):
            problems.append("session log")
    _finish_exit(app, problems, exit_code)


def _finish_exit(app, problems, exit_code):
    status = int(exit_code or bool(problems))
    try:
        if problems:
            app.console.print("[error]Cleanup incomplete · " + ", ".join(problems) + "[/]")
        else:
            app.console.print("[success]Cleanup completed.[/]")
    except (OSError, KeyboardInterrupt):
        status = status or 1
    # Failed recovery stays eligible for a later explicit retry.
    if not problems:
        app._cleanup_exit_code = status
    sys.exit(status)
