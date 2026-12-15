"""Small wrapper around system commands.

The project runs as root and talks to many Linux networking tools. Keeping
subprocess handling behind one object makes dry-runs, logging and tests much
easier without changing every feature at once.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Iterable, Mapping, Optional, Sequence, Union

_PROCESS_WAIT_TIMEOUT = 2.0
_JOURNAL_LIMIT = 200


Command = Union[Sequence[str], str]


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass(frozen=True)
class RecordedCommand:
    """One argv captured during a dry-run rehearsal."""

    args: tuple[str, ...]
    reason: str


class CommandRunner:
    """Execute external commands through a single, testable boundary."""

    def __init__(self, dry_run: bool = False, logger=None, default_timeout: float | None = None):
        self.logger = logger
        # Applied to one-shot calls that do not pass their own timeout, so a
        # stalled tool cannot hang a menu forever.
        self.default_timeout = default_timeout
        self._children = set()
        self._lock = Lock()
        self._dry_run = bool(dry_run)
        self._journal: deque[RecordedCommand] = deque(maxlen=_JOURNAL_LIMIT)

    @property
    def dry_run(self) -> bool:
        with self._lock:
            return self._dry_run

    def set_dry_run(self, enabled: bool) -> None:
        with self._lock:
            self._dry_run = bool(enabled)

    def recorded(self) -> tuple[RecordedCommand, ...]:
        """Commands captured while dry-run was active, oldest first."""
        with self._lock:
            return tuple(self._journal)

    def clear_journal(self) -> None:
        with self._lock:
            self._journal.clear()

    def which(self, command: str) -> Optional[str]:
        return shutil.which(command)

    def run(
        self,
        command: Command,
        *,
        capture_output: bool = False,
        text: bool = True,
        stdout=None,
        stderr=None,
        input: Union[str, bytes, None] = None,
        timeout: Optional[float] = None,
        check: bool = False,
    ) -> CommandResult:
        args = self._normalize(command)
        self._log("debug", f"run: {args[0]}")

        if self.dry_run:
            self._record(args, "run")
            return CommandResult(args=args, returncode=0, dry_run=True)

        run_kwargs = {
            "capture_output": capture_output,
            "text": text,
            "stdout": stdout,
            "stderr": stderr,
            "timeout": timeout if timeout is not None else self.default_timeout,
            "check": check,
        }
        if input is None:
            run_kwargs["stdin"] = subprocess.DEVNULL
        else:
            run_kwargs["input"] = input

        completed = subprocess.run(list(args), **run_kwargs)
        return CommandResult(
            args=args,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )

    def check_output(
        self,
        command: Command,
        *,
        stderr=None,
        text: bool = True,
        timeout: Optional[float] = None,
    ) -> str:
        args = self._normalize(command)
        self._log("debug", f"check_output: {args[0]}")

        if self.dry_run:
            self._record(args, "check_output")
            return ""

        effective_timeout = timeout if timeout is not None else self.default_timeout
        output = subprocess.check_output(
            list(args), stderr=stderr, text=text, timeout=effective_timeout
        )
        return output

    def popen(
        self,
        command: Command,
        *,
        stdout=None,
        stderr=None,
        text: Optional[bool] = None,
        universal_newlines: Optional[bool] = None,
        bufsize: int = -1,
        env: Optional[Mapping[str, str]] = None,
    ) -> Optional[subprocess.Popen]:
        args = self._normalize(command)
        self._log("debug", f"popen: {args[0]}")

        if self.dry_run:
            self._record(args, "popen")
            return None

        kwargs = {
            "stdin": subprocess.DEVNULL,
            "stdout": stdout,
            "stderr": stderr,
            "bufsize": bufsize,
            "env": env,
        }
        if text is not None:
            kwargs["text"] = text
        if universal_newlines is not None:
            kwargs["universal_newlines"] = universal_newlines

        proc = subprocess.Popen(list(args), **kwargs)
        with self._lock:
            self._children = {p for p in self._children if p.poll() is None}
            self._children.add(proc)
        return proc

    def kill_processes(self, process_names: Iterable[str], *, force: bool = True) -> None:
        """Only signal live child handles created by this runner."""
        names = set(process_names)
        if names:
            self._stop_children(names, force)

    def close(self) -> None:
        """Try every owned child, retaining failed handles for a later retry."""
        self._stop_children(None, True)

    def _stop_children(self, names: set[str] | None, force: bool) -> None:
        with self._lock:
            children = list(self._children)
        failures = 0
        for child in children:
            if names is not None and Path(child.args[0]).name not in names:
                continue
            try:
                if child.poll() is None:
                    if force:
                        terminate_process(child)
                    else:
                        child.terminate()
                if child.poll() is not None:
                    with self._lock:
                        self._children.discard(child)
                elif force:
                    failures += 1
            except (OSError, subprocess.SubprocessError):
                failures += 1
        if failures:
            raise RuntimeError(f"Could not confirm termination of {failures} session process(es)")

    def set_wireless_channel(self, interface: str, channel: int | str) -> CommandResult:
        channel_s = str(channel)
        result = self.run(
            ["iw", "dev", interface, "set", "channel", channel_s],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.ok or result.dry_run:
            return result
        return self.run(
            ["iwconfig", interface, "channel", channel_s],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _record(self, args: tuple[str, ...], reason: str) -> None:
        # Rehearsal logging is intentional here: the operator reviews the journal
        # to see exactly what a real run would have executed.
        self._log("info", f"dry-run {reason}: {self.format(args)}")
        with self._lock:
            self._journal.append(RecordedCommand(args=args, reason=reason))

    def _normalize(self, command: Command) -> tuple[str, ...]:
        if isinstance(command, str):
            return tuple(shlex.split(command))
        return tuple(str(part) for part in command)

    def _log(self, level: str, message: str) -> None:
        if self.logger and hasattr(self.logger, level):
            getattr(self.logger, level)(message)

    @staticmethod
    def format(command: Sequence[str]) -> str:
        return " ".join(shlex.quote(str(part)) for part in command)


def terminate_process(process: Optional[subprocess.Popen], *, timeout: float = _PROCESS_WAIT_TIMEOUT) -> None:
    """Terminate a child process without leaking zombies."""
    if process is None:
        return
    try:
        if process.poll() is not None:
            return
        process.terminate()
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=1)
        except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
            # Best-effort cleanup: a killed child that still will not reap must
            # not raise out of a caller's finally block.
            process.poll()
    except ProcessLookupError:
        process.poll()
