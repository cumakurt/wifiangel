"""Watch the adapter's nl80211 state and report useful transitions.

Scan and attack flows assume the interface stays in monitor mode. A small,
stoppable monitor makes an unexpected drop observable instead of silent.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from threading import Event, Lock, Thread, current_thread
from typing import Callable, Optional

_HISTORY_LIMIT = 20
_STOP_TIMEOUT = 1.0


@dataclass(frozen=True)
class AdapterState:
    interface: str
    mode: Optional[str]
    present: bool


@dataclass(frozen=True)
class AdapterTransition:
    timestamp: float
    kind: str
    state: AdapterState


def read_adapter_state(adapter, interface: str) -> AdapterState:
    """Probe one interface; an absent or unreadable interface is not present.

    Probe failures are deliberately reported as absent: during a live scan an
    unreadable adapter is just as unusable as a removed one, and callers must
    stop rather than assume monitor mode still holds.
    """
    try:
        mode = adapter.get_interface_type(interface)
    except Exception:  # The watchdog must never take down the scan thread.
        mode = None
    return AdapterState(interface=interface, mode=mode, present=mode is not None)


def _transition(previous: AdapterState, current: AdapterState) -> Optional[str]:
    if previous.present and not current.present:
        return "lost"
    if not previous.present and current.present:
        return "recovered"
    if previous.present and current.present:
        was_monitor = previous.mode == "monitor"
        is_monitor = current.mode == "monitor"
        if was_monitor and not is_monitor:
            return "mode_changed"
        if not was_monitor and is_monitor:
            return "recovered"
    return None


class AdapterWatchdog:
    """Poll an adapter on a daemon thread and report state transitions."""

    def __init__(
        self,
        adapter,
        interface: str,
        *,
        interval_seconds: float = 5.0,
        on_change: Optional[Callable[[AdapterTransition], None]] = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.adapter = adapter
        self.interface = interface
        self.interval_seconds = max(0.05, float(interval_seconds))
        self.on_change = on_change
        self.clock = clock
        self._stop = Event()
        self._lock = Lock()
        self._history: deque[AdapterTransition] = deque(maxlen=_HISTORY_LIMIT)
        self._last: Optional[AdapterState] = None
        self._thread: Optional[Thread] = None

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            thread = Thread(
                target=self._run,
                name=f"adapter-watchdog:{self.interface}",
                daemon=True,
            )
            self._thread = thread
        thread.start()

    def stop(self, *, timeout: float = _STOP_TIMEOUT) -> None:
        self._stop.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread is not current_thread() and thread.is_alive():
            thread.join(timeout=timeout)

    def poll_once(self) -> AdapterState:
        state = read_adapter_state(self.adapter, self.interface)
        with self._lock:
            previous = self._last
            self._last = state
        if previous is not None:
            kind = _transition(previous, state)
            if kind is not None:
                transition = AdapterTransition(timestamp=self.clock(), kind=kind, state=state)
                with self._lock:
                    self._history.append(transition)
                if self.on_change is not None:
                    self.on_change(transition)
        return state

    def history(self) -> tuple[AdapterTransition, ...]:
        with self._lock:
            return tuple(self._history)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                # poll_once already tolerates probe errors; this guard only keeps
                # an unexpected callback failure from killing the daemon thread.
                pass
            if self._stop.wait(self.interval_seconds):
                break
