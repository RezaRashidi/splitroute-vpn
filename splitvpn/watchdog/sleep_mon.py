"""Systemd-logind PrepareForSleep & delay-inhibitor listener with wakeup pipe."""

from __future__ import annotations

import collections
import contextlib
import os
import threading
from typing import Any


_LOGIND = ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager")


def _safe_close(fd: int | None) -> None:
    if fd is not None:
        with contextlib.suppress(OSError):
            os.close(fd)


class SleepMonitor:
    """Watches org.freedesktop.login1 PrepareForSleep and holds a delay inhibit lock."""

    def __init__(self) -> None:
        self.wake_fd, self._w_fd = os.pipe()
        os.set_blocking(self.wake_fd, False)
        self._lock, self._events = threading.Lock(), collections.deque()
        self._loop, self._inhibit_fd, self._thread, self.available = None, None, None, False

    def _release(self) -> None:
        _safe_close(self._inhibit_fd)
        self._inhibit_fd = None

    def _acquire_inhibit(self, bus: Any, Gio: Any, GLib: Any) -> None:
        self._release()
        try:
            _res, fds = bus.call_with_unix_fd_list_sync(*_LOGIND, "Inhibit", GLib.Variant("(ssss)", ("sleep", "SplitRoute VPN", "Pause VPNs before suspend", "delay")), GLib.VariantType("(h)"), Gio.DBusCallFlags.NONE, 2000, None, None)
            stolen = fds.steal_fds() if fds else []
            self._inhibit_fd = stolen[0] if stolen else None
        except Exception:
            self._inhibit_fd = None

    def start(self) -> bool:
        ready = threading.Event()

        def _run() -> None:
            try:
                from gi.repository import Gio, GLib
                bus, self._loop = Gio.bus_get_sync(Gio.BusType.SYSTEM, None), GLib.MainLoop()
                self._acquire_inhibit(bus, Gio, GLib)

                def _on_sig(_c: Any, _s: Any, _p: Any, _i: Any, _sig: Any, params: Any) -> None:
                    sleeping = bool(params.unpack()[0])
                    ev = threading.Event() if sleeping else None
                    with self._lock:
                        self._events.append(("sleep" if sleeping else "wake", ev))
                    with contextlib.suppress(OSError):
                        os.write(self._w_fd, b"s" if sleeping else b"w")
                    if sleeping and ev:
                        ev.wait(timeout=3.5)
                        self._release()
                    elif not sleeping:
                        self._acquire_inhibit(bus, Gio, GLib)

                bus.signal_subscribe(_LOGIND[0], _LOGIND[2], "PrepareForSleep", _LOGIND[1], None, Gio.DBusSignalFlags.NONE, _on_sig)
                self.available = True
                ready.set()
                self._loop.run()
            except Exception:
                self.available = False
                ready.set()
            finally:
                self._release()

        self._thread = threading.Thread(target=_run, daemon=True, name="splitvpn-sleep-mon")
        self._thread.start()
        ready.wait(timeout=1.5)
        return self.available

    def drain_events(self) -> list[tuple[str, threading.Event | None]]:
        with contextlib.suppress(OSError):
            while os.read(self.wake_fd, 4096):
                pass
        with self._lock:
            out = list(self._events)
            self._events.clear()
        return out

    def stop(self) -> None:
        if self._loop:
            with contextlib.suppress(Exception):
                from gi.repository import GLib
                GLib.idle_add(self._loop.quit)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        for fd in (self._inhibit_fd, self.wake_fd, self._w_fd):
            _safe_close(fd)
        self._inhibit_fd = None
