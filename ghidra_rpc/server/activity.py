"""What the daemon is doing right now, readable without the handler lock.

Every command handler runs under ``main._HANDLER_LOCK``, so while one long
command (a big ``load``, ``analyze``, ``decompile-all``) runs, every other
command queues behind it.  ``ping`` is answered outside that lock and reports
``snapshot()``, so callers can tell a busy daemon from a hung one.

Only plain Python values live here: ``snapshot()`` must never call into Ghidra,
because ``ping`` doubles as the liveness check and has to answer at once.  Long
handlers publish their own progress through ``update_progress()``.

It also carries the opposite signal: when the daemon is told to stop, it waits
for the running command, so long handlers poll ``stop_requested()`` or
``check_stop()`` between steps and end early.
"""

from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_current: dict | None = None
_waiting = 0
_stop_event: threading.Event | None = None


class DaemonStopping(RuntimeError):
    """A command was refused or cut short because the daemon is stopping."""


def set_stop_event(event: threading.Event) -> None:
    """Use *event* (set when the daemon is told to stop) for ``stop_requested()``."""
    global _stop_event
    _stop_event = event


def stop_requested() -> bool:
    """True once the daemon has been told to stop."""
    return _stop_event is not None and _stop_event.is_set()


def check_stop() -> None:
    """Raise ``DaemonStopping`` once the daemon has been told to stop."""
    if stop_requested():
        raise DaemonStopping("The daemon is stopping, so this command was not completed.")


def wait_start() -> None:
    """Count a request that is about to wait for the handler lock."""
    global _waiting
    with _lock:
        _waiting += 1


def begin(cmd: str, args: dict) -> None:
    """Record that *cmd* now holds the handler lock (call after acquiring it,
    and after ``wait_start()``)."""
    global _current, _waiting
    binary = (args.get("binary") or args.get("path")) if isinstance(args, dict) else None
    with _lock:
        _waiting = max(0, _waiting - 1)
        _current = {
            "cmd": cmd,
            "binary": binary if isinstance(binary, str) and binary else None,
            "started": time.time(),
            "progress": None,
        }


def end() -> None:
    """Clear the running command (call before releasing the handler lock)."""
    global _current
    with _lock:
        _current = None


def update_progress(**fields) -> None:
    """Merge *fields* into the running command's ``progress`` dict.

    ``None`` values are dropped.  A no-op when no command is running.
    """
    with _lock:
        if _current is None:
            return
        progress = dict(_current["progress"] or {})
        progress.update({k: v for k, v in fields.items() if v is not None})
        _current["progress"] = progress


def snapshot() -> dict | None:
    """Return the running command, or ``None`` when the daemon is idle.

    Shape: ``{cmd, binary, elapsed_s, waiting, progress}`` -- ``waiting`` is
    how many other requests are queued behind it; ``progress`` is whatever the
    handler published (``None`` if nothing).
    """
    with _lock:
        if _current is None:
            return None
        return {
            "cmd":       _current["cmd"],
            "binary":    _current["binary"],
            "elapsed_s": round(time.time() - _current["started"], 1),
            "waiting":   _waiting,
            "progress":  dict(_current["progress"]) if _current["progress"] else None,
        }


def reset() -> None:
    """Forget all state (tests only)."""
    global _current, _waiting, _stop_event
    with _lock:
        _current = None
        _waiting = 0
        _stop_event = None
