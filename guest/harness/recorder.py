"""Event recorder of the sandboxed plugin process.

Events are written as JSON lines to a pipe owned by the supervisor. Repeated events with the
same key are collapsed into a counter so a hot hook cannot flood the channel.
"""

import json
import os
import sys
import threading
import time

MAX_SAMPLES_PER_KEY = 3
MAX_EVENTS = 20000
MAX_STR = 400

_lock = threading.RLock()
_local = threading.local()


def summarize(value, depth=0):
    """Turns any value into a short JSON-safe description."""
    try:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return value if len(value) <= MAX_STR else value[:MAX_STR] + f"...[{len(value)}]"
        if isinstance(value, (bytes, bytearray, memoryview)):
            raw = bytes(value)
            return {"bytes": len(raw), "head": raw[:64].hex()}
        describe = getattr(value, "_ps_describe", None)
        if describe is not None:
            return describe()
        if depth < 2 and isinstance(value, (list, tuple, set, frozenset)):
            items = list(value)
            return [summarize(v, depth + 1) for v in items[:8]] + ([f"...[{len(items)}]"] if len(items) > 8 else [])
        if depth < 2 and isinstance(value, dict):
            return {str(k)[:80]: summarize(v, depth + 1) for k, v in list(value.items())[:12]}
        if callable(value):
            return f"<callable {getattr(value, '__qualname__', type(value).__name__)}>"
        return f"<{type(value).__name__}>"
    except Exception:
        return "<unprintable>"


class Recorder:
    def __init__(self, fd, plugin_roots):
        self._out = os.fdopen(fd, "w", buffering=1, encoding="utf-8", errors="replace")
        self._roots = tuple(plugin_roots)
        self._counts = {}
        self._written = 0
        self._start = time.monotonic()
        self.phase = "init"

    def is_plugin_file(self, filename):
        if not filename:
            return False
        if filename.startswith(self._roots):
            return True
        return filename.startswith("<") and not filename.startswith(("<frozen", "<plugscope"))

    def site(self, skip=2):
        """Returns 'file:line' of the innermost plugin frame on the current stack, or None."""
        try:
            frame = sys._getframe(skip)
        except ValueError:
            return None
        depth = 0
        while frame is not None and depth < 60:
            filename = frame.f_code.co_filename
            if self.is_plugin_file(filename):
                return f"{os.path.basename(filename)}:{frame.f_lineno}"
            frame = frame.f_back
            depth += 1
        return None

    def event(self, kind, key=None, force=False, **data):
        if getattr(_local, "busy", False):
            return
        _local.busy = True
        try:
            key = (kind, key if key is not None else data.get("target", data.get("name", "")))
            with _lock:
                count = self._counts.get(key, 0) + 1
                self._counts[key] = count
                if self._written >= MAX_EVENTS:
                    return
                if count > MAX_SAMPLES_PER_KEY and not force:
                    if count in (10, 100, 1000, 10000):
                        self._write({"kind": "count", "of": kind, "key": str(key[1])[:200], "count": count})
                    return
                record = {
                    "kind": kind,
                    "t": round(time.monotonic() - self._start, 3),
                    "phase": self.phase,
                    "site": data.pop("site", None) or self.site(3),
                }
                for k, v in data.items():
                    # Recovered code is kept in full (up to 64 KB): it is often the real payload.
                    record[k] = v[:65536] if k == "source" and isinstance(v, str) else summarize(v)
                self._write(record)
        except Exception:
            pass
        finally:
            _local.busy = False

    def _write(self, record):
        self._written += 1
        try:
            self._out.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except Exception:
            pass

    @staticmethod
    def busy():
        return getattr(_local, "busy", False)

    @staticmethod
    def quiet():
        """Context manager that suppresses recording of harness-internal activity."""
        return _Quiet()


class _Quiet:
    def __enter__(self):
        self._prev = getattr(_local, "busy", False)
        _local.busy = True

    def __exit__(self, *exc):
        _local.busy = self._prev
        return False


R = None


def init(fd, plugin_roots):
    global R
    R = Recorder(fd, plugin_roots)
    return R
