"""REL-11: is the collector alive AND scanning?

The long-running collector records, in one small file under /var/lib/netmon:
  - every poller tick, with the tick's error (or none);
  - every SUCCESSFUL full scan (not a failed one, not a light capture pass).

The check-in reports AGES in seconds, computed here on the box's own clock, so a
box whose clock is off does not look stale to the dashboard. "Alive but not
scanning" (database down, every scan failing) shows as a recent tick with an
error and an old last successful scan.

Best-effort: a write that fails (full disk) never costs the poller a tick.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import structlog

log = structlog.get_logger(__name__)


def _path() -> Path:
    return Path(os.environ.get("NETMON_STATE_DIR", "/var/lib/netmon")) / "collector-status.json"


def _read() -> dict:
    try:
        data = json.loads(_path().read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write(data: dict) -> None:
    p = _path()
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")   # the poller and a run-scan may both write
    try:
        tmp.write_text(json.dumps(data))
        os.replace(tmp, p)
    except Exception as exc:  # noqa: BLE001 — best-effort
        log.debug("liveness write failed", error=str(exc))


def record_tick(error: str | None = None) -> None:
    """One poller tick (or one wait for the database), and how it went."""
    data = _read()
    data["tickAt"] = time.time()
    data["tickError"] = (error or None) and str(error)[:200]
    _write(data)


def record_scan_ok() -> None:
    """A full scan completed without error."""
    data = _read()
    data["okScanAt"] = time.time()
    data["scanError"] = None
    _write(data)


def record_scan_failed(error: str) -> None:
    """A full scan ended with an error: the cause of an old last successful scan."""
    data = _read()
    data["scanError"] = str(error)[:200]
    _write(data)


def report(now: float | None = None) -> dict:
    """{lastTickAgeSec, lastTickError, lastOkScanAgeSec} for the check-in; ages are
    None when never recorded."""
    data = _read()
    t = time.time() if now is None else now

    def age(key: str) -> int | None:
        v = data.get(key)
        return max(0, int(t - v)) if isinstance(v, (int, float)) else None

    err = data.get("tickError")
    serr = data.get("scanError")
    return {
        "lastTickAgeSec": age("tickAt"),
        "lastTickError": err if isinstance(err, str) and err else None,
        "lastOkScanAgeSec": age("okScanAt"),
        "lastScanError": serr if isinstance(serr, str) and serr else None,
    }
