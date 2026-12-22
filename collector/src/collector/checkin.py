"""Outbound dashboard check-in (control plane).

The box NEVER accepts inbound connections. On a timer it POSTs to the dashboard
with its enrollment token, reports its agent + applied-config version + self-health
metrics (CPU/RAM/disk/OS/uptime), then:
  - applies any newer desired config (SNMP strings, scan interval) by rewriting
    /etc/netmon/netmon.env — which takes effect on the next collector restart;
  - runs any queued commands (run-scan / upload-now / update)
    and reports each result back.

Exit codes the host wrapper (netmon-checkin.sh) acts on:
  10 — config changed: recreate the collector so it loads the new env.
  11 — a dashboard "update" command was queued: the agent can't rebuild itself
       (it runs inside the container being replaced), so the host runs the code
       update afterwards. 11 also implies the config-recreate of 10, so a config
       push + update in the same cycle both take effect.
  12 — a HOST-LEVEL maintenance action was queued (restart / rebuild / reboot /
       rollback). The agent can't perform these from inside the container, so it
       records the request to /var/lib/netmon/host-action-request (a shared
       host<->container bind mount) and the host wrapper drains + executes it via
       scripts/host-action.sh after this check-in. 12 also implies the
       config-recreate of 10. These are state-changing + privileged; the
       dashboard gates each behind explicit confirm + approval + audit.
The watchdog/auto-update machinery auto-rolls-back a bad restart or update.
HTTP uses the stdlib only — no new dependency.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

import structlog

from . import __version__, liveness
from . import egress as egress_mod
from . import host_metrics as host_metrics_mod
from . import uploader as uploader_mod
from .config import get_settings
from .db import list_scan_runs
from .logging_setup import audit
from .transport_guard import open_authenticated

log = structlog.get_logger(__name__)

ENV_FILE = Path("/etc/netmon/netmon.env")
APPLIED_VERSION_FILE = Path("/var/lib/netmon/applied-config-version")
TOKEN_FILE = Path("/var/lib/netmon/enroll-token")
# Drained + executed on the HOST by netmon-checkin.sh -> scripts/host-action.sh.
# /var/lib/netmon is a shared host<->container bind mount, so this file is our
# one-way IPC for actions the in-container agent can't perform itself.
HOST_ACTION_FILE = Path("/var/lib/netmon/host-action-request")
# CON-7 (host shell): when a full-shell (mode=full) session is claimed, we append
# "<sid>\t<nonce>" here. netmon-console-poll.sh drains it right after this poll
# returns and launches scripts/netmon-host-console.py — a HOST-side PTY server the
# container's console-session bridges to over a Unix socket, so "Full shell" is the
# real host root, not the container. Same shared-bind-mount IPC as HOST_ACTION_FILE.
HOST_CONSOLE_REQUEST_FILE = Path("/var/lib/netmon/host-console-request")
EXIT_CONFIG_CHANGED = 10
EXIT_UPDATE_REQUESTED = 11
EXIT_HOST_ACTION = 12
# SEC-16: the dashboard decommissioned this box (deleted or refused); the host
# wrapper stops the stack and removes the timers (scripts/netmon-checkin.sh).
EXIT_DECOMMISSIONED = 13

# Baked-in default dashboard URL (public hostname, not a secret). Used when
# NETMON_DASHBOARD_URL is unset OR blank, so a box can never silently fail to
# phone home just because provisioning left the URL empty. Only matters when a
# credential (bootstrap key or enroll token) is also present — an SFTP-only box
# with no key still no-ops at the "not enrolled" step.
# No org URL is baked into the public repo. The dashboard URL is provided per
# deployment via NETMON_DASHBOARD_URL (set by the dashboard-generated installer
# or site provisioning); an unconfigured box just skips check-in (logged).
DEFAULT_DASHBOARD_URL = ""


def _post_status(url: str, token: str | None, body: dict) -> tuple[dict | None, int | None]:
    """Like _post, but also returns the HTTP status when the server answered.

    (payload, status): payload is the parsed JSON on 2xx else None; status is the
    HTTP code whenever the server RESPONDED (2xx or an HTTPError like 401/409),
    and None when the request never completed (DNS/TCP/timeout). The distinction
    is what the enroll self-heal keys on — a 401 is a fact about our credential,
    a timeout is a fact about the network, and reacting to the wrong one would
    wipe a healthy box's token during an outage.
    """
    data = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        # transport_guard: https only, no redirects (a refusal is logged below as a
        # request that never completed, so it can never look like a 401 or a 410).
        with open_authenticated(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8") or "{}"
            return json.loads(raw), resp.status
    except urllib.error.HTTPError as exc:
        log.warning("checkin http error", status=exc.code, url=url)
        # SEC-16: keep a 410's JSON body; it is how the dashboard says
        # "decommissioned" (a proxy's bare 410 carries no such body).
        global _LAST_ERROR_BODY
        _LAST_ERROR_BODY = None
        if exc.code == 410:
            try:
                parsed = json.loads(exc.read().decode("utf-8") or "null")
                _LAST_ERROR_BODY = parsed if isinstance(parsed, dict) else None
            except Exception:  # noqa: BLE001
                _LAST_ERROR_BODY = None
        return None, exc.code
    except Exception as exc:  # noqa: BLE001 — network is best-effort
        log.warning("checkin request failed", error=str(exc), url=url)
        return None, None


_LAST_ERROR_BODY: dict | None = None

# --- SEC-16: decommissioned by the dashboard -----------------------------------
# A deleted or refused box's token gets 410 { decommissioned: true }. On THREE
# consecutive check-ins saying so (persisted across runs, like the 401 counter, so
# one odd answer is never enough), the box writes a marker and exits 13; the host
# wrapper then stops the stack and removes the timers. Anything else resets the
# count: a 410 without that body (a proxy, a misrouted request) is not a verdict.
DECOMMISSION_COUNT_FILE = Path("/var/lib/netmon/decommission-count")
DECOMMISSIONED_MARKER = Path("/var/lib/netmon/decommissioned")
DECOMMISSION_THRESHOLD = 3


def _note_decommission(status: int | None) -> bool:
    """True when this check-in completes three consecutive decommissioned answers."""
    import time

    body = _LAST_ERROR_BODY if status == 410 else None
    if not (isinstance(body, dict) and body.get("decommissioned") is True):
        if _read_int_file(DECOMMISSION_COUNT_FILE) != 0:
            _write_int_file(DECOMMISSION_COUNT_FILE, 0)
        return False
    count = _read_int_file(DECOMMISSION_COUNT_FILE) + 1
    _write_int_file(DECOMMISSION_COUNT_FILE, count)
    log.warning("dashboard says this sensor is decommissioned", consecutive=count, threshold=DECOMMISSION_THRESHOLD)
    if count < DECOMMISSION_THRESHOLD:
        return False
    try:
        DECOMMISSIONED_MARKER.write_text(json.dumps({"at": time.time(), "consecutive": count}) + "\n")
    except Exception as exc:  # noqa: BLE001
        log.error("could not write the decommissioned marker", error=str(exc))
        return False
    audit("sensor_decommissioned", consecutive=count)
    return True


def _post(url: str, token: str | None, body: dict) -> dict | None:
    payload, _status = _post_status(url, token, body)
    return payload


# --- Result-delivery spool (Fable audit 01 #3: scheduled perf resilience) ----
# Scheduled perf results (iperf/speedtest/latency/webperf) are measured on a
# cadence, but the dashboard is regularly unreachable for short windows (every
# deploy restarts the web app; transient 5xx). A dropped result POST used to be
# lost silently for that whole interval. Instead, a failed result is spooled and
# re-delivered on a later check-in. The measurement's original startedAt is kept
# in the payload, so it lands in the correct time bucket — just later. We do NOT
# gate the schedulers on delivery: that would re-run expensive probes (speedtest
# burns bandwidth) every cycle during an outage. Spooling decouples "did we
# measure" from "did the dashboard receive it."
RESULT_SPOOL_DIR = Path("/var/lib/netmon/result-spool")
# Cap FILES so a long outage can't fill the disk. Batching a cycle into one file
# (below) only moved the horizon from ~7h to ~25h at a 3-minute check-in — still
# far short of the 8-day outage this work exists to record, and the end that gets
# evicted is the ONSET, which is the part an investigator needs. A spooled cycle
# is ~1-2 KB, so 3000 files is ~3-6 MB on a 256 GB field box: buy the ~6 days.
RESULT_SPOOL_MAX = 3000
RESULT_SPOOL_DRAIN_PER_RUN = 50  # bound redelivery files per check-in
RESULT_SPOOL_DRAIN_PAYLOADS = 200  # …and payloads: one file can now hold several
_result_spool_seq = 0

# A spool FILE holds one endpoint and one-or-more payloads. Single-payload files
# keep the original {"endpoint", "payload"} shape (so a rollback to an older
# collector can still drain them); a batch writes {"endpoint", "payloads": [...]}.
# The drain reads both. Batching matters for the outage case: the cap is on files,
# and one check-in cycle's latency probe is ~4 results. Spooled one-per-file at
# ~20 cycles/hour the old 500-file cap filled in ~7h and then dropped the OLDEST —
# i.e. a multi-day outage kept the tail and lost the ONSET, which is the part
# anyone investigating actually needs. One file per cycle plus the raised cap
# (RESULT_SPOOL_MAX above) carries ~6 days, which covers the 8-day incident's
# onset. (Beyond that, a downsampled outage-summary record would need a new
# dashboard endpoint — deliberately not built here.)


def _write_spool_file(path: Path, endpoint: str, payloads: list[dict]) -> None:
    """Write a spool file atomically — a partial write is never drained."""
    doc: dict = (
        {"endpoint": endpoint, "payload": payloads[0]}
        if len(payloads) == 1
        else {"endpoint": endpoint, "payloads": payloads}
    )
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(doc))
    tmp.replace(path)


def _spool_results(endpoint: str, payloads: list[dict]) -> None:
    """Persist result payloads that could not be POSTed, for later redelivery.
    Filenames sort oldest-first: a zero-padded ns timestamp orders across process
    restarts, an in-run counter breaks ties (clocks can be coarse)."""
    import time

    global _result_spool_seq
    if not payloads:
        return
    try:
        RESULT_SPOOL_DIR.mkdir(parents=True, exist_ok=True)
        existing = sorted(RESULT_SPOOL_DIR.glob("*.json"))
        # Enforce the cap: drop the oldest to make room (bounded disk use).
        for stale in existing[: max(0, len(existing) + 1 - RESULT_SPOOL_MAX)]:
            stale.unlink(missing_ok=True)
        _result_spool_seq += 1
        name = f"{time.time_ns():020d}-{_result_spool_seq:09d}.json"
        _write_spool_file(RESULT_SPOOL_DIR / name, endpoint, payloads)
    except Exception as exc:  # noqa: BLE001 — spooling is best-effort
        log.warning(
            "could not spool result", endpoint=endpoint, count=len(payloads), error=str(exc)
        )


def _spool_result(endpoint: str, payload: dict) -> None:
    """Spool a single result payload (see _spool_results)."""
    _spool_results(endpoint, [payload])


def _post_result(url: str, token: str | None, endpoint: str, payload: dict) -> bool:
    """POST a scheduled-measurement result; spool it for retry if delivery fails.
    Returns True on confirmed delivery (2xx), False if it was spooled."""
    if _post(f"{url}{endpoint}", token, payload) is not None:
        return True
    _spool_result(endpoint, payload)
    return False


def _drain_result_spool(url: str, token: str | None) -> None:
    """Redeliver spooled result payloads oldest-first. Stops at the first failure
    (dashboard still down → retry next check-in) and bounds work per run."""
    try:
        pending = sorted(RESULT_SPOOL_DIR.glob("*.json"))
    except Exception:  # noqa: BLE001
        return
    budget = RESULT_SPOOL_DRAIN_PAYLOADS
    for spooled in pending[:RESULT_SPOOL_DRAIN_PER_RUN]:
        try:
            doc = json.loads(spooled.read_text())
            endpoint = doc["endpoint"]
            raw = doc.get("payloads")
            payloads = list(raw) if isinstance(raw, list) else [doc["payload"]]
        except Exception:  # noqa: BLE001 — corrupt/partial file: drop it
            spooled.unlink(missing_ok=True)
            continue
        for sent, payload in enumerate(payloads):
            # Out of budget, or still unreachable: rewrite the file with only the
            # payloads we did NOT deliver, so a retry can't duplicate rows. The
            # filename is reused, so its place in the oldest-first order is kept.
            if budget <= 0 or _post(f"{url}{endpoint}", token, payload) is None:
                if sent:
                    try:
                        _write_spool_file(spooled, endpoint, payloads[sent:])
                    except Exception as exc:  # noqa: BLE001
                        log.warning("could not rewrite spool remainder", error=str(exc))
                return
            budget -= 1
        spooled.unlink(missing_ok=True)


def _oneshot() -> bool:
    """REL-11: this check-in runs in a one-off container because the long-running
    collector is not running (scripts/netmon-checkin.sh). Nothing it spawns would
    outlive it, and its env is the current netmon.env, not what a collector loaded."""
    return os.environ.get("NETMON_CHECKIN_ONESHOT") == "1"


def _loaded_config_version(applied_before: int | None) -> int | None:
    """REL-11: the config version the RUNNING collector loaded. _apply_config writes
    NETMON_CONFIG_VERSION into netmon.env, and compose injects env only at container
    create, so an exec'd check-in's own env is exactly what the collector was
    created with. Before the first push that carries it, fall back to the applied
    version read before this check-in applied anything. None from a one-off check-in
    (no collector is running; the dashboard keeps the last reported value)."""
    if _oneshot():
        return None
    raw = os.environ.get("NETMON_CONFIG_VERSION", "").strip()
    if raw.isdigit():
        return int(raw)
    return applied_before


def _db_status(attempts: int = 3, deadline_sec: float = 8.0) -> dict:
    """REL-11: can the collector reach its database? A few quick tries, so a
    postgres that is restarting does not read as down. The error is classified and
    short: the dashboard renders it. The WHOLE probe is bounded by `deadline_sec`:
    connect_timeout covers only connecting, and a backend that accepts the login
    and then stalls must not hold up the check-in that reports it (review), so the
    probe runs in a daemon thread and a stall reads as a timeout."""
    import threading
    import time

    import psycopg

    settings = get_settings()
    box: dict = {}

    def probe() -> None:
        last = ""
        for i in range(attempts):
            try:
                with psycopg.connect(settings.dsn, connect_timeout=2,
                                     options="-c statement_timeout=2000") as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT 1")
                box["ok"] = True
                return
            except Exception as exc:  # noqa: BLE001
                last = str(exc)
                if i + 1 < attempts:
                    time.sleep(1)
        box["err"] = last

    t = threading.Thread(target=probe, name="db-status", daemon=True)
    t.start()
    t.join(deadline_sec)
    if box.get("ok"):
        return {"ok": True}
    last = str(box["err"]) if "err" in box else f"no answer within {int(deadline_sec)}s (timeout)"
    low = last.lower()
    kind = (
        "connection refused" if "refused" in low
        else "timeout" if "timeout" in low or "timed out" in low
        else "authentication failed" if "authentication" in low or "password" in low
        else "starting up" if "starting up" in low or "recovery" in low
        else "unreachable"
    )
    return {"ok": False, "error": kind, "detail": last[:120]}


def _read_applied_version() -> int | None:
    try:
        return int(APPLIED_VERSION_FILE.read_text().strip())
    except Exception:
        return None


def _match_owner_to_parent_dir(path: Path) -> None:
    """Best-effort: hand a freshly written file to its parent directory's owner.

    The collector runs as root inside the container while /etc/netmon and
    /var/lib/netmon are host bind mounts owned by the unprivileged service user
    (lib/paths.sh ensure_paths asserts that ownership on every setup/update).
    An atomic rewrite creates a brand-new inode owned by the writing process,
    so a dashboard config push silently flipped netmon.env to root:root 0600 —
    after which every HOST-side `docker compose` command (compose reads
    env_file while building its project model, and the update timer runs
    compose unprivileged) failed with "permission denied". The nightly update
    failed, its rollback ran compose and failed the same way, and the box
    stayed down (the verification sensor, 2026-07-21, ~1.3 days). Re-owning each write to the
    directory's owner keeps host-side readers working AND heals a file that
    already drifted to root — the parent dir still carries the correct owner
    even when the file lost it.

    Never raises: the write itself must succeed-or-raise atomically (torn-write
    hardening); ownership is a host-side courtesy layered on top. A collector
    legitimately running unprivileged just logs the failed chown and moves on.
    A root-owned parent carries no signal about the intended service user (and
    actively chowning INTO root is the exact failure mode this prevents), so
    it is left alone.
    """
    chown = getattr(os, "chown", None)
    if chown is None:  # platform without chown (Windows dev/test boxes)
        return
    try:
        parent_st = os.stat(path.parent)
        if parent_st.st_uid == 0:
            return
        file_st = os.stat(path)
        if (file_st.st_uid, file_st.st_gid) == (parent_st.st_uid, parent_st.st_gid):
            return
        chown(path, parent_st.st_uid, parent_st.st_gid)
    except OSError as exc:
        log.warning(
            "could not match file owner to its directory",
            path=str(path),
            error=str(exc),
        )


def _write_file_atomic(path: Path, payload: str, mode: int = 0o600) -> None:
    """Atomically and durably replace one sensor state/config file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(str(tmp), str(path))
    _match_owner_to_parent_dir(path)


def _write_applied_version(v: int) -> None:
    _write_file_atomic(APPLIED_VERSION_FILE, str(v), 0o644)


# U+0085 NEL, U+2028 LINE SEPARATOR, U+2029 PARAGRAPH SEPARATOR: the three
# str.splitlines() separators outside the C0 range. Written as codepoints so the
# source file itself stays pure ASCII -- embedding them raw makes this very line
# invisible to line-oriented tooling (it splits here), which is how they hide.
_EXTRA_BREAK_CODES = frozenset({0x85, 0x2028, 0x2029})


def _reject_control_chars(label: str, value: str) -> None:
    """Reject any character that could end a line in this file's readers.

    Blocklisting "\\n\\r\\x00" is NOT enough, and the gap is exploitable in two
    pushes. `_update_env_file` re-reads the file with `str.splitlines()`, which
    splits on TEN separators — \\x0b \\x0c \\x1c \\x1d \\x1e \\x85 \\u2028 \\u2029 as
    well as \\n \\r. compose's own parser splits on \\n only, so push #1 writes
    `KEY=public\\x0bPOSTGRES_PASSWORD=owned` inertly; on push #2 (any key at all)
    our own reader splits that line and re-joins with "\\n", promoting the tail to a
    real env line. So screen by CATEGORY, not by a list: every C0 control, DEL, and
    the three non-ASCII breaks. That is a superset of splitlines()' separators —
    test_config_env_injection derives Python's list at runtime and asserts so, which
    keeps this from drifting if CPython ever adds one.
    """
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or code in _EXTRA_BREAK_CODES:
            raise ValueError(
                f"{label} must not contain the control character U+{code:04X}"
            )


def _update_env_file(path: Path, mapping: dict[str, str]) -> None:
    """Idempotently set KEY=VALUE lines in an env file, preserving the rest."""
    # Defense in depth. Every value is emitted as one `KEY=VALUE` line, so a value
    # carrying a line break appends attacker-chosen KEY=VALUE lines of its own.
    # netmon.env is the `env_file:` for BOTH the collector and the postgres service,
    # so an injected line can set any NETMON_* or POSTGRES_* variable. Callers
    # validate their inputs (_validate_desired_config hard-rejects these); this
    # refuses even if a future caller forgets, and refuses BEFORE reading the file
    # so a rejected mapping writes nothing at all.
    for key, value in mapping.items():
        _reject_control_chars(f"refusing to write {key}: value", value)
    lines = path.read_text().splitlines() if path.exists() else []
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        m = re.match(r"\s*([A-Z0-9_]+)\s*=", line)
        if m and m.group(1) in mapping:
            out.append(f"{m.group(1)}={mapping[m.group(1)]}")
            seen.add(m.group(1))
        else:
            out.append(line)
    for k, v in mapping.items():
        if k not in seen:
            out.append(f"{k}={v}")
    # Atomic + durable write: /etc/netmon/netmon.env holds the box identity + SFTP/
    # SNMP credentials + every NETMON_* setting. A torn write on power loss (these are
    # field boxes) would leave a mangled env that bricks the box's config and can zero
    # NETMON_DASHBOARD_URL, cutting off the remote config-push recovery path (→ truck
    # roll). _write_file_atomic gives the same guarantees as the module's other secret
    # writers — a temp created 0600 from the start (so the mode never flips) and
    # fsynced before the rename — and afterwards re-owns the file to the host service
    # user (the parent dir's owner): a root-owned 0600 netmon.env breaks every
    # host-side `docker compose` read, which is what kept the verification sensor down for ~1.3 days.
    data = "\n".join(out) + "\n"
    _write_file_atomic(path, data, 0o600)


def _bounded_config_int(
    data: dict, key: str, *, minimum: int, maximum: int
) -> int:
    """Parse and validate a dashboard numeric setting before touching disk."""
    raw = data.get(key)
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{key} must be an integer")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{key} must be between {minimum} and {maximum}")
    return value


_CONFIG_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "rescan_interval": (60, 604800),
    # Mirrors config.Settings.capture_seconds (ge=1, le=3600). Bounds alone are not
    # enough for this one — it also has to stay under the cadences it runs inside;
    # see the cross-check in _validate_desired_config.
    "capture_seconds": (1, 3600),
    "snmp_topology_max_depth": (1, 32),
    "snmp_topology_time_budget": (10, 3600),
    "snmp_topology_interval": (0, 365 * 24 * 3600),
    "snmp_topology_max_nodes": (1, 10000),
    "snmp_topology_fanout_cap": (1, 1000),
    "snmp_poll_max_candidates": (1, 1024),
    "snmp_poll_time_budget": (10, 3600),
    "iperf_port": (1, 65535),
    "iperf_schedule_sec": (60, 30 * 24 * 3600),
    "iperf_duration": (1, 60),
    "speedtest_schedule_sec": (900, 30 * 24 * 3600),
    "webperf_schedule_sec": (60, 30 * 24 * 3600),
    "wifi_join_schedule_sec": (0, 30 * 24 * 3600),
    "dhcp_intel_interval": (60, 30 * 24 * 3600),
    "device_config_interval": (300, 365 * 24 * 3600),
}


# Every dashboard-pushed key whose value _apply_config copies into netmon.env
# VERBATIM (`str(data.get(...))`). Keys normalized to a fixed set (update_channel,
# update_image_digest, bundle_transport, snmp_topology_scope, wifi_join_auth, speedtest_providers),
# stripped to a character class (trunk_vlans, wifi_join_quiet), coerced to a bool,
# or bounded as an int are already safe by construction and are NOT listed here.
# Keep this in sync with _apply_config: a new pushed string belongs in this tuple.
_CONFIG_STR_KEYS: tuple[str, ...] = (
    "snmp_communities",
    "snmp_credential_overrides",
    "snmp_targets",
    "snmp_exclude",
    "update_ref",
    "iperf_server",
    "iperf_direction",
    "iperf_protocol",
    "iperf_timezone",
    "latency_targets",
    "voice_targets",
    "trunk_parent",
    "trunk_statics",
    "wifi_district_ssids",
    "wifi_join_iface",
    "wifi_join_ssid",
    "wifi_join_identity",
    "wifi_join_secret",
)

# Host/ref-shaped scalars that reach a subprocess argv. The live hazard is a BARE
# OPERAND: `ping ... <host>` (latency.py) puts the host last, and GNU getopt
# permutes, so a value beginning with "-" is parsed as an OPTION instead — a
# latency target of "-f" turns the collector's root `ping` into a flood ping. The
# keys below are option ARGUMENTS (`iperf3 -c <server>`, `git rev-parse <ref>`,
# nmcli/netplan in the host scripts), where a leading dash is consumed as the
# option's value and is not exploitable today; they are held to the same rule so
# that stays true if an argv is ever reordered. Whitespace is rejected too (it
# would split one operand into several). Not the full host grammar — these
# legitimately hold hostnames, IPs, interface names, and git refs alike.
# REL-9: a pinned release, "<commit>@<image digest>" (see _apply_config).
_RELEASE_DIGEST_RE = re.compile(r"[0-9a-f]{40}@sha256:[0-9a-f]{64}")

_CONFIG_HOST_KEYS = frozenset(
    {"iperf_server", "trunk_parent", "wifi_join_iface", "update_ref"}
)

# Comma-separated host lists: every token must be a literal IPv4 or hostname, and
# the list is capped so one push can't turn the box into a fan-out probe source.
_CONFIG_HOST_LIST_CAPS: dict[str, int] = {"latency_targets": 8, "voice_targets": 4}

# RFC-1123 hostname: dot-separated labels of letters/digits/hyphens, no leading or
# trailing hyphen in a label, each label <= 63 chars.
_HOSTNAME_RE = re.compile(
    r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?"
)


def _is_host_token(token: str) -> bool:
    """True if `token` is a literal IP address (v4 or v6) or an RFC-1123 hostname."""
    if len(token) > 253:
        return False
    try:
        # stdlib rather than a hand-rolled regex: it accepts IPv6 (ping -n handles
        # it, so screening it out would silently drop a v6 latency target on the
        # next push) and correctly rejects near-misses like "999.1.1.1" and the
        # ambiguous leading-zero "010.1.1.1".
        ipaddress.ip_address(token)
        return True
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(token):
        return False
    # RFC 1123 2.1: the top label must not be all-numeric, so a near-miss address
    # like "999.1.1.1" (every label is a legal hostname label) is rejected as the
    # malformed IP it is rather than accepted as a name that can never resolve.
    labels = [label for label in token.rstrip(".").split(".") if label]
    return not labels[-1].isdigit()


def _checked_config_str(data: dict, key: str) -> str:
    """Validate one dashboard-pushed STRING before it can reach netmon.env.

    netmon.env is written one `KEY=VALUE` line per entry AND is the `env_file:` for
    both the collector and the postgres service, so a value carrying a newline
    injects arbitrary NETMON_*/POSTGRES_* settings into both. Hard-reject instead of
    silently rewriting, so the whole generation is refused and the failure is audited
    (`dashboard_config_apply_failed`) rather than half-applied — same contract as the
    integer bounds.
    """
    value = data.get(key)
    text = "" if value is None else str(value)
    _reject_control_chars(key, text)
    # Availability, not injection: compose treats a value that BEGINS with a quote as
    # a quoted value that may span lines, and an unterminated one is a hard parse
    # error. A pushed value of `"` would therefore fail `docker compose up` for every
    # service reading netmon.env -- including the recreate inside scripts/rollback.sh,
    # so the auto-rollback safety net dies with it. That is a one-character remote
    # brick of a field box with no SSH, so refuse the push (loud, audited, retried)
    # rather than write a value that cannot be read back.
    if text[:1] in ('"', "'"):
        raise ValueError(f"{key} must not begin with a quote")
    if key in _CONFIG_HOST_KEYS and text:
        if text.startswith("-"):
            raise ValueError(f"{key} must not begin with '-'")
        if any(c.isspace() for c in text):
            raise ValueError(f"{key} must not contain whitespace")
    cap = _CONFIG_HOST_LIST_CAPS.get(key)
    if cap is not None and text.strip():
        tokens = [t.strip() for t in text.split(",")]
        if len(tokens) > cap:
            raise ValueError(f"{key} must list at most {cap} hosts")
        for token in tokens:
            if not token:
                raise ValueError(f"{key} must not contain an empty host")
            if token.startswith("-"):
                raise ValueError(f"{key} host {token!r} must not begin with '-'")
            if not _is_host_token(token):
                raise ValueError(f"{key} host {token!r} is not an IPv4 address or hostname")
    return text


def _validate_desired_config(data: dict) -> None:
    """Validate the whole generation — ints and strings — before any file is written."""
    for key, (minimum, maximum) in _CONFIG_INT_BOUNDS.items():
        if key in data and data.get(key) is not None:
            _bounded_config_int(data, key, minimum=minimum, maximum=maximum)
    for key in _CONFIG_STR_KEYS:
        if key in data:
            _checked_config_str(data, key)
    settings = get_settings()
    if "rescan_interval" in data and data.get("rescan_interval") is not None:
        requested = _bounded_config_int(
            data, "rescan_interval", minimum=60, maximum=604800
        )
        capture_interval = settings.capture_interval
        if capture_interval and requested <= capture_interval:
            raise ValueError("rescan_interval must exceed the current capture_interval")
    if "capture_seconds" in data and data.get("capture_seconds") is not None:
        capture_seconds = _bounded_config_int(
            data, "capture_seconds", minimum=1, maximum=3600
        )
        # The capture window BLOCKS the scan for its whole length, so it has to fit
        # inside the cadences that schedule it. A window >= capture_interval means a
        # light pass can never finish before the next one is due; a window >=
        # rescan_interval starves full discovery outright. Both are unambiguous
        # nonsense, so refuse the whole generation (audited as
        # dashboard_config_apply_failed) rather than half-apply a box into a stall.
        if settings.capture_interval and capture_seconds >= settings.capture_interval:
            raise ValueError(
                "capture_seconds must be less than the current capture_interval"
            )
        # rescan_interval can be pushed in the SAME generation. Validate against the
        # value this push will LEAVE on the box, not the one it is replacing —
        # otherwise a push that raises both together is judged against a stale
        # baseline and a legitimate pair gets rejected (or a bad one accepted).
        rescan_interval = settings.rescan_interval
        if data.get("rescan_interval") is not None:
            rescan_interval = _bounded_config_int(
                data, "rescan_interval", minimum=60, maximum=604800
            )
        if rescan_interval and capture_seconds >= rescan_interval:
            raise ValueError("capture_seconds must be less than the rescan_interval")


def _apply_config(data: dict, version: int | None = None) -> None:
    _validate_desired_config(data)
    mapping: dict[str, str] = {}
    # REL-11: the collector created from this env reports this version as loaded.
    if isinstance(version, int):
        mapping["NETMON_CONFIG_VERSION"] = str(version)
    if "snmp_communities" in data:
        mapping["NETMON_SNMP_COMMUNITIES"] = str(data.get("snmp_communities") or "")
    if "snmp_credential_overrides" in data:
        mapping["NETMON_SNMP_CREDENTIAL_OVERRIDES"] = str(
            data.get("snmp_credential_overrides") or ""
        )
    if "snmp_enabled" in data:
        mapping["NETMON_SNMP_ENABLED"] = "true" if data.get("snmp_enabled") else "false"
    if "snmp_targets" in data:
        mapping["NETMON_SNMP_EXTRA_TARGETS"] = str(data.get("snmp_targets") or "")
    if "snmp_exclude" in data:
        mapping["NETMON_SNMP_EXCLUDE"] = str(data.get("snmp_exclude") or "")
    if "rescan_interval" in data and data.get("rescan_interval") is not None:
        rescan_interval = _bounded_config_int(
            data, "rescan_interval", minimum=60, maximum=604800
        )
        capture_interval = get_settings().capture_interval
        if capture_interval and rescan_interval <= capture_interval:
            raise ValueError("rescan_interval must exceed the current capture_interval")
        mapping["NETMON_RESCAN_INTERVAL"] = str(rescan_interval)
    # Passive-capture window per scan. Pushable so the sampling window can be tuned
    # (or made CONSISTENT across a district) without touching each box — two sensors
    # silently disagreeing about their own window makes any per-site comparison of
    # capture-derived rates unsound. The cadence cross-checks ran in
    # _validate_desired_config above, which _apply_config calls before this point.
    if "capture_seconds" in data and data.get("capture_seconds") is not None:
        mapping["NETMON_CAPTURE_SECONDS"] = str(_bounded_config_int(
            data, "capture_seconds", minimum=1, maximum=3600))
    # SNMP topology crawl (pushed from the dashboard so 'spine' / 'full' + tuning
    # are flippable without SSH). scope is validated to the known set; the rest are
    # ints. Mirrors the topology settings in config.py.
    if "snmp_topology_enabled" in data:
        mapping["NETMON_SNMP_TOPOLOGY_ENABLED"] = "true" if data.get("snmp_topology_enabled") else "false"
    if "snmp_topology_scope" in data:
        scope = str(data.get("snmp_topology_scope") or "full").lower()
        mapping["NETMON_SNMP_TOPOLOGY_SCOPE"] = scope if scope in ("full", "spine") else "full"
    if "snmp_topology_max_depth" in data and data.get("snmp_topology_max_depth") is not None:
        mapping["NETMON_SNMP_TOPOLOGY_MAX_DEPTH"] = str(_bounded_config_int(
            data, "snmp_topology_max_depth", minimum=1, maximum=32))
    if "snmp_topology_time_budget" in data and data.get("snmp_topology_time_budget") is not None:
        mapping["NETMON_SNMP_TOPOLOGY_TIME_BUDGET"] = str(_bounded_config_int(
            data, "snmp_topology_time_budget", minimum=10, maximum=3600))
    if "snmp_topology_interval" in data and data.get("snmp_topology_interval") is not None:
        mapping["NETMON_SNMP_TOPOLOGY_INTERVAL"] = str(_bounded_config_int(
            data, "snmp_topology_interval", minimum=0, maximum=365 * 24 * 3600))
    if "snmp_topology_max_nodes" in data and data.get("snmp_topology_max_nodes") is not None:
        mapping["NETMON_SNMP_TOPOLOGY_MAX_NODES"] = str(_bounded_config_int(
            data, "snmp_topology_max_nodes", minimum=1, maximum=10000))
    if "snmp_topology_fanout_cap" in data and data.get("snmp_topology_fanout_cap") is not None:
        mapping["NETMON_SNMP_TOPOLOGY_FANOUT_CAP"] = str(_bounded_config_int(
            data, "snmp_topology_fanout_cap", minimum=1, maximum=1000))
    if "snmp_poll_max_candidates" in data and data.get("snmp_poll_max_candidates") is not None:
        mapping["NETMON_SNMP_POLL_MAX_CANDIDATES"] = str(_bounded_config_int(
            data, "snmp_poll_max_candidates", minimum=1, maximum=1024))
    if "snmp_poll_time_budget" in data and data.get("snmp_poll_time_budget") is not None:
        mapping["NETMON_SNMP_POLL_TIME_BUDGET"] = str(_bounded_config_int(
            data, "snmp_poll_time_budget", minimum=10, maximum=3600))
    # Release channel (consumed by scripts/auto-update.sh on the host).
    if "update_channel" in data:
        ch = str(data.get("update_channel") or "stable").lower()
        mapping["NETMON_UPDATE_CHANNEL"] = ch if ch in ("stable", "canary", "hold") else "stable"
    if "update_ref" in data:
        mapping["NETMON_UPDATE_REF"] = str(data.get("update_ref") or "")
    # REL-9: the pinned release's image digest, "<40-hex sha>@sha256:<64 hex>". The
    # host scripts use it only for that exact commit (lib/update-common.sh
    # pinned_digest_for); anything not in that exact shape is cleared, never kept.
    if "update_image_digest" in data:
        dg = str(data.get("update_image_digest") or "").strip().lower()
        mapping["NETMON_UPDATE_IMAGE_DIGEST"] = dg if _RELEASE_DIGEST_RE.fullmatch(dg) else ""
    # Bundle delivery transport: "blob" ships bundles (HTTPS/SAS); any other
    # value ("sftp") keeps the box in the pre-install staging state (uploads OFF).
    if "bundle_transport" in data:
        bt = str(data.get("bundle_transport") or "sftp").lower()
        mapping["NETMON_BUNDLE_TRANSPORT"] = bt if bt in ("sftp", "blob") else "sftp"
    # iperf3 schedule/params (#10) pushed from the dashboard.
    if "iperf_enabled" in data:
        mapping["NETMON_IPERF_ENABLED"] = "true" if data.get("iperf_enabled") else "false"
    if "iperf_server" in data:
        mapping["NETMON_IPERF_SERVER"] = str(data.get("iperf_server") or "")
    if "iperf_port" in data and data.get("iperf_port") is not None:
        mapping["NETMON_IPERF_PORT"] = str(_bounded_config_int(
            data, "iperf_port", minimum=1, maximum=65535))
    if "iperf_schedule_sec" in data and data.get("iperf_schedule_sec") is not None:
        mapping["NETMON_IPERF_SCHEDULE_SEC"] = str(_bounded_config_int(
            data, "iperf_schedule_sec", minimum=60, maximum=30 * 24 * 3600))
    if "iperf_duration" in data and data.get("iperf_duration") is not None:
        mapping["NETMON_IPERF_DURATION"] = str(_bounded_config_int(
            data, "iperf_duration", minimum=1, maximum=60))
    if "iperf_direction" in data:
        mapping["NETMON_IPERF_DIRECTION"] = str(data.get("iperf_direction") or "down")
    if "iperf_protocol" in data:
        mapping["NETMON_IPERF_PROTOCOL"] = str(data.get("iperf_protocol") or "tcp")
    if "iperf_timezone" in data:
        mapping["NETMON_IPERF_TIMEZONE"] = str(data.get("iperf_timezone") or "America/Los_Angeles")
    # The multi-schedule cron list rides a JSON file, NOT the env file — its
    # quotes/commas/brackets don't survive systemd EnvironmentFile parsing.
    if "iperf_schedules" in data:
        _write_iperf_schedules(data.get("iperf_schedules") or [])
    # Public speed tests (PERF-2) pushed from the dashboard.
    if "speedtest_enabled" in data:
        mapping["NETMON_SPEEDTEST_ENABLED"] = "true" if data.get("speedtest_enabled") else "false"
    if "speedtest_providers" in data:
        # Cloudflare is the only provider now (Ookla removed); normalize anything.
        mapping["NETMON_SPEEDTEST_PROVIDERS"] = "cloudflare"
    if "speedtest_schedule_sec" in data and data.get("speedtest_schedule_sec") is not None:
        mapping["NETMON_SPEEDTEST_SCHEDULE_SEC"] = str(_bounded_config_int(
            data, "speedtest_schedule_sec", minimum=900, maximum=30 * 24 * 3600))
    # Latency probes (PERF-4) pushed from the dashboard.
    if "latency_enabled" in data:
        mapping["NETMON_LATENCY_ENABLED"] = "true" if data.get("latency_enabled") else "false"
    if "latency_targets" in data:
        mapping["NETMON_LATENCY_TARGETS"] = str(data.get("latency_targets") or "1.1.1.1,8.8.8.8")
    # Call-quality probe (PERF-9): enable + the district's voice servers. The
    # gateway and internet targets are always probed; this list only adds to them.
    if "voice_enabled" in data:
        mapping["NETMON_VOICE_ENABLED"] = "true" if data.get("voice_enabled") else "false"
    if "voice_targets" in data:
        mapping["NETMON_VOICE_TARGETS"] = str(data.get("voice_targets") or "")
    # DHCP-6 active probe and the PERF-9 IGMP listener: per-sensor off switches.
    if "dhcp_probe_enabled" in data:
        mapping["NETMON_DHCP_PROBE_ENABLED"] = "true" if data.get("dhcp_probe_enabled") else "false"
    if "igmp_enabled" in data:
        mapping["NETMON_IGMP_ENABLED"] = "true" if data.get("igmp_enabled") else "false"
    # Website performance (PERF-5): enable + cadence are env; the URL list rides a
    # 0644 JSON file (a real list — quotes/slashes don't belong in EnvironmentFile).
    if "webperf_enabled" in data:
        mapping["NETMON_WEBPERF_ENABLED"] = "true" if data.get("webperf_enabled") else "false"
    if "webperf_schedule_sec" in data and data.get("webperf_schedule_sec") is not None:
        mapping["NETMON_WEBPERF_SCHEDULE_SEC"] = str(_bounded_config_int(
            data, "webperf_schedule_sec", minimum=60, maximum=30 * 24 * 3600))
    if "webperf_urls" in data:
        _write_webperf_urls(data.get("webperf_urls") or [])
    # VLAN trunk monitoring config. Writing these only records the desired sub-
    # interfaces; the actual netplan apply runs on the HOST via the
    # 'host-apply-vlan' host-action (the container can't create persistent NICs).
    if "trunk_parent" in data:
        mapping["NETMON_TRUNK_PARENT"] = str(data.get("trunk_parent") or "")
    if "trunk_vlans" in data:
        mapping["NETMON_TRUNK_VLANS"] = re.sub(r"[^0-9,]", "", str(data.get("trunk_vlans") or ""))
    if "trunk_statics" in data:
        mapping["NETMON_TRUNK_STATICS"] = str(data.get("trunk_statics") or "")
    # Wi-Fi RF/AP survey (WIFI-2) toggle pushed from the dashboard. The same flag
    # gates BOTH the host survey timer (netmon-wifi-survey.sh reads this env file)
    # and the collector's bundle inclusion, so one push enables/disables both.
    if "wifi_survey_enabled" in data:
        mapping["NETMON_WIFI_SURVEY_ENABLED"] = "true" if data.get("wifi_survey_enabled") else "false"
    if "wifi_district_ssids" in data:
        mapping["NETMON_WIFI_DISTRICT_SSIDS"] = str(data.get("wifi_district_ssids") or "")
    # Wi-Fi analysis-radio JOIN (WIFI-1) pushed from the dashboard. The join runs on
    # the HOST via the 'host-wifi-join' host-action (lib/wifi.sh, routes-off so it
    # can't hijack the uplink); these keys just record the desired network. OFF by
    # default. The secret lands in /etc/netmon/netmon.env (0600, log-redacted) and is
    # written into a 0600 NM keyfile on apply — never passed on the nmcli argv.
    if "wifi_join_enabled" in data:
        mapping["NETMON_WIFI_JOIN_ENABLED"] = "true" if data.get("wifi_join_enabled") else "false"
    if "wifi_join_iface" in data:
        mapping["NETMON_WIFI_JOIN_IFACE"] = str(data.get("wifi_join_iface") or "")
    if "wifi_join_ssid" in data:
        mapping["NETMON_WIFI_JOIN_SSID"] = str(data.get("wifi_join_ssid") or "")
    if "wifi_join_auth" in data:
        _wauth = str(data.get("wifi_join_auth") or "open").lower()
        mapping["NETMON_WIFI_JOIN_AUTH"] = _wauth if _wauth in ("open", "psk", "peap", "ttls") else "open"
    if "wifi_join_identity" in data:
        mapping["NETMON_WIFI_JOIN_IDENTITY"] = str(data.get("wifi_join_identity") or "")
    if data.get("wifi_join_secret"):  # secret: only overwrite when a value is provided
        mapping["NETMON_WIFI_JOIN_SECRET"] = str(data["wifi_join_secret"])
    # Multi-profile join list (WIFI-6) rides a 0600 JSON file, NOT env — secrets +
    # quotes/braces don't belong in the EnvironmentFile. Full-replace like the iperf
    # schedules; an empty list clears it (the feature stays gated by wifi_join_enabled).
    if "wifi_join_profiles" in data:
        _write_wifi_profiles(data.get("wifi_join_profiles") or [])
    # WIFI-6 unattended scheduler cadence (0 = manual only) + optional quiet hours.
    if "wifi_join_schedule_sec" in data and data.get("wifi_join_schedule_sec") is not None:
        mapping["NETMON_WIFI_JOIN_SCHEDULE_SEC"] = str(_bounded_config_int(
            data, "wifi_join_schedule_sec", minimum=0, maximum=30 * 24 * 3600))
    if "wifi_join_quiet" in data:
        mapping["NETMON_WIFI_JOIN_QUIET"] = re.sub(r"[^0-9\-]", "", str(data.get("wifi_join_quiet") or ""))
    # Authoritative DHCP server intelligence (DHCP-2). The enable flag + cadence
    # ride env; the target list + per-server WinRM credentials ride a 0600 JSON
    # file (NOT env — secrets + quotes/braces don't belong in the EnvironmentFile),
    # exactly like the Wi-Fi join profiles. Full-replace; an empty list clears it
    # (the feature stays gated by dhcp_intel_enabled).
    if "dhcp_intel_enabled" in data:
        mapping["NETMON_DHCP_INTEL_ENABLED"] = "true" if data.get("dhcp_intel_enabled") else "false"
    if "dhcp_intel_interval" in data and data.get("dhcp_intel_interval") is not None:
        mapping["NETMON_DHCP_INTEL_INTERVAL"] = str(_bounded_config_int(
            data, "dhcp_intel_interval", minimum=60, maximum=30 * 24 * 3600))
    if "dhcp_targets" in data:
        _write_dhcp_targets(data.get("dhcp_targets") or [])
    # Network DEVICE config backup (NCM-1). Same shape as DHCP: the enable flag +
    # cadence ride env; the target list + per-device SSH creds ride a 0600 JSON file
    # (NOT env — secrets + quotes don't belong in the EnvironmentFile). Full-replace;
    # an empty list clears it (the feature stays gated by device_config_enabled).
    if "device_config_enabled" in data:
        mapping["NETMON_DEVICE_CONFIG_ENABLED"] = "true" if data.get("device_config_enabled") else "false"
    if "device_config_interval" in data and data.get("device_config_interval") is not None:
        mapping["NETMON_DEVICE_CONFIG_INTERVAL"] = str(_bounded_config_int(
            data, "device_config_interval", minimum=300, maximum=365 * 24 * 3600))
    if "device_config_targets" in data:
        _write_device_config_targets(data.get("device_config_targets") or [])
    if mapping:
        _update_env_file(ENV_FILE, mapping)
        log.info("applied desired config", keys=list(mapping))


def _local_net() -> tuple[str | None, str | None, str | None]:
    """Best-effort (primary_ip, interface, cidr) for the box to report at check-in."""
    try:
        from .discovery import interfaces as iface_mod

        name = iface_mod.primary_interface()
        if not name:
            return (None, None, None)
        st = iface_mod.get_one(name)
        addrs = list(getattr(st, "ipv4_addrs", None) or [])
        cidr = addrs[0] if addrs else None
        ip = cidr.split("/")[0] if cidr else None
        return (ip, name, cidr)
    except Exception:
        return (None, None, None)


# Mask credential-looking values out of any text that leaves the box. The console
# `collect-logs` (raw log tails) and the diagnostic commands both surface output to
# the operator AND record it into the broker transcript, so even though our logs
# don't echo secrets today, scrub defensively (data-minimization): an SFTP
# password / SNMP community / token / bootstrap key must never ride out in clear.
_SECRET_KV_RE = re.compile(
    r"(?i)([A-Za-z0-9_.\-]*"
    r"(?:passwd|password|secret|token|communit|credential|psk|api[_-]?key|bootstrap[_-]?key|auth[_-]?key|access[_-]?key)"
    r"[A-Za-z0-9_.\-]*)"        # 1: the key, e.g. NETMON_SFTP_PASSWORD / community
                                # `credential` covers NETMON_SNMP_CREDENTIAL_OVERRIDES,
                                # whose value is `ip=community` pairs — community
                                # strings that must not ride out in a log tail.
    r"[\"']?\s*[=:]\s*[\"']?"   # an = or : assignment (optionally quoted — env/JSON/CLI)
    r"([^\s\"';}]+)"            # 2: value, to next delimiter. Allows ',' so a
                                # comma-joined list (NETMON_SNMP_COMMUNITIES=
                                # public,private) is fully masked, not just the head.
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-]+")
# Azure blob SAS: in a `?sv=..&se=..&sp=..&sig=<hmac>` query it's the `sig` value that
# is the actual credential (the HMAC that makes the token valid) — mask ONLY it, keep
# the param name + the rest of the SAS (sv/se/sp/sr are non-secret metadata:
# version/expiry/permissions/resource) so an `upload-now` blob error is
# still diagnosable. The value runs to the next query/punct delimiter; a base64-or-
# percent-encoded signature never contains any of the excluded stop chars.
_SAS_SIG_RE = re.compile(r"(?i)([?&]sig=)[^\s\"';}),&#]+")
# URL userinfo `scheme://user:PASSWORD@host` (e.g. an `sftp://` depot connection string
# echoed in an upload error). Mask ONLY the password, keeping scheme/user/host so the
# line stays diagnosable. Anchored on BOTH `://` AND a `user:pass@`, so a bare
# `user@host` or an email (no scheme, no `:pass`), and a plain URL or `host:port` with
# no `@` (the password class stops at `/`, so it can't reach across a path), are all
# left untouched — only a real embedded password is masked.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s/:@]+:)[^\s/@]+@")


def _redact_secrets(text: str) -> str:
    """Replace credential VALUES (KEY=secret, KEY: "secret", Bearer <token>, an Azure
    blob SAS `sig=<hmac>`, and the password in a `scheme://user:PASS@host` URL) with
    ***, leaving the key/param name, scheme/user/host, and surrounding log text intact.
    Only masks assignment- or URL-shaped secrets, so prose like "passwordauthentication
    no" — and a bare `user@host` or plain URL with no embedded password — is untouched."""
    text = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}=***", text)
    text = _BEARER_RE.sub(r"\1 ***", text)
    text = _SAS_SIG_RE.sub(r"\1***", text)
    text = _URL_USERINFO_RE.sub(r"\1***@", text)
    return text


def _collect_logs(lines: int = 250) -> tuple[str, dict]:
    """Return the (secret-redacted) tail of the collector + audit logs for the dashboard."""
    from .logging_setup import LOG_DIR

    out: dict[str, str] = {}
    # auto-update.log is written by the host's scripts/auto-update.sh into the
    # /var/log/netmon bind mount, so include it here — it's the ONLY way to see
    # why a remote update failed without SSH (the rest goes to host syslog).
    # host-action.log is the same for host actions (scripts/host-action.sh): the
    # output of a VLAN apply, Wi-Fi join, … that the dashboard can't otherwise see.
    for fname in ("collector.log", "audit.log", "auto-update.log", "host-action.log"):
        p = LOG_DIR / fname
        try:
            tail = p.read_text(errors="replace").splitlines()[-lines:]
            text = _redact_secrets("\n".join(tail))  # scrub before it leaves the box
            out[fname] = text[-20000:]  # cap size stored in the result
        except FileNotFoundError:
            out[fname] = "(no file)"
        except Exception as exc:  # noqa: BLE001
            out[fname] = f"(could not read: {exc})"
    return "done", out


# Restricted "remote console" diagnostics. Each maps a command id to a FIXED argv
# (no shell, no operator-supplied input) so there is zero injection surface; output
# is captured + size-bounded. READ-ONLY only — state-changing actions (restart, etc.)
# are intentionally NOT here pending security-chat sign-off; they reuse the existing
# queue handlers below. The dashboard presents this same id set as the allow-list.
_DIAG_COMMANDS: dict[str, list[str]] = {
    "diag-interfaces": ["ip", "-br", "addr"],
    "diag-routes": ["ip", "route"],
    "diag-arp": ["ip", "-br", "neigh"],
    "diag-disk": ["df", "-h"],
    "diag-uptime": ["uptime"],
    "diag-dns": [
        "sh", "-c",
        "cat /etc/resolv.conf 2>/dev/null; echo '--- test lookup ---'; "
        "dig +time=2 +tries=1 +short google.com 2>&1 | head",
    ],
    # Reachability to the internet (fixed targets — no operator input, so no
    # injection surface). Mirrors the sensor menu's "Ping" diagnostic.
    "diag-ping": [
        "sh", "-c",
        "ping -c 4 -W 2 1.1.1.1 2>&1 | tail -n 6; echo '---'; "
        "ping -c 4 -W 2 8.8.8.8 2>&1 | tail -n 6",
    ],
    # "Test uploads" — mint a SAS URL from the dashboard to prove the bundle-upload
    # path works end to end (read-only; writes no probe blob). Surfaces whether
    # uploads are actually ENABLED (bundle_transport=blob) vs the staging state.
    # (id kept as diag-sftp-test: the dashboard sends this fixed id.)
    "diag-sftp-test": ["python", "-m", "collector", "upload-test"],
    # Sniff 802.1Q tags on the box's uplink (auto-detected) to discover which
    # VLANs a trunk carries — feeds the dashboard's VLAN picker. Read-only.
    "diag-detect-vlans": [
        "sh", "-c",
        "iface=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}'); "
        "if [ -n \"$iface\" ]; then echo \"sniffing $iface for 802.1Q tags (~8s)…\"; "
        "python -m collector detect-vlans \"$iface\" --seconds 8; "
        "else echo 'no default-route interface to sniff'; fi",
    ],
    "diag-selftest": ["python", "-m", "collector", "selftest"],
    # PERF-7: render the WAN-path evidence already captured on this box — the hop
    # table, the verdict, and the diff against the site's known-good path. READS
    # stored captures; it does not take a new one, so it is instant and safe to
    # run at any time. Fixed argv, no operator input: the targets come from
    # the box's own env config (re-validated as IP literals), never the caller.
    "diag-wan-path": ["python", "-m", "collector", "wan-path", "--report"],
}

# Ids that exist in the registries above but must NEVER run over the LIVE console —
# they belong to the queued check-in path only.
#
# This set is the SENSOR's own enforcement of that split. The broker also omits
# these from its relay allow-list, but the broker is inside the threat model (a
# compromised dashboard -> broker -> sensor chain is the thing the allow-list
# exists to contain), so an invariant enforced only there is enforced only by the
# component an attacker may own. The sensor must be at least as strict as the
# broker, never less. Checked in remote_console._run_diag_stream.
#
# `diag-detect-vlans` sniffs the uplink for ~8s and is read-only, so this is not
# a hole being closed so much as an inaccurate mental model being corrected — but
# "runs only via check-in" should be true because the sensor says so.
# Mirrored into console_broker_allowlist.json by scripts/check_console_allowlist.py,
# which reads THIS set (CI fails on drift).
_QUEUED_ONLY_COMMANDS: set[str] = {
    "diag-detect-vlans",
}

# HOST-LEVEL maintenance actions (restart / rebuild / reboot / rollback). Unlike
# the diagnostics/controls above, these CANNOT run from inside the container — the
# agent is a process in the very container some of them replace. So instead of
# executing them, the agent records the request to HOST_ACTION_FILE and returns
# EXIT_HOST_ACTION; the host wrapper (netmon-checkin.sh) drains the file and runs
# scripts/host-action.sh, which holds the authoritative host-side allow-list. The
# dashboard gates each behind explicit confirm + approval + audit. Keep this set
# tight and mirrored with scripts/host-action.sh; vet additions with security.
_HOST_ACTIONS: set[str] = {
    "host-restart",   # docker compose restart (lightweight; no rebuild)
    "host-rebuild",   # rebuild collector image + recreate (keeps DB/config/logs)
    "host-reboot",    # systemctl reboot the box
    "host-rollback",  # scripts/rollback.sh -> last-known-good SHA + image + DB
    "host-apply-vlan", # apply NETMON_TRUNK_* netplan sub-interfaces (lib/trunk.sh)
    "host-remove-vlan", # remove only the VLAN sub-interfaces NetMon created (lib/trunk.sh; guarded)
    "host-wifi-join",  # join NETMON_WIFI_JOIN_* on the analysis radio (lib/wifi.sh, routes-off)
    "host-wifi-leave", # tear down all netmon-owned Wi-Fi connections (lib/wifi.sh)
    "host-wifi-experience", # WIFI-3 client-experience battery (join->measure->leave)
    "host-cis-apply",  # apply the CIS safe subset (scripts/cis-apply.sh --apply; self-healing guard auto-reverts on connectivity loss)
    "host-cis-revert", # undo the CIS safe subset (scripts/cis-apply.sh --revert)
}

# State-changing "remote console" actions (CON-5). SAME safety model as
# _DIAG_COMMANDS — FIXED argv, no shell, no operator input, re-validated by the
# sensor, output captured + size-bounded — but these CHANGE state, so the
# dashboard gates them behind an explicit confirm + audit. IN-CONTAINER scope
# only: host-level actions (restart docker, reboot, renew the host DHCP lease)
# are intentionally NOT here — they need the separate host-execution path and
# security-chat sign-off (see registry CON-5 / CON-7). Add only fast, safe,
# reversible, container-reachable actions here; vet the list with the security chat.
_CONTROL_COMMANDS: dict[str, list[str]] = {
    # Flush the neighbor/ARP cache so stale entries are re-learned on next scan.
    "ctl-flush-arp": ["ip", "-s", "neigh", "flush", "all"],
}

# In-container OPERATIONAL commands that the live console may run directly (not
# fixed-argv — they reuse the rich `_run_command` handlers below). Safe to run
# from the detached console-session process because they execute entirely inside
# the container (no host privileges, no exit-code signalling needed). HOST-level
# actions + code `update` are deliberately excluded: those need the host wrapper's
# exit-code path, so they stay on the queued near-live path. Mirrored by the
# broker allow-list + the dashboard's CONSOLE_OP_COMMANDS. Vet additions with security.
#
# ⚠️ CONTAINMENT INVARIANT — `_LIVE_OPS` handlers MUST take no arguments.
# The restricted console's containment control is that NOTHING an operator (or a
# hijacked browser/broker) supplies can reach execution. `_DIAG_COMMANDS` and
# `_CONTROL_COMMANDS` enforce that STRUCTURALLY: the argv is a literal list, so
# there is nowhere to inject. `_LIVE_OPS` does not — it re-enters `_run_command`,
# and is contained only because `_run_command(command: str)` accepts the command
# ID and nothing else. That is an invariant held by CONVENTION, so it can be
# broken silently: the day a handler reads a field off the console frame (a
# target IP, an interface, a path), the sensor gains an operator-controlled
# argument and the allow-list stops being containment — with no fixed-argv
# structure and no type error to catch it.
# So: every `_LIVE_OPS` handler stays argument-free, and `_run_command` keeps its
# single-parameter signature. tests/test_console_containment.py pins both, plus
# the fact that remote_console.py only ever calls `_run_command(cmd_id)`.
# Anything that genuinely NEEDS a parameter does not belong on the live console —
# put it on the host-action path, where the host wrapper holds its own
# authoritative fixed-argv allow-list. (CON-5 security review, 2026-08-16.)
_LIVE_OPS: set[str] = {
    "run-scan",       # force an immediate discovery scan
    "upload-now",     # build + ship the latest hour's bundle now
    "collect-logs",   # gather recent logs and return them inline
}


def _run_diag(command: str) -> tuple[str, dict]:
    """Run an allow-listed, fixed-argv diagnostic or control action; bounded output."""
    import subprocess

    argv = _DIAG_COMMANDS.get(command) or _CONTROL_COMMANDS.get(command)
    if argv is None:
        return "failed", {"error": f"unknown diagnostic {command!r}"}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=20, check=False)
        # Scrub secrets (e.g. an SFTP/SNMP cred echoed by upload-test or a config
        # dump) before this output reaches the operator / broker transcript. Same
        # guard _collect_logs uses; redact first, then cap.
        out = _redact_secrets(((p.stdout or "") + (p.stderr or "")).strip())
        return "done", {"command": command, "exit": p.returncode, "output": out[-16000:]}
    except subprocess.TimeoutExpired:
        return "failed", {"command": command, "error": "timed out"}
    except Exception as exc:  # noqa: BLE001
        return "failed", {"command": command, "error": str(exc)}


# A console session id must be usable as a single record field, a socket FILENAME,
# and a systemd unit-name suffix. This charset covers every id shape the dashboard
# plausibly mints (UUID, hex, base64url/nanoid) while excluding the separators that
# make injection possible; 128 matches netmon-host-console.py's own cap.
_CONSOLE_SID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def is_tls_console_broker(broker: str) -> bool:
    """True only for a `wss://<host>…` broker URL.

    The one-time session token is sent in the URL's query string, and a full-shell
    session carries a host-root terminal, so the transport must be TLS: a plain
    `ws://` broker would put both on the wire in clear. Exact and lower-case on
    purpose — this is matched against what the dashboard mints, not parsed
    leniently. There is no localhost/dev exception: the broker never runs on the
    sensor, so a loopback broker is not a real deployment, only a way around this.
    """
    prefix = "wss://"
    host_start = broker[len(prefix):len(prefix) + 1]
    return broker.startswith(prefix) and (host_start.isalnum() or host_start == "[")


def _spawn_console_session(args: dict) -> tuple[str, dict]:
    """Kick off a DETACHED remote-console session process.

    This check-in runs one-shot via `docker compose exec`, so a thread would die
    when we exit. Instead spawn `collector console-session` in its OWN session
    (start_new_session) so it reparents to the container's PID 1 and outlives us.
    It dials the broker on its own; we just report that it started. The one-time
    token is passed via env, NOT argv, to keep it out of the process list.
    """
    import os
    import secrets
    import subprocess
    import sys

    broker = str(args.get("broker") or "")
    token = str(args.get("token") or "")
    sid = str(args.get("sid") or "")
    # Full-shell mode (CON-7) is opt-in per session — the dashboard only sets it
    # after an email one-time-code step-up. Default to the safe allow-listed path
    # and never trust an unrecognized value.
    mode = "full" if str(args.get("mode") or "") == "full" else "restricted"
    if not broker or not token or not sid:
        return "failed", {"error": "missing broker/token/sid"}
    # Validate BEFORE the request-file append below, which is the dangerous sink:
    # full-shell mode writes "<sid>\t<nonce>\n" for netmon-console-poll.sh to drain,
    # and that host poll turns EACH line into a root `systemd-run` PTY server. A sid
    # carrying a tab or newline therefore injects extra records — arming host-root
    # shells whose nonce the pusher CHOSE, instead of the secrets.token_hex(16) this
    # box generates and never discloses. netmon-host-console.py screens its own --sid
    # ("/", "..", length) but only sees an already-split line, so the split has to be
    # made impossible here. Fail closed: a bad sid is refused, never sanitized into a
    # different session's id. This tightens the containment model; it does not touch
    # the fixed-argv _DIAG_COMMANDS path.
    if not _CONSOLE_SID_RE.fullmatch(sid) or ".." in sid:
        return "failed", {"error": "invalid sid"}
    # `broker` is interpolated into the dial URL (remote_console builds
    # "<broker>?role=sensor&token=..&sid=..") and passed on the session argv. Require
    # TLS (see is_tls_console_broker — plain ws:// is refused), and reject anything
    # that could add a line, an argv word, or an extra query parameter.
    if (
        not is_tls_console_broker(broker)
        or any(c.isspace() or c in "\x00#" for c in broker)
    ):
        return "failed", {"error": "invalid broker"}
    # The token never rides argv (env only), but it IS interpolated into that same
    # query string, where a '&' or '#' would forge/truncate the following parameters.
    if any(c.isspace() or c in "\x00&#" for c in token):
        return "failed", {"error": "invalid token"}
    try:
        env = dict(os.environ)
        env["NETMON_CONSOLE_TOKEN"] = token
        # Full shell = HOST root (CON-7). The container can't spawn a host process,
        # so arm a host-side PTY server: append "<sid>\t<nonce>" for the host poll
        # to drain + launch, and hand the SAME nonce to the session process (env,
        # off argv) so its socket handshake authenticates to that server. The
        # container never gets host root itself — it only bridges the socket.
        if mode == "full":
            nonce = secrets.token_hex(16)
            env["NETMON_CONSOLE_HOST_NONCE"] = nonce
            HOST_CONSOLE_REQUEST_FILE.parent.mkdir(parents=True, exist_ok=True)
            with HOST_CONSOLE_REQUEST_FILE.open("a", encoding="utf-8") as fh:
                fh.write(f"{sid}\t{nonce}\n")
            # 0600: the one-time nonce must not linger world-readable in the shared
            # bind mount (esp. on a box the host poll can't drain — no passwordless
            # sudo). The socket it unlocks is already 0600 root; this is defence in
            # depth so a non-root host user can't even read a pending nonce.
            os.chmod(HOST_CONSOLE_REQUEST_FILE, 0o600)
        subprocess.Popen(
            [sys.executable, "-m", "collector", "console-session",
             "--broker", broker, "--sid", sid, "--mode", mode],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        log.info("remote console: session spawned", sid=sid)
        return "done", {"started": True, "sid": sid}
    except Exception as exc:  # noqa: BLE001
        return "failed", {"error": str(exc)}


def _request_host_action(action: str, command_id) -> tuple[str, dict]:
    """Record a host-level action for the host wrapper to execute after check-in.

    The agent can't restart/rebuild/reboot/rollback from inside the container, so
    we append the (command_id, action) to HOST_ACTION_FILE — a shared bind mount
    netmon-checkin.sh drains on EXIT_HOST_ACTION. Like the `update` path, the
    outcome is observed on the NEXT check-in (uptime reset, recreated container,
    rolled-back agentVersion), so we report 'scheduled' here, not 'done'.
    """
    if action not in _HOST_ACTIONS:
        return "failed", {"error": f"unknown host action {action!r}"}
    # `command_id` is dashboard-supplied and lands in a TAB-separated, newline-
    # terminated record that scripts/host-action.sh drains with
    # `while IFS=$'\t' read -r cid action`. A NEWLINE inside the id therefore
    # forges an extra record whose ACTION the pusher chose. Verified against that
    # script rather than assumed: an id that ENDS in one — "1\nx\treboot\n" with
    # action "host-restart" — writes the lines "1", "x<TAB>reboot" and
    # "<TAB>host-restart", and the middle line parses as cid="x", action="reboot".
    # So one approved `host-restart` also runs a reboot, skipping the per-action
    # operator confirm + approval + audit the dashboard gates these behind.
    #
    # Bounded, and less far than it first looks: host-action.sh has its own
    # allow-list, so a forged action can only be another already-allow-listed one
    # and nothing arbitrary reaches a shell. A TAB alone forges NOTHING — with two
    # read targets bash puts every trailing field, separators included, into
    # `action`, so "1\threboot" yields action="reboot<TAB>host-restart", which
    # matches no case arm and is refused. Screened anyway, and by category: a
    # fail-closed record field must not depend on how a downstream parser happens
    # to fold its extra fields. `sid` was hardened for this same record shape
    # (_spawn_console_session); this is its unscreened sibling.
    #
    # By CATEGORY, not with a "\n\r\t" blocklist: _reject_control_chars refuses
    # every C0 control, DEL and the three non-ASCII line breaks — a superset of
    # both separators and of str.splitlines()' ten. Fail closed: a bad id is
    # REFUSED, never sanitized into some other command's id.
    cid = str(command_id)
    try:
        _reject_control_chars("host action command id", cid)
    except ValueError as exc:
        log.warning("refusing a host action with an unusable command id", action=action)
        return "failed", {"error": str(exc)}
    try:
        HOST_ACTION_FILE.parent.mkdir(parents=True, exist_ok=True)
        with HOST_ACTION_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"{cid}\t{action}\n")
        log.info("host action queued for host wrapper", action=action, id=command_id)
        return "scheduled", {
            "note": f"host will run '{action}' after this check-in",
            "action": action,
        }
    except Exception as exc:  # noqa: BLE001
        return "failed", {"error": f"could not record host action: {exc}"}


def _run_command(command: str) -> tuple[str, dict]:
    """Execute a queued command. Returns (status, result)."""
    try:
        if command in _DIAG_COMMANDS:
            return _run_diag(command)
        if command == "collect-logs":
            return _collect_logs()
        if command == "run-scan":
            from .discovery import interfaces as iface_mod
            from .scan import run_scan

            iface = iface_mod.primary_interface()
            if not iface:
                return "failed", {"error": "no primary interface"}
            scan_id = run_scan(
                interface=iface, trigger_reason="dashboard:run-scan", force=True, is_primary=True
            )
            return ("done", {"scan_id": scan_id}) if scan_id else ("failed", {"error": "scan did not run"})

        if command == "upload-now":
            from datetime import timedelta

            recent = list_scan_runs(limit=10)
            rc = next((s for s in recent if s.get("completed_at")), None)
            if rc is None:
                return "failed", {"error": "no completed scans"}
            completed_at = rc["completed_at"]
            if completed_at.tzinfo is None:
                completed_at = completed_at.astimezone()
            window_end = completed_at.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
            res = uploader_mod.build_and_upload_hour(window_end)
            ok = res.get("status") in ("uploaded", "saved_only", "skipped")
            return ("done" if ok else "failed", {"status": res.get("status")})

        # NOTE: the two below are NCM — they act on NETWORK DEVICES (switches /
        # routers) over SSH, NOT on this box. Hence the `device-` prefix.
        # Both device- branches catch their OWN exceptions and report a CODE. The
        # generic handler at the bottom of this function returns `str(exc)`, which is
        # fine for host commands but not for these: an SSH library string routinely
        # embeds the device username and connection detail, and this payload is
        # rendered verbatim in a browser. device_config's own functions never raise,
        # so this only fires for something around them (target-file IO, storage) —
        # but that is exactly the case nobody would think to scrub later.
        if command.startswith("device-ssh-test"):
            from .discovery import device_config as devcfg

            try:
                res = devcfg.test_targets()
            except Exception as exc:  # noqa: BLE001
                log.warning("device ssh test failed", error=str(exc))
                return "failed", {"error": "error.unclassified"}
            return "done", res

        if command.startswith("device-backup-now"):
            from .discovery import device_config as devcfg

            try:
                targets = devcfg.load_targets()
                if not targets:
                    return "failed", {"error": "no device targets configured"}
                res = devcfg.fetch_all(targets)
                devcfg._store(res)  # noqa: SLF001 — same module, mirrors collect_and_store
            except Exception as exc:  # noqa: BLE001
                log.warning("device backup failed", error=str(exc))
                return "failed", {"error": "error.unclassified"}
            return "done", {"stats": res.get("stats", {})}

        return "failed", {"error": f"unknown command {command!r}"}
    except Exception as exc:  # noqa: BLE001
        log.warning("command failed", command=command, error=str(exc))
        return "failed", {"error": str(exc)}


def _store_token(token: str) -> None:
    try:
        # Created 0600 before the token is written: write_text + chmod left it
        # world-readable (umask 022) for a moment, and a chmod does not close a
        # descriptor another local process already opened.
        _write_file_atomic(TOKEN_FILE, token, 0o600)
    except Exception as exc:  # noqa: BLE001
        log.warning("could not store enroll token", error=str(exc))


def _current_token(settings) -> str:
    """Token from env (manual enroll) else the auto-enroll state file."""
    if settings.enroll_token:
        return settings.enroll_token
    try:
        return TOKEN_FILE.read_text().strip()
    except Exception:
        return ""


# --- 401 self-heal (Fable audit 01 #5) --------------------------------------
# A stored token can die while the box is healthy: a superadmin rotates or
# clears the enrollment (the dashboard's own re-pair flow), a DB restore, or a
# slug-collision enroll under the old pre-hardening behavior. The box then 401s
# on every check-in FOREVER — auto-enroll only runs when the token is EMPTY, so
# a stale token never heals, and every failure is swallowed as a warning. The
# dashboard's "clear the enrollment to let the box auto-re-pair" flow silently
# assumed this self-heal existed.
#
# On 3 CONSECUTIVE check-in 401s (persisted across runs — check-in is a fresh
# process each cycle), a FILE-sourced token is deleted so the next cycle
# auto-enrolls. An ENV-sourced token (NETMON_ENROLL_TOKEN) is never touched:
# the operator pinned it on purpose, and we log instead. Three-in-a-row is
# cheap insurance against a one-off middlebox/deploy blip; a real revocation
# clears in ~3 cycles (~15 min). Clearing the local token cannot enable a
# hijack — minting is refused server-side while an active enrollment exists.
CHECKIN_401_COUNT_FILE = Path("/var/lib/netmon/checkin-401-count")
CHECKIN_401_CLEAR_THRESHOLD = 3
# After the dashboard REFUSES an enroll (bad key, or 409 already-enrolled), hold
# off for an hour instead of re-asking every cycle — a 409 needs a superadmin to
# clear the old enrollment, and hammering it just floods the security-event log.
# Network failures do NOT back off; retrying an outage next cycle is correct.
ENROLL_BACKOFF_FILE = Path("/var/lib/netmon/enroll-backoff")
ENROLL_BACKOFF_SEC = 60 * 60


def _read_int_file(path: Path) -> int:
    try:
        return int(path.read_text().strip())
    except Exception:
        return 0


def _write_int_file(path: Path, value: int) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(value))
    except Exception as exc:  # noqa: BLE001
        log.warning("could not persist state file", path=str(path), error=str(exc))


def _note_checkin_auth(settings, status: int | None) -> None:
    """Track consecutive check-in 401s; clear a dead FILE token at the threshold."""
    if status != 401:
        # Any answered non-401 (or network failure, status None) breaks the
        # consecutive-401 evidence. Only touch the fs when there is a count.
        if _read_int_file(CHECKIN_401_COUNT_FILE) != 0:
            _write_int_file(CHECKIN_401_COUNT_FILE, 0)
        return
    count = _read_int_file(CHECKIN_401_COUNT_FILE) + 1
    _write_int_file(CHECKIN_401_COUNT_FILE, count)
    if count < CHECKIN_401_CLEAR_THRESHOLD:
        log.warning("check-in unauthorized (token revoked?)", consecutive=count)
        return
    if settings.enroll_token:
        # Operator-pinned env token: never delete config we don't own. Loud log —
        # this box needs a rotated NETMON_ENROLL_TOKEN installed.
        log.error(
            "check-in unauthorized %d times in a row with an ENV-provided token — "
            "NETMON_ENROLL_TOKEN is revoked or wrong; install a rotated token",
            count,
        )
        return
    try:
        TOKEN_FILE.unlink(missing_ok=True)
        _write_int_file(CHECKIN_401_COUNT_FILE, 0)
        log.error(
            "stored enroll token rejected %d times in a row — cleared it; will "
            "auto-re-enroll next cycle (needs the enrollment cleared dashboard-side "
            "if this box was deliberately revoked)",
            count,
        )
        audit("enroll_token_self_cleared", consecutive_401s=count)
    except Exception as exc:  # noqa: BLE001
        log.warning("could not clear rejected enroll token", error=str(exc))


def _auto_enroll(settings, url: str) -> str:
    """Self-register with the shared bootstrap key; return the issued token or ''."""
    if not settings.bootstrap_key:
        return ""
    d, s, dev = settings.district_slug, settings.school_slug, settings.device_slug
    if not (d and s and dev):
        log.warning("auto-enroll skipped: identity slugs (district/school/device) not set")
        return ""
    import time

    last_refused = _read_int_file(ENROLL_BACKOFF_FILE)
    if last_refused and time.time() - last_refused < ENROLL_BACKOFF_SEC:
        log.info("auto-enroll backing off (dashboard refused recently; superadmin action needed)")
        return ""
    resp, status = _post_status(
        f"{url}/api/sensor/enroll",
        None,
        {"bootstrapKey": settings.bootstrap_key, "district": d, "school": s, "device": dev},
    )
    token = (resp or {}).get("token") if isinstance(resp, dict) else None
    if not token:
        if status is not None and 400 <= status < 500:
            # The dashboard ANSWERED and said no (bad key, or 409: identity already
            # enrolled — someone must clear the old enrollment / install a rotated
            # token). Asking again every cycle can't succeed and floods the
            # security log, so hold off for a while.
            _write_int_file(ENROLL_BACKOFF_FILE, int(time.time()))
            log.warning(
                "auto-enroll refused by dashboard",
                status=status,
                hint="409 = identity already enrolled; a superadmin must clear it",
            )
        else:
            log.warning("auto-enroll failed (dashboard unreachable); will retry next cycle")
        return ""
    try:
        ENROLL_BACKOFF_FILE.unlink(missing_ok=True)
    except Exception:  # noqa: BLE001
        pass
    _store_token(token)
    log.info("auto-enrolled with dashboard; per-sensor token stored")
    audit("dashboard_auto_enrolled", district=d, school=s, device=dev)
    return token


# Multi-schedule cron list (pushed from the dashboard) + the per-day "already
# fired" ledger, both JSON files (not env — see _apply_config).
IPERF_SCHEDULES_FILE = Path("/var/lib/netmon/iperf-schedules.json")
IPERF_SLOTS_FILE = Path("/var/lib/netmon/iperf-slots.json")
# Wi-Fi join profiles (WIFI-6): the list of networks the experience battery joins,
# measures + leaves, pushed from the dashboard. Rides a JSON FILE (not env) for the
# same reason as the iperf schedules — quotes/commas/braces don't survive systemd
# EnvironmentFile parsing — AND it carries per-network secrets, so the file is 0600.
WIFI_PROFILES_FILE = Path("/var/lib/netmon/wifi-profiles.json")
# Fire a slot if we check in within this window after its scheduled time (covers
# the ~10-min check-in gap + a missed beat) — but never run it hours late.
IPERF_SLOT_GRACE_SEC = 45 * 60


def _write_iperf_schedules(schedules: list) -> None:
    """Persist the pushed iperf schedule list to the JSON file the scheduler reads."""
    _write_file_atomic(IPERF_SCHEDULES_FILE, json.dumps(schedules), 0o644)


def _write_wifi_profiles(profiles: list) -> None:
    """Persist the pushed Wi-Fi join profiles to the 0600 JSON file the host
    experience battery (scripts/netmon-wifi-experience.sh) reads. Full-replace, like
    the iperf schedules; 0600 because each profile carries its resolved per-sensor
    secret (PSK / 802.1X password). Written to a temp created 0600 from the start,
    then atomically renamed, so the secret is never briefly world-readable nor a
    partial write ever seen by the host script."""
    payload = json.dumps(profiles if isinstance(profiles, list) else [])
    _write_file_atomic(WIFI_PROFILES_FILE, payload)


def _write_dhcp_targets(targets: list) -> None:
    """Persist the pushed authorized-DHCP-server targets to the 0600 JSON file the
    collector's dhcp_server module reads (DHCP-2). 0600 because each target carries
    a WinRM credential; written to a temp created 0600 from the start then atomically
    renamed, so the secret is never briefly world-readable nor a partial write ever
    read. Full-replace, like the Wi-Fi profiles (an empty list clears it)."""
    from .discovery.dhcp_server import TARGETS_FILE

    payload = json.dumps(targets if isinstance(targets, list) else [])
    _write_file_atomic(TARGETS_FILE, payload)


def _write_device_config_targets(targets: list) -> None:
    """Persist the pushed device-config-backup targets to the 0600 JSON file the
    collector's device_config module reads (NCM-1). 0600 because each target carries
    an SSH credential; temp created 0600 from the start then atomically renamed, so
    the secret is never briefly world-readable nor a partial write ever read.
    Full-replace, like the DHCP targets (an empty list clears it)."""
    from .discovery.device_config import TARGETS_FILE

    payload = json.dumps(targets if isinstance(targets, list) else [])
    _write_file_atomic(TARGETS_FILE, payload)


def _report_iperf(url: str, token: str | None, res: dict, trigger: str) -> None:
    """POST an iperf result to the dashboard (best-effort)."""
    from datetime import UTC, datetime

    _post_result(
        url,
        token,
        "/api/sensor/iperf-result",
        {
            "trigger": trigger,
            "serverHost": res.get("server"),
            "serverPort": res.get("port"),
            "protocol": res.get("protocol"),
            "direction": res.get("direction"),
            "durationSec": res.get("duration"),
            "throughputMbps": res.get("throughput_mbps"),
            "retransmits": res.get("retransmits"),
            "jitterMs": res.get("jitter_ms"),
            "lossPct": res.get("loss_pct"),
            "ok": res.get("ok", False),
            "error": res.get("error"),
            "raw": res.get("raw"),
            "startedAt": datetime.now(UTC).isoformat(),
        },
    )


def _run_iperf_command(url: str, token: str | None, args: dict, trigger: str) -> tuple[str, dict]:
    """On-demand iperf run from the command queue; reports the full result and
    returns a short command-status summary."""
    from .iperf import run_iperf

    res = run_iperf(
        server=str(args.get("server") or ""),
        port=int(args.get("port") or 5201),
        protocol=str(args.get("protocol") or "tcp"),
        direction=str(args.get("direction") or "down"),
        duration=int(args.get("duration") or 10),
    )
    _report_iperf(url, token, res, trigger)
    if res.get("ok"):
        return "done", {"throughput_mbps": res.get("throughput_mbps")}
    return "failed", {"error": res.get("error")}


def _load_iperf_schedules() -> list[dict]:
    try:
        data = json.loads(IPERF_SCHEDULES_FILE.read_text())
        return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def _load_iperf_slots() -> dict:
    try:
        data = json.loads(IPERF_SLOTS_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save_iperf_slots(slots: dict) -> None:
    try:
        IPERF_SLOTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        IPERF_SLOTS_FILE.write_text(json.dumps(slots))
    except Exception as exc:  # noqa: BLE001
        log.warning("could not persist iperf slots", error=str(exc))


def _run_iperf_slot(
    url: str, token: str | None, settings, proto: str, direction: str, duration: int
) -> None:
    """Run one scheduled slot. 'both' = a download then an upload (two results)."""
    from .iperf import run_iperf

    dirs = ["down", "up"] if direction == "both" else [direction]
    for d in dirs:
        res = run_iperf(
            server=settings.iperf_server,
            port=settings.iperf_port,
            protocol=proto,
            direction=d,
            duration=duration,
        )
        _report_iperf(url, token, res, "scheduled")


def _maybe_scheduled_iperf(url: str, token: str | None, settings) -> None:
    """Run any iperf schedule whose time-of-day + day-of-week has arrived and that
    hasn't fired yet today. Cron-style and evaluated in settings.iperf_timezone, so
    "5am" means 5am there regardless of the box's OS clock; each run is deduped per
    day via a slot ledger. Schedules are pushed from the dashboard's Speed &
    Bandwidth / sensor panel and persisted to IPERF_SCHEDULES_FILE."""
    from datetime import datetime

    if not settings.iperf_enabled or not settings.iperf_server:
        return
    schedules = _load_iperf_schedules()
    if not schedules:
        return

    try:
        from zoneinfo import ZoneInfo

        now = datetime.now(ZoneInfo(settings.iperf_timezone))
    except Exception:  # noqa: BLE001 — unknown zone / no tzdata → box-local clock
        now = datetime.now().astimezone()
    weekday = now.weekday()  # Mon=0 .. Sun=6 (matches the dashboard's day indices)
    today = now.strftime("%Y-%m-%d")

    slots = _load_iperf_slots()
    fired = False
    for sched in schedules:
        if not isinstance(sched, dict):
            continue
        day_set = {int(d) for d in (sched.get("days") or []) if isinstance(d, (int, float))}
        if weekday not in day_set:
            continue
        proto = "udp" if sched.get("protocol") == "udp" else "tcp"
        direction = sched.get("direction") or "down"
        if direction not in ("down", "up", "both"):
            direction = "down"
        try:
            duration = max(1, min(int(sched.get("duration") or 10), 60))
        except (TypeError, ValueError):
            duration = 10
        for hhmm in sched.get("times") or []:
            parts = str(hhmm).split(":")
            if len(parts) != 2:
                continue
            try:
                scheduled = now.replace(
                    hour=int(parts[0]), minute=int(parts[1]), second=0, microsecond=0
                )
            except ValueError:
                continue  # out-of-range HH/MM
            delta = (now - scheduled).total_seconds()
            if delta < 0 or delta > IPERF_SLOT_GRACE_SEC:
                continue  # not due yet, or too late to be useful
            slot_key = f"{proto}|{direction}|{hhmm}"
            if slots.get(slot_key) == today:
                continue  # already ran this slot today
            log.info(
                "running scheduled iperf", protocol=proto, direction=direction, at=str(hhmm)
            )
            _run_iperf_slot(url, token, settings, proto, direction, duration)
            slots[slot_key] = today
            fired = True
    if fired:
        # Keep only today's fires so the ledger doesn't accumulate stale slots.
        _save_iperf_slots({k: v for k, v in slots.items() if v == today})


SPEEDTEST_LAST_FILE = Path("/var/lib/netmon/speedtest-last-run")
# PERF-2 backoff. A `unavailable` speed test means speed.cloudflare.com REFUSED
# the probe (429 above all) — self-inflicted load, not a network fault: districts
# routinely run several sensors behind one egress IP. Retrying on the normal
# cadence just feeds the limiter, so a refused run parks the scheduler for an
# hour (or the configured interval, whichever is longer).
#
# ONLY `unavailable` backs off. A genuinely `failed` run means the district's
# link is broken, and that is precisely the signal we must keep measuring.
SPEEDTEST_COOLDOWN_FILE = Path("/var/lib/netmon/speedtest-cooldown-until")
SPEEDTEST_REFUSED_COOLDOWN_SEC = 3600
# ...and a third ledger, for slots the box could not ATTEMPT (see
# _missed_speedtest_on_failure). It is deliberately NOT SPEEDTEST_LAST_FILE: the
# real slot must stay unconsumed so the genuine test runs the moment the link
# returns, while this one caps the recorded non-attempts at one per interval.
SPEEDTEST_MISSED_FILE = Path("/var/lib/netmon/speedtest-missed-slot")
# PERF-5 website performance: the URL list (a real list → JSON file, not env) + the
# scheduler's last-run ledger. The list is pushed from the dashboard's district-
# managed website config; the dashboard always sends a non-empty list (its defaults
# if the district hasn't customized), so the collector needs no built-in defaults.
WEBPERF_URLS_FILE = Path("/var/lib/netmon/webperf-urls.json")
WEBPERF_LAST_FILE = Path("/var/lib/netmon/webperf-last-run")


def _report_speedtest(
    url: str,
    token: str | None,
    res: dict,
    trigger: str,
    *,
    spool_only: bool = False,
) -> None:
    """POST a public-speedtest result to the dashboard (best-effort).

    spool_only: mirrors _report_latency's flag of the same name. The check-in POST
    for this cycle has already failed, so the dashboard is KNOWN unreachable and an
    attempt would only burn the full urllib timeout on a path whose whole purpose
    is to exit fast. Write it straight to the spool and let a later check-in drain
    it. `startedAt` is stamped here, at record time, so a row delivered hours later
    still lands in the bucket where the slot actually fell.

    One builder either way, on purpose: a second copy of this payload is exactly
    how a field name drifts between the healthy and the outage path, and a shape
    that only the failure path emits is the shape nobody notices is wrong.
    """
    from datetime import UTC, datetime

    payload = {
        "trigger": trigger,
        "provider": res.get("provider"),
        "downloadMbps": res.get("download_mbps"),
        "uploadMbps": res.get("upload_mbps"),
        "latencyMs": res.get("latency_ms"),
        "jitterMs": res.get("jitter_ms"),
        "lossPct": res.get("loss_pct"),
        "server": res.get("server"),
        "isp": res.get("isp"),
        "resultUrl": res.get("result_url"),
        "externalIp": res.get("external_ip"),
        "ok": res.get("ok", False),
        # More states than `ok` has room for: "ok" | "failed" | "unavailable"
        # | "not_attempted". `ok` keeps its old meaning; `status` is what tells
        # the dashboard whether a non-ok row is evidence about the link, just the
        # provider refusing us, or a slot the box never got to attempt. Additive
        # and optional — an older dashboard that knows only the first three still
        # sees ok=false, null measurements and a plain-language `error`. See
        # collector/speedtest.py.
        "status": res.get("status"),
        "error": res.get("error"),
        "raw": res.get("raw"),
        "startedAt": datetime.now(UTC).isoformat(),
    }
    if spool_only:
        _spool_result("/api/sensor/speedtest-result", payload)
        return
    _post_result(url, token, "/api/sensor/speedtest-result", payload)


def _run_speedtest_command(url: str, token: str | None, args: dict, trigger: str) -> tuple[str, dict]:
    """On-demand speed test from the command queue. Cloudflare is the only
    provider (Ookla removed); reports the result, returns a short status."""
    from .speedtest import run_speedtest

    res = run_speedtest("cloudflare", duration=int(args.get("duration") or 5))
    _report_speedtest(url, token, res, trigger)
    # An operator asked for this run, so it is NOT subject to the refusal cooldown
    # — but the answer must still say which of the three things happened. The
    # command-queue vocabulary is a closed set ("done"|"failed"|"scheduled"), so
    # a refusal stays "failed" there (it produced no measurement) and `status`
    # rides the free-form result object to say the link was never tested.
    summary = (
        {"download_mbps": res.get("download_mbps"), "upload_mbps": res.get("upload_mbps")}
        if res.get("ok")
        else {"error": res.get("error")}
    )
    summary["status"] = res.get("status")
    return ("done" if res.get("ok") else "failed"), {"cloudflare": summary}


def _maybe_scheduled_speedtest(url: str, token: str | None, settings) -> None:
    """Run the scheduled Cloudflare speed test if enabled and the interval elapsed."""
    import time

    if not settings.speedtest_enabled:
        return
    now = time.time()
    if _speedtest_cooling_off(now):
        return
    if now - _read_epoch_file(SPEEDTEST_LAST_FILE) < _speedtest_interval_sec(settings):
        return
    from .speedtest import run_speedtest

    res = run_speedtest("cloudflare")
    _report_speedtest(url, token, res, "scheduled")
    try:
        SPEEDTEST_LAST_FILE.parent.mkdir(parents=True, exist_ok=True)
        SPEEDTEST_LAST_FILE.write_text(str(now))
    except Exception as exc:  # noqa: BLE001
        log.warning("could not persist speedtest last-run", error=str(exc))
    _record_speedtest_cooldown(res, now)


def _read_epoch_file(path: Path) -> float:
    """The epoch seconds held in a one-line ledger file, or 0.0 if unreadable.

    0.0 means "never" — which is the right answer for a missing file (a box that
    has never run the probe is due now) and the safe one for a corrupt file
    (record/measure again rather than stay silent forever)."""
    try:
        return float(path.read_text().strip())
    except Exception:  # noqa: BLE001 — missing or garbage ledger: treat as never
        return 0.0


def _speedtest_interval_sec(settings) -> float:
    """The effective speed-test interval, including the 15-minute bandwidth floor.

    Read by BOTH the scheduler and the missed-slot recorder below. If the two ever
    disagreed, the recorder would either invent non-attempts on cycles the real
    test would have skipped anyway, or stay silent through slots that genuinely
    were missed — so they share one expression rather than two copies of it."""
    return float(max(900, settings.speedtest_schedule_sec))


def _speedtest_cooling_off(now: float) -> bool:
    """True while a refused probe's backoff is still in force.

    A cooldown further out than SPEEDTEST_REFUSED_COOLDOWN_SEC cannot have been
    written by us at a sane clock, so it is ignored rather than trusted: a box
    whose clock jumped forward once must not stop speed-testing forever."""
    try:
        until = float(SPEEDTEST_COOLDOWN_FILE.read_text().strip())
    except Exception:
        return False
    if until <= now:
        return False
    if until - now > SPEEDTEST_REFUSED_COOLDOWN_SEC:
        log.warning(
            "ignoring an implausible speedtest cooldown (clock moved?)",
            seconds_remaining=round(until - now),
        )
        return False
    return True


def _record_speedtest_cooldown(res: dict, now: float) -> None:
    """Arm the backoff after a REFUSED run; clear it after any other outcome."""
    try:
        if res.get("status") == "unavailable":
            SPEEDTEST_COOLDOWN_FILE.parent.mkdir(parents=True, exist_ok=True)
            SPEEDTEST_COOLDOWN_FILE.write_text(str(now + SPEEDTEST_REFUSED_COOLDOWN_SEC))
            log.warning(
                "speed test refused by the provider — backing off",
                cooldown_sec=SPEEDTEST_REFUSED_COOLDOWN_SEC,
                error=res.get("error"),
            )
        else:
            SPEEDTEST_COOLDOWN_FILE.unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("could not persist speedtest cooldown", error=str(exc))


def _missed_speedtest_on_failure(
    url: str, token: str | None, settings, http_status: int | None
) -> None:
    """RECORD — never run — a scheduled speed slot that a dead check-in preempted.

    The defect this closes is silence. `_maybe_scheduled_speedtest` sits below
    run_checkin's failure early-return, so during a WAN outage the slot was simply
    skipped: a day's speedtest_samples went 4 -> 3 -> 0 with not one failure on
    file. Zero rows is the one result a reader cannot interpret, and downstream it
    is read backwards — the dashboard's nightly prompt treats "no samples, no
    refusals" as "nothing arrived at all, a sensor or upload question, not a
    bandwidth one". So a three-day WAN outage on a perfectly healthy sensor sent
    the tech to the sensor. Same GAP-not-a-ROW mistake the latency probe fixed
    above (_maybe_latency(offline=True)), one channel over.

    What is NOT done here, deliberately: run the probe. On a box whose check-in
    just died in the network, a speed test is 16 parallel streams each free to burn
    their full 60s timeout — many seconds on the one code path that exists to exit
    fast — for a result that is very likely undeliverable anyway, and that the
    latency probe two lines up already covers properly. What we can state without
    touching the network is that the slot came due and no probe was made, so that
    is what this records — no more (see the message below).
    """
    import time

    # Same gate as _wan_path_on_failure, for the same reason. A dashboard that
    # ANSWERED (a 502 mid-deploy, a 401 on a rotated token) says nothing about this
    # box's path to the internet: the link is fine, the real speed test would
    # succeed, and the slot just waits for the next check-in a few minutes later.
    # Only a request that never completed (DNS, TCP, TLS, timeout) means the box
    # had no path — the one case where "not attempted" is the honest record rather
    # than a guess dressed as one.
    if http_status is not None:
        return
    if not settings.speedtest_enabled:
        return
    now = time.time()
    # A provider cooldown means no probe was going to be attempted this cycle
    # anyway, so blaming the absent sample on the outage would misattribute it. The
    # refusal is already on record as its own `unavailable` row, and the cooldown
    # is bounded at an hour.
    if _speedtest_cooling_off(now):
        return
    interval = _speedtest_interval_sec(settings)
    # Nothing has been missed until the slot actually comes due. Note this READS
    # the real scheduler's ledger and never writes it: consuming the slot here
    # would make the box wait a further full interval after the link returns before
    # taking the measurement the outage was preventing.
    if now - _read_epoch_file(SPEEDTEST_LAST_FILE) < interval:
        return
    # ...and its own ledger caps the record at one row per interval. Check-in runs
    # every few minutes, so without this a three-day outage would spool ~1,400
    # identical rows — on its own enough to evict that outage's ONSET from the
    # file-capped result spool, which is precisely what the spool's per-cycle
    # batching exists to prevent. One row per interval reproduces the cadence of
    # the test it stands in for: a day of outage reads as 4 recorded non-attempts,
    # not 0 samples and not 1,400 of them.
    if now - _read_epoch_file(SPEEDTEST_MISSED_FILE) < interval:
        return
    from .speedtest import not_attempted

    # Says only what is known. "The box had no path off the site" would be a
    # verdict we did not measure: a dashboard that is itself down produces the
    # same `http_status is None` (the caveat _wan_path_on_failure already carries),
    # and in that case the district's link is fine. What IS established is the
    # narrow fact this row exists to record — the slot came due, the check-in got
    # no reply at all, and so no probe was made. The latency probe running two
    # lines above is what says whether the link itself is up.
    res = not_attempted(
        "not attempted — the scheduled speed test came due during a check-in that "
        "got no reply at all from the dashboard, so no probe was made",
        reason="checkin_unreachable",
        schedule_sec=int(interval),
    )
    # Spool, never POST: the dashboard is known unreachable this cycle. One small
    # JSON write, no network, so the early return stays fast.
    _report_speedtest(url, token, res, "scheduled", spool_only=True)
    try:
        SPEEDTEST_MISSED_FILE.parent.mkdir(parents=True, exist_ok=True)
        SPEEDTEST_MISSED_FILE.write_text(str(now))
    except Exception as exc:  # noqa: BLE001 — best-effort, like the other ledgers
        log.warning("could not persist speedtest missed-slot ledger", error=str(exc))


def _report_latency(
    url: str,
    token: str | None,
    results: list[dict],
    trigger: str,
    *,
    spool_only: bool = False,
) -> None:
    """POST each latency probe result to the dashboard (best-effort).

    spool_only: the dashboard is already known-unreachable this cycle (the
    check-in POST itself just failed), so don't attempt delivery at all — each
    attempt would burn the full urllib timeout against an endpoint we know is
    down, 4× per cycle. Write the whole cycle to the spool as ONE file instead and
    let a later check-in drain it. `startedAt` is stamped at measurement time, so
    however late the rows arrive they land in the right time bucket.
    """
    from datetime import UTC, datetime

    ts = datetime.now(UTC).isoformat()
    payloads = [
        {
            "trigger": trigger,
            "label": r.get("label"),
            "target": r.get("host"),
            "latencyMs": r.get("latency_ms"),
            "jitterMs": r.get("jitter_ms"),
            "lossPct": r.get("loss_pct"),
            "ok": r.get("ok", False),
            "error": r.get("error"),
            "startedAt": ts,
        }
        for r in results
    ]
    if spool_only:
        _spool_results("/api/sensor/latency-result", payloads)
        return
    for payload in payloads:
        _post_result(url, token, "/api/sensor/latency-result", payload)


def _write_webperf_urls(urls: list) -> None:
    """Persist the pushed website list (PERF-5) to the JSON file the prober reads —
    a real list, so it rides a file not the env (cf. _write_iperf_schedules)."""
    _write_file_atomic(
        WEBPERF_URLS_FILE,
        json.dumps(urls if isinstance(urls, list) else []),
        0o644,
    )


def _load_webperf_urls() -> list[str]:
    try:
        data = json.loads(WEBPERF_URLS_FILE.read_text())
        return [str(u) for u in data if str(u).strip()] if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def _report_webperf(
    url: str, token: str | None, results: list[dict], trigger: str,
    *, started_at: str | None = None, spool_only: bool = False,
) -> None:
    """Preserve the measurement cycle identity through delivery and replay."""
    from datetime import UTC, datetime

    ts = started_at or datetime.now(UTC).isoformat()
    payloads = [{
        "trigger": trigger, "url": r.get("url"),
        "dnsMs": r.get("dns_ms"), "tcpMs": r.get("tcp_ms"),
        "tlsMs": r.get("tls_ms"), "ttfbMs": r.get("ttfb_ms"),
        "totalMs": r.get("total_ms"), "httpStatus": r.get("http_status"),
        "sizeBytes": r.get("size_bytes"), "speedMbps": r.get("speed_mbps"),
        "ok": r.get("ok", False), "error": r.get("error"), "startedAt": ts,
    } for r in results]
    if spool_only:
        _spool_results("/api/sensor/webperf-result", payloads)
    else:
        for payload in payloads:
            _post_result(url, token, "/api/sensor/webperf-result", payload)


def _maybe_webperf(url: str, token: str | None, settings, *, offline: bool = False) -> None:
    """Run bounded website probes on either check-in path, with a 3-minute floor."""
    import time

    if not getattr(settings, "webperf_enabled", False):
        return
    urls = _load_webperf_urls()
    if not urls:
        return
    now = time.time()
    try:
        last = float(WEBPERF_LAST_FILE.read_text().strip())
    except Exception:
        last = 0.0
    # Tolerate timer jitter; otherwise a 179.9-second wake skips a whole cycle.
    if now - last < max(180, settings.webperf_schedule_sec) - 5:
        return
    from datetime import UTC, datetime

    from .webperf import probe_urls
    started_at = datetime.fromtimestamp(now, UTC).isoformat()
    # Eight destinations at ten seconds each keeps this below a check-in cycle.
    # Extra configured targets remain missing coverage, never fabricated success.
    results = probe_urls(urls[:8], timeout=10)
    _report_webperf(url, token, results, "scheduled", started_at=started_at, spool_only=offline)
    try:
        WEBPERF_LAST_FILE.parent.mkdir(parents=True, exist_ok=True)
        WEBPERF_LAST_FILE.write_text(str(now))
    except Exception as exc:  # noqa: BLE001
        log.warning("could not persist webperf last-run", error=str(exc))


# The host's resolver files, as docker-compose.yml mounts them into the collector
# container. ORDER IS THE FIX: the collector runs `network_mode: host`, so its own
# /etc/resolv.conf is literally the host's — and on these Ubuntu boxes that file
# names systemd-resolved's LOCAL STUB (127.0.0.53), not a resolver on the network.
# /run/systemd/resolve/resolv.conf is the file that lists the district's real
# upstreams, so it is consulted first. discovery/dns_health.py reads the same three
# paths in the same order for the same reason — keep the two lists in step.
_RESOLV_CONF_PATHS: tuple[Path, ...] = (
    Path("/etc/host-systemd-resolv.conf"),  # host /run/systemd/resolve/resolv.conf
    Path("/etc/host-resolv.conf"),          # host /etc/resolv.conf
    Path("/etc/resolv.conf"),               # container's own (== host's under network_mode: host)
)

# Anchored and single-token, so `nameserver 10.0.0.1 junk` is ignored rather than
# half-read. The character class is shape only — it is NOT what makes this safe.
# The guarantee that nothing can reach `ping` as an OPTION instead of the bare
# operand it is meant to be (the hazard documented for the dashboard-pushed
# latency_targets) is ipaddress.ip_address() in _dns_latency_target: a value that
# is not a literal IP address is dropped, and no literal IP starts with "-".
_NAMESERVER_RE = re.compile(r"^nameserver\s+([0-9A-Fa-f:.]+)\s*$")


def _resolv_nameservers() -> list[str]:
    """Every nameserver the host is configured with, best-effort, in file order.

    De-duped, first occurrence wins. A missing mount is normal (a box that has not
    recreated its container since the mounts were added), and Docker materializes a
    bind mount whose source does not exist as an empty DIRECTORY — so read_text()
    can raise IsADirectoryError as easily as FileNotFoundError. Both are OSError.
    """
    out: list[str] = []
    seen: set[str] = set()
    for path in _RESOLV_CONF_PATHS:
        try:
            # read_bytes + errors="replace", NOT read_text: a single non-UTF-8 byte
            # anywhere in the file (a hand-edited /etc/resolv.conf with an accented
            # comment) makes read_text raise UnicodeDecodeError, which is a
            # ValueError — NOT an OSError. The reader it replaced had a blanket
            # `except Exception`, so catching only OSError here would have turned a
            # cosmetic byte into a failed check-in on every cycle: no config apply,
            # no queued update, no host action, forever. Decoding leniently also
            # keeps the good nameserver lines usable instead of discarding the file.
            text = path.read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        for line in text.splitlines():
            m = _NAMESERVER_RE.match(line.strip())
            if not m:
                continue
            ip = m.group(1)
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
    return out


def _dns_latency_target() -> tuple[str | None, str | None]:
    """Pick the latency probe's 'dns' target: (host, unavailable_reason).

    `reason is None` means `host` is a real, non-loopback resolver out on the
    district's network — ping it, the measurement means something.

    A non-None `reason` means the only thing configured is a loopback stub. `host`
    is then that stub, carried purely so the reported row still NAMES the resolver
    the box is pointed at; it must not be pinged. Pinging 127.0.0.53 measures the
    sensor's own loopback and reports a flawless DNS path no matter what the
    district's resolvers are doing — worse than reporting nothing, because the
    dashboard renders it as a healthy DNS path nobody measured.

    Both None: no nameserver anywhere. Unchanged from before — no 'dns' row at all,
    which asserts nothing. (dns_health.py covers "the box has no resolvers".)
    """
    stub: tuple[str, str] | None = None   # (address, what it is)
    for ip in _resolv_nameservers():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        # is_unspecified as well as is_loopback: 0.0.0.0 is NOT loopback by
        # ipaddress's reckoning, but Linux routes a ping to it straight at
        # 127.0.0.1 — so treating it as a real target would reproduce this exact
        # bug (a flawless measurement of the box's own stack) through a different
        # literal. Same for `::`.
        if addr.is_loopback or addr.is_unspecified:
            if stub is None:
                stub = (
                    ip,
                    "systemd-resolved's local stub" if addr.is_loopback
                    else "an unspecified address",
                )
            continue
        return ip, None
    if stub is not None:
        return stub[0], (
            f"not measured: the only nameserver configured is {stub[0]} "
            f"({stub[1]}); no upstream resolver was visible to the collector"
        )
    return None, None


# Latch for the stub-only notice below: a standing condition, logged once.
_dns_unavailable_logged = False


def _maybe_latency(url: str, token: str | None, settings, *, offline: bool = False) -> None:
    """Probe latency/jitter/loss to internet + gateway + DNS each check-in (cheap).

    offline: this cycle's check-in already failed, so the dashboard is unreachable.
    The probe still RUNS — that is exactly the sample worth having — but its results
    go straight to the spool rather than through a POST that would only time out.
    The trigger stays "scheduled": the dashboard's latency-result route maps
    anything that isn't "manual" to "scheduled", so a new value would be silently
    coerced anyway. `ok=false` + `lossPct=100` on the internet targets while the
    gateway target still answers is what distinguishes a WAN outage from a dead box.

    The 'dns' target is the district's real upstream resolver, NOT the local
    systemd-resolved stub (see _dns_latency_target). What this adds over the
    per-scan dns_health probes is a different measurement, not a duplicate one:
    dns_health asks `dig` whether a resolver ANSWERS and answers correctly, once a
    scan, into the hourly bundle. This is the ICMP PATH to that resolver — jitter
    and packet loss, which dig cannot report — sampled every check-in and posted
    live, so a degrading link to the resolver is separable from a sick resolver.
    """
    global _dns_unavailable_logged
    if not settings.latency_enabled:
        return
    from . import latency as latency_mod

    targets: list[tuple[str, str]] = []
    for host in str(settings.latency_targets or "").split(","):
        host = host.strip()
        if host:
            targets.append(("internet", host))
    gw = latency_mod.default_gateway()
    if gw:
        targets.append(("gateway", gw))
    # Belt and braces. A latency target is a nicety; a check-in is the box's only
    # control plane — if this raises, _apply_config has already run and acked its
    # version, so the box would ack a config it never loads and skip every queued
    # update, on every cycle. Reading a file the operator can edit must not be able
    # to do that, so the failure is contained here as well as inside the reader.
    try:
        dns, dns_unavailable = _dns_latency_target()
    except Exception as exc:  # noqa: BLE001
        log.warning("could not determine a dns latency target", error=str(exc))
        dns, dns_unavailable = None, None
    if dns and not dns_unavailable:
        targets.append(("dns", dns))
    results: list[dict] = []
    if targets:
        try:
            results = latency_mod.probe_latency(targets, count=10)
        except Exception as exc:  # noqa: BLE001
            log.warning("latency probe failed", error=str(exc))
            return
        # probe_latency de-dupes by HOST, so on a network where the router is also
        # the resolver the dns target collides with the gateway and its row simply
        # vanishes. That never happened before this change (the old target was
        # 127.0.0.53, which collides with nothing), and a row that silently
        # disappears is the same trap as one that lies: the operator cannot tell
        # "not measured" from "nobody looked". Re-attach the dns label to the
        # measurement that WAS taken — same host, so the numbers are literally the
        # RTT to the resolver — rather than pinging the identical address twice.
        if dns and not any(r.get("label") == "dns" for r in results):
            same = next((r for r in results if r.get("host") == dns), None)
            if same is not None:
                results.append({**same, "label": "dns"})
    if dns_unavailable:
        # The third state, spelled out on the wire: not ok, and every measurement
        # NULL — including lossPct, which is what keeps this distinguishable from a
        # target that was probed and lost every packet. A row that says "we did not
        # measure this" is the whole point; a 0.1 ms loopback success was the bug.
        # `host` still names the stub so the row identifies what the box is pointed
        # at (and so `target` is never null on the wire).
        results.append(
            {
                "label": "dns",
                "host": dns,
                "ok": False,
                "latency_ms": None,
                "jitter_ms": None,
                "loss_pct": None,
                "error": dns_unavailable,
            }
        )
        # Latched: check-in runs every few minutes, and a stub-only box is a
        # STANDING condition, so logging it each cycle buries the box's journal in
        # a line that never changes. The reported row carries the state; the log is
        # only there to explain it once. Re-arms when the condition clears.
        if not _dns_unavailable_logged:
            _dns_unavailable_logged = True
            log.info("dns latency target unavailable", reason=dns_unavailable)
    else:
        _dns_unavailable_logged = False
    if not results:
        return
    _report_latency(url, token, results, "scheduled", spool_only=offline)


def _report_voice(
    url: str,
    token: str | None,
    results: list[dict],
    *,
    spool_only: bool = False,
) -> None:
    """POST each call-quality result (PERF-9). Same delivery contract as
    _report_latency: spooled for redelivery when the dashboard is unreachable, and
    stamped at measurement time so late rows land in the right bucket."""
    from datetime import UTC, datetime

    ts = datetime.now(UTC).isoformat()
    payloads = [
        {
            "label": r.get("label"),
            "target": r.get("host"),
            "status": r.get("status"),
            "sent": r.get("sent"),
            "received": r.get("received"),
            "lossPct": r.get("loss_pct"),
            "maxLossBurst": r.get("max_loss_burst"),
            "rttAvgMs": r.get("rtt_avg_ms"),
            "rttP95Ms": r.get("rtt_p95_ms"),
            "rttMaxMs": r.get("rtt_max_ms"),
            "jitterMs": r.get("jitter_ms"),
            "rFactor": r.get("r_factor"),
            "mos": r.get("mos"),
            "grade": r.get("grade"),
            "dscp": r.get("dscp"),
            "error": r.get("error"),
            # The internet target's best-effort QoS twin (voice.py docstring):
            # None on every other target. Compared against the EF figures
            # above; equal means inconclusive, never "QoS broken".
            "beStatus": r.get("be_status"),
            "beSent": r.get("be_sent"),
            "beReceived": r.get("be_received"),
            "beLossPct": r.get("be_loss_pct"),
            "beMaxLossBurst": r.get("be_max_loss_burst"),
            "beRttAvgMs": r.get("be_rtt_avg_ms"),
            "beRttP95Ms": r.get("be_rtt_p95_ms"),
            "beJitterMs": r.get("be_jitter_ms"),
            "startedAt": ts,
        }
        for r in results
    ]
    if spool_only:
        _spool_results("/api/sensor/voice-result", payloads)
        return
    for payload in payloads:
        _post_result(url, token, "/api/sensor/voice-result", payload)


def _voice_targets(settings) -> list[tuple[str, str]]:
    """(label, host) for the call-quality probe: the gateway (local path), the
    first internet latency target (internet path), then the district's voice
    servers. Labels are what the dashboard groups and judges by — the gateway row
    is informational, because a router answering from its CPU adds jitter a
    forwarded call never sees."""
    from . import latency as latency_mod

    targets: list[tuple[str, str]] = []
    gw = latency_mod.default_gateway()
    if gw:
        targets.append(("gateway", gw))
    internet = [h.strip() for h in str(settings.latency_targets or "").split(",") if h.strip()]
    if internet:
        targets.append(("internet", internet[0]))
    for host in str(settings.voice_targets or "").split(","):
        host = host.strip()
        # Re-screened here as well as at push time: a hand-edited env file must
        # not be able to put an option in front of ping's host operand.
        if host and not host.startswith("-") and _is_host_token(host):
            targets.append(("voice", host))
    return targets


def _maybe_voice(url: str, token: str | None, settings, *, offline: bool = False) -> None:
    """Run the call-quality probe (PERF-9) each check-in when enabled.

    Runs in the offline path too, like _maybe_latency: the cycles where the
    dashboard is unreachable are the ones most worth measuring, so the results
    are spooled for delivery on recovery rather than skipped. Contained: nothing
    here may break the check-in, which is the box's only control plane.
    """
    if not settings.voice_enabled:
        return
    try:
        from . import voice as voice_mod

        targets = _voice_targets(settings)
        if not targets:
            return
        results = voice_mod.probe_voice(targets)
    except Exception as exc:  # noqa: BLE001
        log.warning("voice probe failed", error=str(exc))
        return
    if results:
        _report_voice(url, token, results, spool_only=offline)


# --- WAN-path evidence (PERF-7) --------------------------------------------
# A district lost its internet for a week and the product could not say what
# broke. The measurement that would have named it can only be taken DURING the
# outage — which is exactly when the dashboard cannot queue a command, because
# the command channel runs over the path being diagnosed. So the decision to
# investigate, and the investigation, both happen here on the box.


# --- PERF-7 capture delivery -------------------------------------------------
# A capture is written by a DETACHED child during an outage, so the parent that
# reports it is a later check-in — one that, by definition, succeeded. That is
# the whole reason this does not go through the result spool:
#
#   * The captures ARE the durable queue. wan_path.save_capture keeps 300 of them
#     on disk, atomically written and evicted oldest-first. Copying each one into
#     the spool would duplicate a durable store that already exists.
#   * _drain_result_spool stops at the FIRST payload the dashboard will not take
#     and returns, and a payload rejected 4xx is never unlinked — so one bad
#     capture at the head of the oldest-first queue would stall redelivery of the
#     LATENCY rows behind it, indefinitely. Those rows are the record of the
#     outage itself. A 6 KB document with a shape the route dislikes is not worth
#     that risk, and keeping captures out of the shared spool removes it entirely.
#
# So: report only from the success path, where the dashboard is known reachable
# (no burning 25s urllib timeouts against a box we already know is unreachable),
# track delivery with a marker file of our own, and bound the work per run.
WAN_PATH_REPORTED_FILE = Path("/var/lib/netmon/wan-path/reported.json")
# Captures are rare (an outage, a recovery, one daily baseline), so a small cap
# still drains a multi-day backlog within a few check-ins.
WAN_PATH_REPORT_PER_RUN = 5
# Statuses that mean "the dashboard will NEVER accept this record". Advancing
# past those is deliberate: otherwise one malformed capture wedges every later
# one forever, which is exactly the spool's failure mode we are avoiding.
# 401/403 are NOT here — a bad token is a fact about our credential, and skipping
# on it would silently discard the whole backlog during a rotation.
_WAN_PATH_PERMANENT_REJECT = {400, 413, 422}
# Capture filenames are `{time.time_ns():020d}.json` and the delivery marker is
# one of them, compared with `>`. Anything else in that directory breaks the
# ordering the marker depends on: a name like `notes.json` sorts ABOVE every
# numeric one, so once it is stepped over (rejected or unreadable) the marker
# strands every future capture below it — permanently, and silently. Only
# save_capture writes here, but an operator with a shell is enough, so the queue
# is defined by the pattern rather than by whatever the directory happens to hold.
_WAN_PATH_CAPTURE_NAME = re.compile(r"^\d{20}\.json$")


def _report_wan_path(url: str, token: str | None) -> None:
    """POST WAN-path captures the dashboard has not seen yet (PERF-7).

    Delivery state is a marker file holding the newest capture FILENAME already
    accepted. Names are `{time.time_ns():020d}.json`, zero-padded, so a string
    compare is a chronological one and a single scalar orders the whole queue.

    The marker lives in its own file rather than in wan_path's `state.json`
    because that file is read-modify-written by BOTH this process and the
    detached capture child; a lost update there would re-send the backlog. It is
    also why the dashboard route dedups on (sensor, startedAt) — the two
    protections are independent, and either alone would do.
    """
    from . import wan_path as wan_path_mod

    try:
        pending = sorted(
            p for p in wan_path_mod.CAPTURE_DIR.glob("*.json")
            if _WAN_PATH_CAPTURE_NAME.match(p.name)
        )
    except Exception:  # noqa: BLE001 — no capture dir yet is the normal case
        return
    if not pending:
        return

    try:
        marker = json.loads(WAN_PATH_REPORTED_FILE.read_text())
        last = str(marker.get("last_reported") or "")
    except Exception:  # noqa: BLE001 — missing/corrupt marker: start from the top
        last = ""

    fresh = [p for p in pending if p.name > last]
    if not fresh:
        return

    sent = 0
    for path in fresh[:WAN_PATH_REPORT_PER_RUN]:
        try:
            rec = json.loads(path.read_text())
        except Exception:  # noqa: BLE001 — unreadable capture: step over it
            log.warning("wan-path capture unreadable; skipping", path=str(path))
            last = path.name
            continue
        _payload, status = _post_status(
            f"{url}/api/sensor/wan-path-result", token, rec
        )
        if status is not None and 200 <= status < 300:
            last = path.name
            sent += 1
            continue
        if status in _WAN_PATH_PERMANENT_REJECT:
            # Record the loss rather than retrying it forever behind the queue.
            log.warning(
                "dashboard rejected a wan-path capture; skipping it",
                path=str(path), status=status,
            )
            last = path.name
            continue
        # Network failure, 5xx, or an auth problem: stop and retry next check-in.
        # The capture stays on disk, so nothing is lost by waiting.
        log.info("wan-path delivery paused", status=status, remaining=len(fresh))
        break

    try:
        _write_file_atomic(
            WAN_PATH_REPORTED_FILE, json.dumps({"last_reported": last}), 0o644
        )
    except Exception as exc:  # noqa: BLE001 — a lost marker costs a re-send the
        # dashboard dedups away, not data. Never fatal to a check-in.
        log.warning("could not record wan-path delivery marker", error=str(exc))
    if sent:
        log.info("wan-path captures reported", count=sent)


def _spawn_wan_path(reason: str) -> bool:
    """Start the WAN-path ladder DETACHED, and don't wait for it.

    The check-in service is `Type=oneshot`, so an inline ladder would still be
    running when the unit completes. Detaching survives that, and it was worth
    proving rather than assuming: verified on a live sensor that a child spawned
    this way outlives both the `docker compose exec` parent exiting (it reparents
    to the container's PID 1) and a hard SIGKILL of the host-side compose client.
    The control-group kill documented in scripts/netmon-wifi-experience.sh reaches
    host-side units only — in-container children sit in the container's cgroup.

    What detaching does NOT survive: `netmon-watchdog.sh` runs
    `docker compose restart collector` once uploads have stalled for 6h — which a
    long outage guarantees — every 15 minutes thereafter. That kills the whole
    container, this ladder included. Nothing in-process can prevent it, so the
    design absorbs it instead: captures are written atomically, and `degraded` is
    cleared by the CHILD after the capture lands rather than by the spawner, so a
    killed run is retried instead of being recorded as already handled.
    """
    import subprocess
    import sys

    if _oneshot():
        # REL-11: a one-off check-in container dies with this process, child and all.
        log.info("wan-path capture not spawned: the collector is not running", reason=reason)
        return False
    # `reason` is one of our own literals below, never operator input; the argv is
    # otherwise fixed, so this adds no injection surface.
    try:
        subprocess.Popen(
            [sys.executable, "-m", "collector", "wan-path", "--reason", reason],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        log.info("wan-path capture spawned", reason=reason)
        return True
    except Exception as exc:  # noqa: BLE001 — evidence collection is best-effort
        log.warning("could not spawn wan-path capture", reason=reason, error=str(exc))
        return False


def _maybe_wan_path(settings, reason: str) -> bool:
    """Budget-check and launch a capture. Returns True if one was started.

    The budget lives in the PARENT so a flapping circuit cannot spawn a process
    per check-in: at a 3-minute cadence an unbudgeted outage trigger would start
    ~20 ladders an hour on a box whose network is already failing.
    """
    import time
    from datetime import UTC, datetime

    from . import wan_path as wan_path_mod

    if not getattr(settings, "wan_path_enabled", False):
        return False
    # Check the targets HERE, not only in the child. With no valid IP literals
    # the child exits before writing a baseline, so `updated_at` never advances
    # and `_wan_path_on_success` would respawn a baseline every check-in until the
    # daily cap was gone — leaving a real outage that day with no capture at all.
    if not wan_path_mod.targets_from(settings):
        log.warning("wan-path skipped: no valid IP-literal targets configured")
        return False
    state = wan_path_mod.load_state()
    now = time.time()
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    runs_today = int(state.get("runs_today") or 0) if state.get("day") == today else 0
    # A recovery capture is exempt from the cap. It is the snapshot of the HEALED
    # path — one per outage, and outages are themselves capped, so this stays
    # bounded. Without the exemption, an outage that exhausts the cap leaves
    # `degraded` latched: recovery is refused, and the refusal also blocks the
    # baseline refresh until UTC midnight.
    if reason != "recovery" and runs_today >= int(settings.wan_path_daily_cap):
        log.info("wan-path capture skipped: daily cap reached", cap=runs_today)
        return False
    # A recovery capture is the one that records the HEALED path, so it is worth
    # a slot even if an outage capture ran moments ago; the interval floor exists
    # to stop repeated outage captures, not to suppress the recovery snapshot.
    if reason == "outage":
        last = float(state.get("last_run") or 0)
        if now - last < float(settings.wan_path_min_interval_sec):
            return False
    if not _spawn_wan_path(reason):
        return False
    state.update({"last_run": now, "day": today, "runs_today": runs_today + 1,
                  "last_reason": reason})
    if reason == "outage":
        state["degraded"] = True
    # NOTE `degraded` is deliberately NOT cleared here for a recovery capture.
    # The watchdog runs `docker compose restart collector` every 15 minutes once
    # uploads have stalled for 6h — which an outage guarantees — and that kills
    # everything in the container, this ladder included. Clearing the flag on
    # SPAWN would then lose the healed-path snapshot permanently: the flag says
    # "already handled" while no capture was ever written. The child clears it
    # once the capture is safely on disk, so a killed run simply retries.
    wan_path_mod.save_state(state)
    return True


def _wan_path_on_failure(settings, http_status: int | None) -> None:
    """Decide whether a failed check-in is a NETWORK fault worth investigating.

    The gate is `http_status is None`, and that distinction is the whole point.
    `_post_status` returns a status whenever the server RESPONDED — a 502 from a
    dashboard deploy, a 401 from a rotated token. Those are application facts
    about the dashboard, not the path, and running a ladder for them would train
    everyone to ignore it. Only a request that never completed (DNS, TCP, TLS,
    timeout) is a network fact.

    Note this is a TCP-level control by construction: the check-in is an HTTPS
    POST, so "it never completed" already means no new TCP session to :443
    reached the dashboard. That is the trigger the stateful-firewall case needs —
    a ping-based one would have said the link was fine. The capture itself then
    re-tests against INDEPENDENT targets, because a dashboard that is simply down
    also produces `http_status is None`, and calling that a site outage would be
    the same misattribution in the other direction.
    """
    if http_status is not None:
        return
    _maybe_wan_path(settings, "outage")


def _wan_path_on_success(settings) -> None:
    """On a healthy check-in: snapshot the healed path, and keep the baseline fresh."""
    import time

    from . import wan_path as wan_path_mod

    if not getattr(settings, "wan_path_enabled", False):
        return
    state = wan_path_mod.load_state()
    if state.get("degraded"):
        # We were down and now we are not: capture the path that came back, so the
        # incident record has both ends of the break.
        _maybe_wan_path(settings, "recovery")
        return
    baseline = wan_path_mod.load_baseline()
    updated = baseline.get("updated_at")
    if updated:
        try:
            from datetime import datetime as _dt
            age = time.time() - _dt.fromisoformat(str(updated)).timestamp()
        except Exception:  # noqa: BLE001 — unparseable timestamp: refresh it
            age = float("inf")
    else:
        age = float("inf")
    if age >= float(settings.wan_path_baseline_interval_sec):
        # Without a known-good path on file, stars in an outage capture are not
        # interpretable — and the baseline cannot be collected after the fact.
        _maybe_wan_path(settings, "baseline")


def _current_sha() -> str | None:
    """The git commit the box is running, written by scripts/auto-update.sh to a
    file the container can read (the repo itself lives on the host, not in here)."""
    try:
        sha = Path("/var/lib/netmon/current-sha").read_text().strip()
        return sha or None
    except Exception:
        return None


def _main_tip() -> str | None:
    """REL-9: main's tip as of the box's last git fetch (scripts/auto-update.sh
    writes it), so the dashboard can choose the canary's next release without
    asking GitHub. A full commit hash or None."""
    try:
        sha = Path("/var/lib/netmon/main-tip").read_text().strip()
        return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None
    except Exception:
        return None


def _last_update() -> dict | None:
    """The outcome of the box's last auto-update run, written by auto-update.sh to
    a bind-mounted file (status/reason/from/to/channel/at). Reported at check-in so
    the dashboard can show WHY an update failed — the update runs host-side and
    async, so this is the only feedback the dashboard gets. Best-effort."""
    try:
        raw = Path("/var/lib/netmon/last-update-result").read_text().strip()
        data = json.loads(raw) if raw else None
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _image_source() -> str | None:
    """Which kind of collector image the box runs (REL-8), written by the host
    scripts from the running container: "ci sha256:<digest>" for an image pulled
    from the registry, "local-build" for one built on the box (allowed only with
    NETMON_ALLOW_LOCAL_BUILD=1). Best-effort; None when the file is absent."""
    try:
        v = Path("/var/lib/netmon/image-source").read_text().strip()
        return v[:120] or None
    except Exception:
        return None


def _last_host_action() -> dict | None:
    """Outcome of the last HOST-LEVEL action (apply-vlan / restart / reboot / …),
    written by scripts/host-action.sh to a bind-mounted file (action/status/reason/at).
    Host actions run host-side and async, so — exactly like _last_update — this is the
    only feedback the dashboard gets. Without it, a failed VLAN apply (e.g. the
    netplan-on-NetworkManager crash) was invisible to the dashboard. Best-effort."""
    try:
        raw = Path("/var/lib/netmon/host-action-result").read_text(errors="replace").strip()
        return _host_action_record(raw)
    except Exception:
        return None


def _host_action_record(raw: str) -> dict | None:
    """One host-action outcome line, parsed leniently: the reason quotes the action's
    own output, and a stray control character or a byte cut mid-character must not
    make the whole report vanish (the dashboard would then keep showing "running").
    The reason is scrubbed like every other log text that leaves the box."""
    try:
        data = json.loads(raw, strict=False) if raw else None
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("reason"), str):
        data["reason"] = _redact_secrets(data["reason"])[:1000]
    return data


def _host_action_history(limit: int = 50) -> list[dict]:
    """Recent TERMINAL host-action outcomes that carry a command id, oldest first
    (scripts/host-action.sh appends them). The latest-result file holds one outcome,
    so a drain that ran two actions — or reported an interrupted one superseded by a
    newer request — left the first command "scheduled" forever on the dashboard;
    the dashboard settles each command in this list. Best-effort: [] on any failure."""
    try:
        lines = Path("/var/lib/netmon/host-action-results").read_text(errors="replace").splitlines()
    except Exception:
        return []
    out: list[dict] = []
    for line in lines[-limit:]:
        rec = _host_action_record(line.strip())
        if rec is not None:
            out.append(rec)
    return out


def _interfaces() -> list[dict]:
    """The box's live interface list (name / cidr / up / vlan / primary) so the
    dashboard can show per-VLAN status PRECISELY — which sub-interfaces actually came
    up and got a lease — instead of inferring it from scan data alone. Excludes
    virtual/container NICs. Best-effort: [] on any failure."""
    try:
        from .discovery import interfaces as iface_mod

        primary = iface_mod.primary_interface()
        out: list[dict] = []
        for st in iface_mod.snapshot(
            exclude_prefixes=("lo", "docker", "br-", "veth", "virbr", "tun", "tap")
        ):
            # From the kernel, not the name: a trunk sub-interface on a long parent
            # is named vlan<id> (lib/trunk.sh vlan_child_name), not <parent>.<id>.
            vlan, _ = iface_mod.vlan_of(st.name)
            # A netdev is wireless iff it has an 802.11 phy. Lets the dashboard
            # surface the radio MAC (to authorize on MPSK / MAC-ACLs) + pick the
            # analysis radio for the Wi-Fi join config (WIFI-1 / WIFI-6).
            wireless = Path(f"/sys/class/net/{st.name}/phy80211").exists()
            entry: dict = {
                "name": st.name,
                "mac": st.mac,
                "cidr": st.ipv4_addrs[0] if st.ipv4_addrs else None,
                "up": bool(st.is_up),
                "vlan": vlan,
                "primary": st.name == primary,
                "wireless": wireless,
            }
            if wireless:
                # Bands / channels / monitor mode / regulatory domain (WIFI-1). Its
                # own guard: a failed probe must not cost the interface list.
                try:
                    from .discovery import wifi_caps

                    entry["wifi_caps"] = wifi_caps.probe(st.name)
                except Exception:
                    entry["wifi_caps"] = None
            out.append(entry)
        return out
    except Exception:
        return []


def run_console_poll() -> int:
    """Lightweight interactive-command poll (faster-pickup for the live console).

    Runs far more often than the full check-in (every ~30s) but does almost
    nothing: it asks the dashboard only for a queued `open-console` command and,
    if present, spawns the detached session process so a live console pairs in
    seconds instead of after the next ~10-min check-in. No config apply, no
    health report, no other command types. Best-effort and side-effect-free
    otherwise; enrollment + everything else stays with run_checkin().
    """
    settings = get_settings()
    url = (settings.dashboard_url or DEFAULT_DASHBOARD_URL).rstrip("/")
    if not url:
        return 0
    token = _current_token(settings)
    if not token:
        return 0  # not enrolled yet — the full check-in owns enrollment
    resp = _post(f"{url}/api/sensor/console-poll", token, {})
    if resp is None:
        return 0
    loaded = _loaded_config_version(_read_applied_version())
    for cmd in resp.get("commands") or []:
        cid = cmd.get("id")
        name = cmd.get("command")
        if name != "open-console":
            continue
        status, result = _spawn_console_session(cmd.get("args") or {})
        audit("console_poll_command_ran", id=cid, command=name, status=status)
        _post_result(
            url,
            token,
            "/api/sensor/result",
            {"commandId": cid, "status": status, "result": result, "configVersion": loaded},
        )
    return 0


def _egress_report() -> dict | None:
    """egress.observe(), but never able to cost the check-in it rides on."""
    try:
        return egress_mod.observe()
    except Exception as exc:  # noqa: BLE001
        log.warning("egress report failed", error=str(exc))
        return None


# --- NOTIF-8 active monitoring glue ---------------------------------------------
# All of it contained: the check-in is the box's only control plane, so nothing
# about watching core devices may ever break it.


def _watch_pending_report() -> dict | None:
    try:
        from . import watch as watch_mod

        return watch_mod.pending_report()
    except Exception as exc:  # noqa: BLE001
        log.warning("could not read the pending watch report", error=str(exc))
        return None


def _watch_after_checkin(report_was_sent: bool, watch: object) -> None:
    try:
        from . import watch as watch_mod

        if report_was_sent:
            watch_mod.clear_report()
        watch_mod.accept_targets(watch)
    except Exception as exc:  # noqa: BLE001
        log.warning("watch list handling failed", error=str(exc))


def _maybe_watch() -> None:
    try:
        from . import latency as latency_mod
        from . import watch as watch_mod

        # The lookup is passed, not called: with no list, run_cycle returns before
        # running even the `ip route` subprocess.
        watch_mod.run_cycle(latency_mod.default_gateway)
    except Exception as exc:  # noqa: BLE001
        log.warning("watch cycle failed", error=str(exc))


def run_checkin() -> int:
    settings = get_settings()
    # Fall back to the baked-in default when the env var is unset OR blank, so a
    # provisioning slip (empty NETMON_DASHBOARD_URL) can't silently disable
    # check-in/enrollment the way it did on an early sensor.
    url = (settings.dashboard_url or DEFAULT_DASHBOARD_URL).rstrip("/")
    if not url:
        log.info("checkin skipped: no dashboard URL configured")
        _note_decommission(None)   # SEC-16: not a decommissioned answer
        return 0

    token = _current_token(settings)
    if not token:
        token = _auto_enroll(settings, url)
        if not token:
            log.info("checkin skipped: not enrolled (set NETMON_ENROLL_TOKEN, or "
                     "NETMON_BOOTSTRAP_KEY + identity slugs for auto-enroll)")
            _note_decommission(None)
            return 0

    # REL-11: no wait for the database. The check-in is the box's line to the
    # dashboard, and it must work when the data side is broken; it reports the
    # database's state instead (hostMetrics.db).
    applied = _read_applied_version()
    loaded = _loaded_config_version(applied)
    local_ip, iface, cidr = _local_net()
    # NOTIF-8: what the watch cycles since the last successful check-in saw (edges +
    # the latest summary). Cleared only after the dashboard took this POST.
    watch_report = _watch_pending_report()
    resp, http_status = _post_status(
        f"{url}/api/sensor/checkin",
        token,
        {
            "agentVersion": __version__,
            # REL-11: what the running collector loaded (None from a one-off).
            "configVersion": loaded,
            "appliedConfigVersion": applied,
            # Release-channel telemetry for the dashboard rollout view.
            "commitSha": _current_sha(),
            "updateChannel": settings.update_channel,
            # Outcome of the last host-side auto-update (so a failed update is
            # visible on the dashboard instead of fire-and-forget).
            "lastUpdate": _last_update(),
            "imageSource": _image_source(),
            "mainTip": _main_tip(),
            # Outcome of the last host-level action (apply-vlan / restart / …) so a
            # failed VLAN apply is visible on the dashboard, not just the box journal.
            "lastHostAction": _last_host_action(),
            "hostActionResults": _host_action_history(),
            "localIp": local_ip,
            "interface": iface,
            "interfaceCidr": cidr,
            # Live interface list (uplink + VLAN sub-ifs) so the dashboard shows which
            # VLANs actually came up + got a lease, not just what was configured.
            "interfaces": _interfaces(),
            # Sensor self-health (CPU/RAM/disk/OS/uptime) for the dashboard's
            # per-box health view + heartbeat. Best-effort: {} if collection fails.
            # REL-11: plus the box's own vitals, so a check-in alone is not read as
            # health: is the collector running, can it reach its database, and when
            # did it last tick and last complete a scan (ages on the box's clock).
            "hostMetrics": {
                **(host_metrics_mod.collect() or {}),
                "collector": {"running": not _oneshot()},
                "db": _db_status(),
                "scan": liveness.report(),
            },
            # PUB-21: the public address this box reaches the internet from
            # (cached, re-measured at most every 15 min — see egress.py). The
            # dashboard keys its external-exposure lookup on it and logs every
            # change, so a WAN failover shows up as an address change.
            "egress": _egress_report(),
            # NOTIF-8 active monitoring: edges (down/up) and a per-cycle summary
            # (probed / skipped / blind / never-reached / refused list). None when
            # the dashboard has pushed no watch list.
            "watch": watch_report,
            # Actual config the box is running, so the dashboard can show ground
            # truth (not just what it pushed).
            "currentConfig": {
                "snmp_enabled": settings.snmp_enabled,
                "snmp_communities": settings.snmp_communities,
                "snmp_exclude": settings.snmp_exclude,
                "snmp_topology_enabled": settings.snmp_topology_enabled,
                "snmp_topology_scope": settings.snmp_topology_scope,
                "snmp_topology_max_depth": settings.snmp_topology_max_depth,
                "snmp_topology_interval": settings.snmp_topology_interval,
                "bundle_transport": settings.bundle_transport,
                # Scan cadence. capture_seconds is the point: it is the sampling
                # window every capture-derived rate is measured over, and two boxes
                # that silently disagree about it make a per-site comparison of
                # those rates unsound — so the effective value has to be VISIBLE,
                # not merely settable. The other two come along because the
                # push-time cross-checks are stated in terms of them ("must be less
                # than the current capture_interval"); an operator who cannot see
                # the bound cannot clear the rejection.
                "capture_seconds": settings.capture_seconds,
                "capture_interval": settings.capture_interval,
                "rescan_interval": settings.rescan_interval,
            },
        },
    )
    # A1 #5: consecutive check-in 401s mean OUR credential is dead (revoked /
    # rotated dashboard-side) — track them and self-heal a file-sourced token so
    # the box can auto-re-pair instead of 401ing silently forever.
    _note_checkin_auth(settings, http_status)
    if _note_decommission(http_status):
        return EXIT_DECOMMISSIONED
    if resp is None:
        # The check-in failed — a WAN outage, a dead uplink, or a dashboard that is
        # down. That is PRECISELY when a latency sample is worth having, and until
        # now we took none: _maybe_latency lived below this early return, so a hard
        # outage reached the database as a GAP in the timestamps (which reads as "the
        # sensor was off") instead of rows showing 100% loss. Probe anyway and spool
        # the result for delivery on recovery. Bounded: `ping -w` deadlines each
        # target, and it only runs when latency probing is enabled.
        _maybe_latency(url, token, settings, offline=True)
        # ...and the same treatment for the SPEED channel, which had the identical
        # bug: _maybe_scheduled_speedtest lives below this return, so an outage
        # skipped the slot silently and zero speed samples read as a sensor fault.
        # This records the non-attempt (it does not run a probe — see the function)
        # and spools it, so the day shows recorded non-attempts instead of nothing.
        # Belt and braces, like _maybe_latency's own guard: bookkeeping about a
        # missing measurement must never be able to suppress the PERF-7 capture
        # below it, which is the one piece of evidence that can only be collected
        # while the outage is happening.
        try:
            _missed_speedtest_on_failure(url, token, settings, http_status)
        except Exception as exc:  # noqa: BLE001
            log.warning("could not record the missed speed slot", error=str(exc))
        # PERF-7: the latency probe above records THAT the path is broken; this
        # records WHERE. It only fires when the request never completed (see
        # _wan_path_on_failure) and runs detached, so it neither delays this exit
        # nor dies with it.
        _wan_path_on_failure(settings, http_status)
        # PERF-9 call quality, spooled like latency — the outage is the sample.
        # After the PERF-7 trigger so its ~5 s stream never delays that capture.
        _maybe_voice(url, token, settings, offline=True)
        try:
            _maybe_webperf(url, token, settings, offline=True)
        except Exception as exc:  # noqa: BLE001 — preserve the original failed check-in
            log.warning("offline website probes failed", error=str(exc))
        # NOTIF-8: keep watching while the dashboard is unreachable; the edges wait
        # in the pending report for the next successful check-in.
        _maybe_watch()
        return 1

    # NOTIF-8: the dashboard took this POST, so the report it carried is delivered;
    # then take the (possibly new) watch list from the response.
    _watch_after_checkin(watch_report is not None, resp.get("watch"))

    config_changed = False
    cfg = resp.get("config")
    if isinstance(cfg, dict):
        version = cfg.get("version")
        if isinstance(version, int) and version != applied:
            # Don't let a config-apply failure (e.g. a read-only env file) abort
            # the whole check-in — command dispatch and reporting must still run.
            # Leave applied-version unbumped so the next check-in retries.
            try:
                _apply_config(cfg.get("data") or {}, version)
                _write_applied_version(version)
                applied = version
                config_changed = True
                audit("dashboard_config_applied", version=version)
            except Exception as exc:  # noqa: BLE001
                log.error("failed to apply pushed config; will retry next check-in",
                          version=version, error=str(exc))
                audit("dashboard_config_apply_failed", version=version, error=str(exc))

    update_requested = False
    host_action_requested = False
    for cmd in resp.get("commands") or []:
        cid = cmd.get("id")
        name = cmd.get("command")
        log.info("running queued command", id=cid, command=name)
        if name == "iperf":
            status, result = _run_iperf_command(url, token, cmd.get("args") or {}, "manual")
        elif name == "speedtest":
            status, result = _run_speedtest_command(url, token, cmd.get("args") or {}, "manual")
        elif name in _HOST_ACTIONS:
            status, result = _request_host_action(str(name), cid)
            if status == "scheduled":
                host_action_requested = True
        elif name in ("update", "self-update", "update-now"):
            # The agent runs INSIDE the container an update replaces, so it can't
            # rebuild itself. Acknowledge here; the host check-in wrapper runs the
            # code update after we exit (EXIT_UPDATE_REQUESTED). The dashboard
            # confirms success on the next check-in when agentVersion changes (or
            # a rollback leaves the old version).
            update_requested = True
            status, result = "scheduled", {
                "note": "host will run auto-update after this check-in",
                "fromVersion": __version__,
            }
        elif name == "open-console":
            if _oneshot():
                status, result = "failed", {"error": "the collector is not running, so no console can be opened"}
            else:
                status, result = _spawn_console_session(cmd.get("args") or {})
        else:
            status, result = _run_command(str(name))
        audit("dashboard_command_ran", id=cid, command=name, status=status)
        _post_result(
            url,
            token,
            "/api/sensor/result",
            {"commandId": cid, "status": status, "result": result, "configVersion": loaded},
        )

    # Redeliver any perf results that failed to POST on an earlier cycle (e.g. a
    # dashboard deploy restart) before running this cycle's scheduled probes.
    _drain_result_spool(url, token)
    # PERF-7: ship any WAN-path captures the box took while it could not reach us.
    # This is the ONLY place they are sent, and it is on the success path on
    # purpose — the capture exists precisely because the dashboard was
    # unreachable, so there is no point attempting delivery until it isn't.
    _report_wan_path(url, token)

    # Scheduled iperf + public speedtests + latency + web-performance probes piggyback
    # on check-in.
    _maybe_webperf(url, token, settings)
    _maybe_scheduled_iperf(url, token, settings)
    _maybe_scheduled_speedtest(url, token, settings)
    _maybe_latency(url, token, settings)
    _maybe_voice(url, token, settings)
    # PERF-7: capture the healed path after an outage, and keep the known-good
    # baseline fresh. The baseline is what makes an outage capture readable at
    # all, and it cannot be collected retrospectively.
    _wan_path_on_success(settings)
    # NOTIF-8: ping the watch list AFTER the control-plane work, within its own
    # time budget, so it can never delay a command or a config apply.
    _maybe_watch()

    # Exit precedence: update (11) already recreates + may host-reboot via the
    # update path, so it wins; then host actions (12); then a plain config
    # recreate (10). Each higher code implies the recreate of 10.
    if update_requested:
        return EXIT_UPDATE_REQUESTED
    if host_action_requested:
        return EXIT_HOST_ACTION
    return EXIT_CONFIG_CHANGED if config_changed else 0
