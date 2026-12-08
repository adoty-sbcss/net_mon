"""REL-11: the box can still ask for help when its data side is broken.

  * the check-in never waits for the database; it reports the database's state;
  * from a one-off container (the collector is not running) it says so, reports no
    loaded config version, and spawns nothing that would die with the container;
  * the reported config version is what the RUNNING collector loaded (its env),
    not what this check-in just wrote to the env file;
  * the collector records its ticks and successful scans; the check-in sends ages.

Unit tests with every network and database edge stubbed (the pattern of
test_checkin_offline_latency.py), plus text contracts on the host scripts.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from collector import checkin, liveness

REPO_ROOT = Path(__file__).resolve().parents[2]


def _settings(**over):
    base = {
        "dashboard_url": "https://dash.example",
        "enroll_token": "tok",
        "update_channel": "stable",
        "snmp_enabled": False,
        "snmp_communities": "",
        "snmp_exclude": "",
        "snmp_topology_enabled": False,
        "snmp_topology_scope": "",
        "snmp_topology_max_depth": 0,
        "snmp_topology_interval": 0,
        "bundle_transport": "sftp",
        "capture_seconds": 120,
        "capture_interval": 900,
        "rescan_interval": 3600,
    }
    base.update(over)
    return SimpleNamespace(**base)


def _harness(monkeypatch, tmp_path, *, commands=None, config=None, applied=7):
    monkeypatch.setenv("NETMON_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(checkin, "RESULT_SPOOL_DIR", tmp_path / "spool")
    monkeypatch.setattr(checkin, "get_settings", lambda: _settings())
    monkeypatch.setattr(checkin, "_current_token", lambda _s: "tok")
    monkeypatch.setattr(checkin, "_read_applied_version", lambda: applied)
    monkeypatch.setattr(checkin, "_local_net", lambda: ("10.8.2.100", "eth0", "10.8.2.0/24"))
    monkeypatch.setattr(checkin, "_current_sha", lambda: "abc123")
    monkeypatch.setattr(checkin, "_last_update", lambda: None)
    monkeypatch.setattr(checkin, "_last_host_action", lambda: None)
    monkeypatch.setattr(checkin, "_interfaces", lambda: [])
    monkeypatch.setattr(checkin, "_note_checkin_auth", lambda *a, **k: None)
    monkeypatch.setattr(checkin.host_metrics_mod, "collect", lambda: {"cpu": 1})
    for name in ("_maybe_scheduled_iperf", "_maybe_scheduled_speedtest", "_maybe_webperf",
                 "_maybe_latency", "_maybe_voice", "_maybe_watch", "_maybe_wan_path",
                 "_drain_result_spool", "_drain_wan_path_captures", "_watch_after_checkin",
                 "_watch_pending_report", "_egress_report", "_host_action_history"):
        if hasattr(checkin, name):
            monkeypatch.setattr(checkin, name, lambda *a, **k: None)
    monkeypatch.setattr(checkin, "_dns_latency_target", lambda: (None, None))
    bodies: list[dict] = []

    def post_status(_url, _tok, body):
        bodies.append(body)
        return ({"config": config, "commands": commands or []}, 200)

    monkeypatch.setattr(checkin, "_post_status", post_status)
    results: list[dict] = []
    monkeypatch.setattr(checkin, "_post_result", lambda u, t, path, body: results.append(body))
    monkeypatch.setattr(checkin, "_post", lambda *a, **k: {})
    return bodies, results


def test_checkin_does_not_wait_for_the_database_and_reports_it(monkeypatch, tmp_path):
    assert not hasattr(checkin, "wait_for_db"), "run_checkin must not wait for the database"
    monkeypatch.setattr(checkin, "_db_status", lambda *a, **k: {"ok": False, "error": "connection refused"})
    bodies, _ = _harness(monkeypatch, tmp_path)
    t0 = time.monotonic()
    checkin.run_checkin()
    assert time.monotonic() - t0 < 10
    hm = bodies[0]["hostMetrics"]
    assert hm["db"] == {"ok": False, "error": "connection refused"}
    assert hm["collector"] == {"running": True}
    assert hm["cpu"] == 1                                   # the existing metrics are kept
    assert set(hm["scan"]) == {"lastTickAgeSec", "lastTickError", "lastOkScanAgeSec", "lastScanError"}


def test_db_status_ok_and_retry_then_ok(monkeypatch):
    import psycopg

    monkeypatch.setattr(checkin, "get_settings", lambda: SimpleNamespace(dsn="postgresql://x"))

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def cursor(self):
            return self

        def execute(self, q):
            return None

    attempts = iter([psycopg.OperationalError("the database system is starting up"), None])

    def connect(*a, **k):
        e = next(attempts)
        if e:
            raise e
        return Conn()

    monkeypatch.setattr(psycopg, "connect", connect)
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert checkin._db_status() == {"ok": True}           # a restart is not "down"


def test_db_status_is_bounded_when_the_backend_stalls(monkeypatch):
    import threading

    import psycopg

    monkeypatch.setattr(checkin, "get_settings", lambda: SimpleNamespace(dsn="postgresql://x"))
    release = threading.Event()
    monkeypatch.setattr(psycopg, "connect", lambda *a, **k: release.wait(30))
    t0 = time.monotonic()
    r = checkin._db_status(deadline_sec=0.5)
    release.set()
    assert time.monotonic() - t0 < 3
    assert r["ok"] is False and r["error"] == "timeout"


def test_db_status_classifies_and_never_raises(monkeypatch):
    import psycopg

    monkeypatch.setattr(checkin, "get_settings", lambda: SimpleNamespace(dsn="postgresql://x"))
    def boom(*a, **k):
        raise psycopg.OperationalError('connection to server at "127.0.0.1", port 5432 failed: Connection refused')
    monkeypatch.setattr(psycopg, "connect", boom)
    r = checkin._db_status(attempts=1)
    assert r["ok"] is False and r["error"] == "connection refused" and len(r["detail"]) <= 120


def test_oneshot_reports_no_collector_no_loaded_version_and_opens_no_console(monkeypatch, tmp_path):
    monkeypatch.setenv("NETMON_CHECKIN_ONESHOT", "1")
    monkeypatch.setenv("NETMON_CONFIG_VERSION", "9")
    monkeypatch.setattr(checkin, "_db_status", lambda *a, **k: {"ok": True})
    spawned: list = []
    monkeypatch.setattr(checkin, "_spawn_console_session", lambda args: (spawned.append(args), ("ok", {}))[1])
    bodies, results = _harness(monkeypatch, tmp_path, commands=[{"id": 5, "command": "open-console", "args": {}}])
    checkin.run_checkin()
    body = bodies[0]
    assert body["hostMetrics"]["collector"] == {"running": False}
    assert body["configVersion"] is None                    # nothing loaded it
    assert body["appliedConfigVersion"] == 7
    assert spawned == []                                    # it would die with the container
    assert results[0]["status"] == "failed" and "not running" in results[0]["result"]["error"]
    assert results[0]["configVersion"] is None


def test_oneshot_spawns_no_wan_path_ladder(monkeypatch):
    monkeypatch.setenv("NETMON_CHECKIN_ONESHOT", "1")
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("spawned in a one-off"))
    assert checkin._spawn_wan_path("outage") is False


def test_reported_version_is_what_the_collector_loaded_not_what_was_just_applied(monkeypatch, tmp_path):
    monkeypatch.delenv("NETMON_CHECKIN_ONESHOT", raising=False)
    monkeypatch.setenv("NETMON_CONFIG_VERSION", "7")          # the running collector's env
    monkeypatch.setattr(checkin, "_db_status", lambda *a, **k: {"ok": True})
    applied_calls: list = []
    monkeypatch.setattr(checkin, "_apply_config", lambda data, version=None: applied_calls.append(version))
    monkeypatch.setattr(checkin, "_write_applied_version", lambda v: None)
    monkeypatch.setattr(checkin, "_run_command", lambda name: ("ok", {}))
    bodies, results = _harness(
        monkeypatch, tmp_path, config={"version": 8, "data": {}}, commands=[{"id": 1, "command": "run-scan"}],
    )
    rc = checkin.run_checkin()
    assert applied_calls == [8]                              # the version rides into the env
    assert bodies[0]["configVersion"] == 7
    assert results[0]["configVersion"] == 7                  # R4-4: not 8 before the recreate
    assert rc == 10


def test_loaded_version_falls_back_to_applied_before_the_first_versioned_push(monkeypatch):
    monkeypatch.delenv("NETMON_CHECKIN_ONESHOT", raising=False)
    monkeypatch.delenv("NETMON_CONFIG_VERSION", raising=False)
    assert checkin._loaded_config_version(6) == 6
    monkeypatch.setenv("NETMON_CONFIG_VERSION", "garbage")
    assert checkin._loaded_config_version(6) == 6


def test_apply_config_writes_the_version_into_the_env(monkeypatch):
    writes: list = []
    monkeypatch.setattr(checkin, "_update_env_file", lambda path, mapping: writes.append(mapping))
    monkeypatch.setattr(checkin, "get_settings", lambda: SimpleNamespace(capture_interval=900, rescan_interval=3600, capture_seconds=120))
    checkin._apply_config({"snmp_enabled": True}, 12)
    assert writes[0]["NETMON_CONFIG_VERSION"] == "12"


def test_liveness_records_ticks_and_successful_scans_as_ages(monkeypatch, tmp_path):
    monkeypatch.setenv("NETMON_STATE_DIR", str(tmp_path))
    assert liveness.report() == {"lastTickAgeSec": None, "lastTickError": None, "lastOkScanAgeSec": None, "lastScanError": None}
    liveness.record_scan_ok()
    liveness.record_tick("database unreachable")
    data = json.loads((tmp_path / "collector-status.json").read_text())
    r = liveness.report(now=data["tickAt"] + 30)
    assert r["lastTickAgeSec"] == 30 and r["lastTickError"] == "database unreachable"
    assert r["lastOkScanAgeSec"] is not None and r["lastOkScanAgeSec"] >= 30
    liveness.record_tick()
    assert liveness.report()["lastTickError"] is None


def test_a_failed_scan_is_recorded_with_its_cause(monkeypatch, tmp_path):
    monkeypatch.setenv("NETMON_STATE_DIR", str(tmp_path))
    liveness.record_scan_ok()
    liveness.record_scan_failed("could not connect to server")
    r = liveness.report()
    assert r["lastScanError"] == "could not connect to server" and r["lastOkScanAgeSec"] is not None
    liveness.record_scan_ok()
    assert liveness.report()["lastScanError"] is None


def test_scan_records_full_scans_only():
    src = (REPO_ROOT / "collector" / "src" / "collector" / "scan.py").read_text(encoding="utf-8")
    tail = src[src.index("complete_scan_run(scan_id"):]
    assert "if not light:" in tail
    assert "liveness.record_scan_ok()" in tail and "liveness.record_scan_failed(error)" in tail


def test_liveness_never_raises_on_an_unwritable_state_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("NETMON_STATE_DIR", str(tmp_path / "missing" / "dir"))
    liveness.record_tick("x")
    liveness.record_scan_ok()
    assert liveness.report()["lastTickAgeSec"] is None


# --- host-script contracts ---------------------------------------------------------

CHECKIN = (REPO_ROOT / "scripts" / "netmon-checkin.sh").read_text(encoding="utf-8")
WATCHDOG = (REPO_ROOT / "scripts" / "netmon-watchdog.sh").read_text(encoding="utf-8")
ENTRY = (REPO_ROOT / "collector" / "entrypoint.sh").read_text(encoding="utf-8")
MAIN = (REPO_ROOT / "collector" / "src" / "collector" / "__main__.py").read_text(encoding="utf-8")


def test_wrapper_probes_the_collector_after_the_lock_and_falls_back_to_a_one_off():
    lock = CHECKIN.index("flock -w 540 8")
    probe = CHECKIN.index('ps --status running 2>/dev/null | grep -q netmon-collector')
    run = CHECKIN.index('out="$("${CHECKIN_CMD[@]}" 2>&1)"')
    assert lock < probe < run
    assert "run --rm -T --no-deps --name \"$ONESHOT_NAME\" -e NETMON_CHECKIN_ONESHOT=1 collector checkin" in CHECKIN
    assert 'ONESHOT_NAME="netmon-checkin-oneshot"' in CHECKIN and "netmon-collector" not in "netmon-checkin-oneshot"
    assert 'docker rm -f "$ONESHOT_NAME"' in CHECKIN
    assert "image_present" in CHECKIN                       # never builds: skips without the image


def test_wrapper_recreates_the_collector_alone_and_starts_a_stopped_postgres():
    body = CHECKIN[CHECKIN.index("recreate_collector() {"):]
    body = body[: body.index("\n}") + 2]
    # Never a dependency-inclusive up: postgres shares netmon.env, which every push
    # now changes (NETMON_CONFIG_VERSION), and must not be recreated for it.
    assert "up -d --no-build --force-recreate --no-deps collector" in body
    assert body.count("--force-recreate") == 1
    assert "up -d --no-build --no-recreate --no-deps postgres" in body   # creates a missing one, never recreates
    assert CHECKIN.count("if recreate_collector; then") == 3


def test_wrapper_inspects_the_exact_collector_image():
    assert "\" config --images" not in CHECKIN and "] config --images" not in CHECKIN and "}\" config --images" not in CHECKIN
    assert 'collector_image_ref "${t:-stable}"' in CHECKIN


def test_collector_waits_for_its_database_instead_of_crash_looping():
    i = MAIN.index("def cmd_run")
    body = MAIN[i: MAIN.index("run_poller()", i)]
    assert "while True:" in body and "wait_for_db()" in body and "still waiting" in body


def test_entrypoint_starts_lldpd_only_for_the_long_running_collector():
    assert '[ "${1:-}" = "run" ]' in ENTRY


def test_watchdog_restarts_once_per_stall_and_honours_the_db_debounce():
    assert "STALL_MARKER" in WATCHDOG and "already restarted the collector once for this stall" in WATCHDOG
    assert "restart_service" in WATCHDOG and "update_lock_take 0 || exit 3" in WATCHDOG
    db = WATCHDOG[WATCHDOG.index("check_db_stall() {"):]
    assert "DB_STALL_MINUTES * 60" in db and "postgres recovered after" in db
