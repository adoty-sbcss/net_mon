from __future__ import annotations

import sys

import click
import structlog

from . import liveness
from . import __version__
from . import migrations as migrations_mod
from . import selftest as selftest_mod
from . import uploader as uploader_mod
from .bundle import build_bundle
from .config import get_settings
from .db import fetch_scan, list_scan_runs, wait_for_db
from .logging_setup import audit, configure_logging
from .poller import run_poller
from .scan import run_scan


def _configure_logging() -> None:
    """Kept as a thin wrapper for backward-compat with the prior name."""
    configure_logging()


log = structlog.get_logger(__name__)


@click.group()
@click.version_option(__version__)
def cli() -> None:
    """NetMon collector — discovers network state and exports evidence bundles."""
    _configure_logging()


@cli.command("run")
def cmd_run() -> None:
    """Run the interface poller and the hourly bundle uploader."""
    settings = get_settings()
    log.info("collector starting",
             rescan_interval=settings.rescan_interval,
             poll_interval=settings.poll_interval,
             bundle_transport=settings.bundle_transport,
             device=uploader_mod.device_name())
    # REL-11: wait for the database for as long as it takes, instead of exiting
    # after 60 s into a restart loop. A collector that stays up keeps the box's
    # check-in and console working (they run inside it) and reports the database
    # down; one that crash-loops every minute kills check-ins mid-flight.
    while True:
        try:
            wait_for_db()
            break
        except RuntimeError as exc:
            log.error("database not reachable; still waiting", error=str(exc))
            liveness.record_tick(f"waiting for the database: {exc}")
    # Apply any pending schema migrations BEFORE we start collecting. If a
    # migration fails, refuse to start — better than running with a half-
    # applied schema and corrupting data.
    migrations_mod.apply_pending()
    # Self-test once at startup. We log every check so operators can grep the
    # boot log for the state of the box; we DON'T refuse to start on failure
    # because some failures (e.g. no interface with carrier yet) are normal
    # at boot and resolve once a cable is plugged in.
    selftest_mod.log_results(selftest_mod.run_all())
    audit("collector_started", rescan_interval=settings.rescan_interval,
          bundle_transport=settings.bundle_transport,
          device=uploader_mod.device_name())
    uploader_mod.start_in_background()
    run_poller()


@cli.command("scan")
@click.argument("interface")
@click.option("--reason", default="manual", help="Trigger reason recorded with the scan.")
def cmd_scan(interface: str, reason: str) -> None:
    """Run a one-off scan on INTERFACE."""
    wait_for_db()
    from .discovery import interfaces as iface_mod
    is_primary = (interface == iface_mod.primary_interface())
    scan_id = run_scan(interface=interface, trigger_reason=reason, force=True,
                       is_primary=is_primary)
    if scan_id is None:
        click.echo("scan did not run", err=True)
        sys.exit(2)
    click.echo(f"scan complete, id={scan_id}")


@cli.command("detect-vlans")
@click.argument("interface")
@click.option("--seconds", default=8, show_default=True, help="Capture window.")
def cmd_detect_vlans(interface: str, seconds: int) -> None:
    """Sniff 802.1Q tags on INTERFACE and print the VLAN IDs seen (comma-separated).

    The trunk wizard runs this in the collector container (which has tshark +
    host networking) to propose which VLANs to monitor. Prints nothing — exit 0 —
    if no tagged frames are seen (a plain access port or a very quiet trunk).
    """
    from .discovery import vlan_detect
    vlans = vlan_detect.detect_vlans(interface, seconds=seconds)
    if vlans:
        click.echo(",".join(str(v) for v in vlans))


@cli.command("list")
@click.option("--limit", default=50, show_default=True, help="Max rows to show.")
def cmd_list(limit: int) -> None:
    """List recent scan runs."""
    wait_for_db()
    rows = list_scan_runs(limit=limit)
    if not rows:
        click.echo("(no scans yet)")
        return
    click.echo(f"{'id':>4}  {'started':<25}  {'iface':<10}  {'cidr':<20}  {'gw':<16}  reason")
    for r in rows:
        started = r["started_at"].strftime("%Y-%m-%d %H:%M:%S%z") if r.get("started_at") else "-"
        click.echo(
            f"{r['id']:>4}  {started:<25}  "
            f"{(r.get('interface') or '-'):<10}  "
            f"{str(r.get('interface_cidr') or '-'):<20}  "
            f"{str(r.get('gateway_ip') or '-'):<16}  "
            f"{r.get('trigger_reason') or '-'}"
        )


@cli.command("bundle")
@click.argument("scan_id", type=int)
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Output path. Default: $NETMON_BUNDLE_DIR/network-scan-<host>-<ts>.zip")
def cmd_bundle(scan_id: int, output: str | None) -> None:
    """Export an evidence bundle ZIP for SCAN_ID."""
    wait_for_db()
    scan = fetch_scan(scan_id)
    if not scan:
        click.echo(f"scan id {scan_id} not found", err=True)
        sys.exit(2)
    path = build_bundle(scan_id, output_path=output)
    click.echo(str(path))


@cli.command("upload-test")
def cmd_upload_test() -> None:
    """Test bundle upload: prove the dashboard mints a SAS URL for this box.

    Blob is the only transport. This exercises enrollment + dashboard URL + the
    /api/sensor/bundle-upload-url route + the proxy allowlist WITHOUT writing a
    probe blob. A box still in the pre-install staging state (bundle_transport !=
    blob) reports uploads OFF instead — it isn't installed yet, so nothing ships.
    """
    settings = get_settings()
    if settings.bundle_transport != "blob":
        click.echo("uploads:       DISABLED (bundle_transport != blob)")
        click.echo("  ⚠ This box is in the pre-install staging state, so NO data reaches the")
        click.echo("    dashboard. Enable uploads from the dashboard to flip it to blob.")
        sys.exit(2)

    # Blob transport: prove the dashboard mints a SAS for us (exercises
    # enrollment + dashboard URL + the /api/sensor/bundle-upload-url route +
    # the proxy allowlist) WITHOUT writing a probe blob.
    from . import blob_upload
    slugs = uploader_mod._identity_slugs()
    if slugs is None:
        click.echo("FAIL blob transport needs box identity (run: sudo netmon-wizard)")
        sys.exit(2)
    probe = f"{slugs[2]}_2000_01_01_00.zip"
    try:
        target = blob_upload.get_upload_target(probe)
    except Exception as exc:
        click.echo(f"FAIL blob mint failed: {exc}")
        sys.exit(2)
    click.echo("OK   blob mint succeeded — dashboard issued a SAS URL")
    click.echo(f"  transport:   blob (HTTPS PUT to the depot; expires {target.get('expiresAt')})")
    click.echo("uploads:       ENABLED (bundle_transport=blob) — bundles ship via HTTPS")
    sys.exit(0)


@cli.command("upload-now")
def cmd_upload_now() -> None:
    """Build and upload the most recent hour that has scans. No waiting."""
    wait_for_db()
    from datetime import timedelta

    # Find the most recent completed scan in the database and bundle the
    # one-hour window containing it. This makes upload-now do what users
    # expect after a manual `scan`: ship that scan's hour right now,
    # regardless of whether we're mid-hour or at a clean boundary.
    recent = list_scan_runs(limit=10)
    recent_completed = next((s for s in recent if s.get("completed_at")), None)
    if recent_completed is None:
        click.echo("no completed scans in the database yet.")
        click.echo("Plug a network cable in (auto-scan), or run:")
        click.echo("    docker compose exec collector python -m collector scan <iface>")
        sys.exit(2)

    completed_at = recent_completed["completed_at"]
    if completed_at.tzinfo is None:
        completed_at = completed_at.astimezone()  # treat naive as local
    window_start = completed_at.replace(minute=0, second=0, microsecond=0)
    window_end = window_start + timedelta(hours=1)

    click.echo(f"most recent completed scan: id={recent_completed['id']}  "
               f"completed_at={completed_at.isoformat()}")
    click.echo(f"bundling hour:              {window_start.isoformat()}  →  {window_end.isoformat()}")
    result = uploader_mod.build_and_upload_hour(window_end)
    click.echo(f"status:        {result['status']}")
    click.echo(f"window:        {result['window_start']}  →  {result['window_end']}")
    click.echo(f"scans in hour: {result['scans']}")
    if result.get("local_path"):
        click.echo(f"local bundle:  {result['local_path']}")
    if result.get("remote_path"):
        click.echo(f"remote path:   {result['remote_path']}")
    if result.get("message"):
        click.echo(f"detail:        {result['message']}")
    sys.exit(0 if result["status"] in ("uploaded", "saved_only", "skipped") else 2)


@cli.command("healthcheck")
@click.option("--verbose/--no-verbose", default=False, help="Print every check result.")
def cmd_healthcheck(verbose: bool) -> None:
    """Run the self-test and exit non-zero if any check failed.

    Used by Docker's HEALTHCHECK directive. The DB check is the one that
    matters most for "is the container actually working" — without it the
    collector can't persist anything. Other checks (disk, interfaces) are
    informational here; we don't fail healthcheck on them.
    """
    results = selftest_mod.run_all()
    critical_failures = []
    for r in results:
        prefix = "OK  " if r.ok else "FAIL"
        if verbose or not r.ok:
            click.echo(f"{prefix} {r.name}: {r.detail}")
        # Treat only the DB and capabilities checks as healthcheck-blocking;
        # disk/interfaces can be transiently bad without the collector being
        # truly unhealthy.
        if not r.ok and r.name in ("db", "capabilities"):
            critical_failures.append(r.name)
    if critical_failures:
        click.echo(f"healthcheck FAILED: {','.join(critical_failures)}", err=True)
        sys.exit(1)
    if not verbose:
        click.echo("healthcheck OK")


@cli.command("selftest")
def cmd_selftest() -> None:
    """Run every self-check and print results (does not block on any failure)."""
    results = selftest_mod.run_all()
    for r in results:
        prefix = "OK  " if r.ok else "WARN"
        click.echo(f"{prefix} {r.name}: {r.detail}")


@cli.command("checkin")
def cmd_checkin() -> None:
    """Check in with the dashboard: fetch desired config + run queued commands.

    Outbound HTTPS only. Exits 10 if config changed (the host wrapper restarts
    the collector so the new config takes effect); 0 otherwise; 1 on error.
    """
    from . import checkin as checkin_mod

    sys.exit(checkin_mod.run_checkin())


@cli.command("speedtest")
def cmd_speedtest() -> None:
    """Run a public internet speed test (Cloudflare) and print the result.

    Manual/diagnostic use; scheduled runs are driven by the check-in loop
    (NETMON_SPEEDTEST_*). Does NOT report to the dashboard — use the dashboard's
    'Run now' for that.
    """
    from .speedtest import run_speedtest

    res = run_speedtest("cloudflare")
    if res.get("ok"):
        click.echo(
            f"OK   cloudflare: down={res.get('download_mbps')} Mbps  up={res.get('upload_mbps')} Mbps  "
            f"latency={res.get('latency_ms')} ms  jitter={res.get('jitter_ms')} ms"
        )
        sys.exit(0)
    if res.get("status") == "unavailable":
        # This is the on-box diagnostic someone runs while standing next to a
        # box they suspect. Printing FAIL for a refused probe points them at the
        # district's link — the exact wrong turn District A took for a week. Its
        # own exit code so a script can tell "no measurement" from "bad link".
        click.echo(
            f"SKIP cloudflare: {res.get('error')}\n"
            "     The provider refused the probe — this says NOTHING about this "
            "site's link. Usually rate limiting when several sensors share one "
            "egress IP; scheduled runs back off for an hour after this.",
            err=True,
        )
        sys.exit(2)
    click.echo(f"FAIL cloudflare: {res.get('error')}", err=True)
    sys.exit(1)


@cli.command("dhcp-intel")
@click.option("--server", default=None,
              help="Ad-hoc: a single Windows DHCP server IP to query (bypasses the pushed target list).")
@click.option("--user", default=None, help="WinRM username, e.g. 'DOMAIN\\svc_netmon_dhcp' (ad-hoc mode).")
@click.option("--password", default=None,
              help="WinRM password (ad-hoc mode). Falls back to $NETMON_DHCP_TEST_PASSWORD to keep it off argv.")
@click.option("--port", type=int, default=None, help="WinRM port (default 5985 http / 5986 https).")
@click.option("--https/--http", default=False,
              help="Use HTTPS/5986 (default HTTP/5985 with NTLM message encryption).")
@click.option("--transport", default="ntlm", show_default=True, help="pywinrm transport (ntlm|kerberos|...).")
@click.option("--store/--no-store", default=False,
              help="Also (re)write the bundle artifact dhcp_intel.json from this run.")
def cmd_dhcp_intel(server: str | None, user: str | None, password: str | None,
                   port: int | None, https: bool, transport: str, store: bool) -> None:
    """Query authorized Windows DHCP server(s) over WinRM and print scopes + utilization (DHCP-2).

    With no --server, reads the 0600 target list the dashboard pushed and runs the
    same pass the poller runs (ignoring the interval gate). With --server/--user/
    --password it does a one-off test of a single server — handy for validating
    credentials + WinRM reachability before wiring it through the dashboard.
    Least-privilege: a domain account in the server's read-only "DHCP Users" group.
    """
    import os as _os

    from .discovery import dhcp_server as dh

    settings = get_settings()
    if server:
        pw = password if password is not None else _os.environ.get("NETMON_DHCP_TEST_PASSWORD", "")
        targets = [{
            "server_ip": server, "server_type": "windows", "winrm_user": user or "",
            "winrm_password": pw, "winrm_port": port, "use_https": https, "transport": transport,
        }]
    else:
        targets = dh.load_targets()
        if not targets:
            click.echo("no DHCP targets configured (none pushed from the dashboard, and no --server given).")
            sys.exit(2)

    intel = dh.collect_all(targets, winrm_timeout=settings.dhcp_intel_winrm_timeout,
                           time_budget=settings.dhcp_intel_time_budget)
    if store:
        dh._store(intel)

    st = intel["stats"]
    click.echo(f"queried {st['targets']} server(s): {st['ok']} ok, {st['errors']} error(s), {st['elapsed_sec']}s")
    for s in intel["servers"]:
        if s.get("status") != "ok":
            click.echo(f"  ✗ {s.get('server_ip')}  [{s.get('status')}] {s.get('error') or ''}")
            continue
        scopes = s.get("scopes") or []
        ss = s.get("server_stats") or {}
        click.echo(f"  ✓ {s.get('server_ip')} ({s.get('hostname')})  scopes={len(scopes)}  "
                   f"server_util={ss.get('percentage_in_use')}%  authorized={s.get('is_authorized')}")
        for sc in scopes:
            click.echo(f"      {str(sc.get('scope_id')):<16} {str(sc.get('state')):<8} "
                       f"util={sc.get('percentage_in_use')}%  "
                       f"inuse={sc.get('addresses_in_use')} free={sc.get('addresses_free')}  "
                       f"{sc.get('name') or ''}")
    sys.exit(0 if st["ok"] > 0 else 2)


@cli.command("console-poll")
def cmd_console_poll() -> None:
    """Fast interactive-command poll: pick up + start a live console quickly.

    Runs every ~30s (netmon-console-poll.timer) — much lighter than `checkin`.
    Only looks for an `open-console` command and spawns the session, so a live
    console pairs in seconds instead of after the next ~10-min check-in.
    Outbound HTTPS only. Always exits 0 (best-effort).
    """
    from . import checkin as checkin_mod

    sys.exit(checkin_mod.run_console_poll())


@cli.command("console-session", hidden=True)
@click.option("--broker", required=True, help="Broker WSS base URL (…/console).")
@click.option("--sid", required=True, help="Session id.")
@click.option(
    "--mode",
    type=click.Choice(["restricted", "full"]),
    default="restricted",
    help="restricted = allow-listed commands (default); full = interactive PTY (CON-7).",
)
def cmd_console_session(broker: str, sid: str, mode: str) -> None:
    """Run a remote-console session (browser-SSH, sensor side).

    Spawned as a DETACHED subprocess by the check-in `open-console` handler — not
    meant to be run by hand. The one-time token is read from NETMON_CONSOLE_TOKEN
    (kept off the process argv). Dials the broker over WSS and either services
    allow-listed diagnostics (restricted) or bridges an interactive PTY (shell,
    CON-7 — only when the dashboard minted a step-up-verified full-shell session).
    """
    from . import remote_console

    sys.exit(remote_console.run_from_env(broker, sid, mode=mode))


@cli.command("wan-path")
@click.option(
    "--reason",
    type=click.Choice(["outage", "recovery", "baseline", "manual"]),
    default="manual",
    help="Why this capture is being taken (recorded on the result).",
)
@click.option(
    "--report", is_flag=True,
    help="Print the most recent stored captures instead of taking a new one.",
)
@click.option("--limit", type=int, default=3, help="With --report: how many to show.")
def cmd_wan_path(reason: str, report: bool, limit: int) -> None:
    """Capture WAN-path evidence: where does the path stop, and does TCP still pass?

    Normally spawned DETACHED by the check-in failure handler (PERF-7) — the
    outage window is the only time this measurement exists to be taken, and it is
    exactly when the dashboard cannot queue a command. `--report` renders what has
    already been captured, which is how the diagnostic surfaces on a live box.
    """
    from . import checkin as checkin_mod
    from . import latency as latency_mod
    from . import wan_path as wan_path_mod

    settings = get_settings()
    baseline = wan_path_mod.load_baseline()

    if report:
        caps = wan_path_mod.recent_captures(max(1, limit))
        if not caps:
            click.echo("No WAN-path captures stored yet.")
            # Say plainly that this is the EXPECTED state, and do not imply a
            # daily row: `--reason baseline` refreshes the known-good path and
            # returns before `capture()`, so it writes no capture at all. The
            # old wording ("plus a daily known-good baseline") read as though a
            # healthy box should accumulate one a day, which made a normal empty
            # store look like a broken feature to whoever came looking.
            click.echo(
                "That is the NORMAL state for a box whose check-in has never "
                "failed at the network level. A capture is written only on such "
                "a failure, on the recovery after it, or by hand -- the daily "
                "baseline refresh writes none."
            )
            return
        for rec in caps:
            click.echo(wan_path_mod.render(rec, baseline))
            click.echo("")
        return

    targets = wan_path_mod.targets_from(settings)
    if not targets:
        click.echo("No valid WAN-path targets configured (need IP literals).")
        sys.exit(1)

    dashboard_host = None
    dash_url = (settings.dashboard_url or checkin_mod.DEFAULT_DASHBOARD_URL or "").strip()
    if dash_url:
        import urllib.parse
        dashboard_host = urllib.parse.urlparse(dash_url).hostname

    if reason == "baseline":
        # A baseline needs SEVERAL samples, not one: ECMP means a healthy path
        # legitimately differs between runs, and a single sample would encode one
        # arm of a load-balanced hop as "the" path — making every later healthy
        # capture look like a reroute. Repeat sampling learns the alternatives.
        traces = []
        for _ in range(wan_path_mod.BASELINE_SAMPLES):
            for mode in ("icmp", "tcp443"):
                traces.append(wan_path_mod.trace(targets[0], mode))
        merged = wan_path_mod.merge_baseline(baseline, traces)
        wan_path_mod.save_baseline(merged)
        modes = merged.get("modes") or {}
        click.echo(
            f"baseline updated: {len(modes)} mode(s), "
            f"{merged.get('sample_count')} cumulative samples"
        )
        for name, entry in modes.items():
            click.echo(f"  {name}: deepest responding hop "
                       f"{entry.get('deepest_responding_hop')}")
        return

    rec = wan_path_mod.capture(
        reason=reason,
        controls=targets,
        dashboard_host=dashboard_host,
        gateway_ip=latency_mod.default_gateway(),
        baseline=baseline,
    )
    path = wan_path_mod.save_capture(rec)
    log.info("wan-path capture stored", reason=reason, path=str(path),
             verdict=(rec.get("verdict") or {}).get("code"))
    if reason == "recovery":
        # Clear the degraded flag only now that the healed-path snapshot is
        # actually on disk. The spawner deliberately leaves it set: the watchdog
        # restarts this container every 15 minutes during a long outage and would
        # otherwise kill the ladder after the flag had already been cleared,
        # losing the snapshot for good. A killed run just retries next check-in.
        state = wan_path_mod.load_state()
        state["degraded"] = False
        wan_path_mod.save_state(state)
    click.echo(wan_path_mod.render(rec, baseline))


if __name__ == "__main__":
    cli()
