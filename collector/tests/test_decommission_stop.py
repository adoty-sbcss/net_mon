"""SEC-16 (sensor side): a box its dashboard decommissioned stops and wipes itself.

The dashboard answers a deleted or refused box's token with 410
{ decommissioned: true }. Three consecutive such check-ins (persisted across runs)
write a marker and exit 13. The wrapper then stops every other NetMon unit, takes
the stack down WITH its database volume, wipes what the box holds for the district,
and only when all of that worked removes the timers; a failed step keeps the
check-in timer so the next run finishes the stop. Every scheduled script does
nothing while the marker exists; only a reinstall clears it. A 410 without that
body (a proxy) or any other answer resets the count.

Behavioural where it matters: run_checkin runs for real against a stubbed POST, and
netmon-checkin.sh and every guarded script run in bash against stub docker, sudo,
systemctl and nmcli (the pattern of test_watchdog.py).
"""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from collector import checkin

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def state(monkeypatch, tmp_path):
    monkeypatch.setattr(checkin, "DECOMMISSION_COUNT_FILE", tmp_path / "decommission-count")
    monkeypatch.setattr(checkin, "DECOMMISSIONED_MARKER", tmp_path / "decommissioned")
    monkeypatch.setattr(checkin, "audit", lambda *a, **k: None)
    return tmp_path


def _answer(body):
    checkin._LAST_ERROR_BODY = body


# --- the count ----------------------------------------------------------------------

def test_three_consecutive_decommissioned_answers_write_the_marker(state):
    for i in range(2):
        _answer({"error": "decommissioned", "decommissioned": True})
        assert checkin._note_decommission(410) is False, i
        assert not (state / "decommissioned").exists()
    _answer({"error": "decommissioned", "decommissioned": True})
    assert checkin._note_decommission(410) is True
    assert json.loads((state / "decommissioned").read_text())["consecutive"] == 3


def test_any_other_answer_resets_the_count(state):
    _answer({"decommissioned": True})
    checkin._note_decommission(410)
    checkin._note_decommission(410)
    _answer(None)
    assert checkin._note_decommission(200) is False          # a normal check-in
    _answer({"decommissioned": True})
    assert checkin._note_decommission(410) is False          # counting starts over
    assert not (state / "decommissioned").exists()


def test_a_bare_410_from_a_proxy_is_not_a_verdict(state):
    for body in (None, {}, {"decommissioned": "yes"}, {"error": "gone"}):
        _answer(body)
        for _ in range(5):
            assert checkin._note_decommission(410) is False, body
    assert not (state / "decommissioned").exists()


def test_a_network_failure_is_not_a_verdict(state):
    _answer({"decommissioned": True})
    for _ in range(5):
        assert checkin._note_decommission(None) is False
    assert not (state / "decommissioned").exists()


def test_post_status_keeps_the_body_of_a_410(monkeypatch):
    def urlopen(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 410, "Gone", {}, io.BytesIO(b'{"error":"decommissioned","decommissioned":true}'))

    monkeypatch.setattr(checkin, "open_authenticated", urlopen)
    payload, status = checkin._post_status("https://d.example/api/sensor/checkin", "tok", {})
    assert payload is None and status == 410
    assert checkin._LAST_ERROR_BODY == {"error": "decommissioned", "decommissioned": True}


def test_post_status_keeps_no_body_for_other_errors(monkeypatch):
    def urlopen(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"decommissioned":true}'))

    monkeypatch.setattr(checkin, "open_authenticated", urlopen)
    checkin._post_status("https://d.example/api/sensor/checkin", "tok", {})
    assert checkin._LAST_ERROR_BODY is None


# --- run_checkin, for real ----------------------------------------------------------

class _PastTheHook(Exception):
    """Raised by the first step after the decommission hook (the failed-POST path)."""


@pytest.fixture()
def run(monkeypatch, state):
    monkeypatch.setattr(checkin, "get_settings", lambda: MagicMock(dashboard_url="https://d.example"))
    monkeypatch.setattr(checkin, "_current_token", lambda s: "tok")
    for name in ("_read_applied_version", "_loaded_config_version", "_watch_pending_report", "_current_sha",
                 "_last_update", "_image_source", "_main_tip", "_last_host_action", "_egress_report",
                 "_note_checkin_auth"):
        monkeypatch.setattr(checkin, name, lambda *a, **k: None)
    monkeypatch.setattr(checkin, "_local_net", lambda: (None, None, None))
    monkeypatch.setattr(checkin, "_host_action_history", lambda *a, **k: [])
    monkeypatch.setattr(checkin, "_interfaces", lambda: [])
    monkeypatch.setattr(checkin, "_db_status", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(checkin.host_metrics_mod, "collect", lambda: {})
    monkeypatch.setattr(checkin.liveness, "report", lambda: {})

    def past(*a, **k):
        raise _PastTheHook

    monkeypatch.setattr(checkin, "_maybe_latency", past)
    answers: list = []

    def post(url, token, body):
        status, body_ = answers.pop(0)
        checkin._LAST_ERROR_BODY = body_ if status == 410 else None
        return None, status

    monkeypatch.setattr(checkin, "_post_status", post)
    return answers


def test_run_checkin_exits_13_on_the_third_decommissioned_answer(run, state):
    gone = (410, {"error": "decommissioned", "decommissioned": True})
    run.extend([gone, gone, gone])
    for _ in range(2):
        with pytest.raises(_PastTheHook):        # an ordinary failed check-in so far
            checkin.run_checkin()
    assert checkin.run_checkin() == checkin.EXIT_DECOMMISSIONED == 13
    assert (state / "decommissioned").exists()


def test_run_checkin_counts_only_consecutive_answers(run, state):
    gone = (410, {"decommissioned": True})
    run.extend([gone, gone, (502, None), gone, gone])
    for _ in range(5):
        with pytest.raises(_PastTheHook):
            checkin.run_checkin()
    assert not (state / "decommissioned").exists()


def test_a_skipped_check_in_resets_the_count(monkeypatch, state):
    (state / "decommission-count").write_text("2")
    monkeypatch.setattr(checkin, "get_settings", lambda: MagicMock(dashboard_url="https://d.example"))
    monkeypatch.setattr(checkin, "_current_token", lambda s: None)
    monkeypatch.setattr(checkin, "_auto_enroll", lambda *a: None)
    assert checkin.run_checkin() == 0
    assert checkin._read_int_file(state / "decommission-count") == 0


# --- the host side, in bash -----------------------------------------------------------

DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$STUB_DIR/calls"
# _vrm NAME: the volume list (one name per line) loses NAME.
_vrm() { [[ -n "$1" ]] || return 0; grep -vxF -- "$1" "$STUB_DIR/volume" > "$STUB_DIR/volume.new"; mv "$STUB_DIR/volume.new" "$STUB_DIR/volume"; }
[[ "$1" == compose ]] && shift
case "$1" in
  down) rc="$(cat "$STUB_DIR/down_rc" 2>/dev/null || echo 0)"
        [[ "$rc" == 0 && "$*" == *" -v"* ]] && _vrm "$(cat "$STUB_DIR/mount" 2>/dev/null)"
        exit "$rc" ;;
  config)
        [[ -f "$STUB_DIR/config_rc" ]] && exit "$(cat "$STUB_DIR/config_rc")"
        printf 'name: repo\nservices:\n  postgres:\n    image: postgres\nvolumes:\n  postgres-data:\n    name: repo_postgres-data\n'
        exit 0 ;;
  inspect)
        [[ -f "$STUB_DIR/mount" ]] || exit 1
        [[ "$*" == *Mounts* ]] && cat "$STUB_DIR/mount"
        exit 0 ;;
  ps)   if [[ "$*" == *netmon-postgres* ]]; then
          [[ -f "$STUB_DIR/ps_pg_rc" ]] && exit "$(cat "$STUB_DIR/ps_pg_rc")"
          [[ -f "$STUB_DIR/mount" ]] && echo pgid
          exit 0
        fi
        [[ -f "$STUB_DIR/ps_rc" ]] && exit "$(cat "$STUB_DIR/ps_rc")"
        cat "$STUB_DIR/left" 2>/dev/null; exit 0 ;;
  volume)
    case "$2" in
      ls) cat "$STUB_DIR/volume" 2>/dev/null; exit 0 ;;
      rm) [[ -f "$STUB_DIR/volume_sticks" || "$(cat "$STUB_DIR/keep" 2>/dev/null)" == "${!#}" ]] || _vrm "${!#}"; exit 0 ;;
    esac ;;
esac
exit 0
"""
SYSTEMCTL = r"""#!/usr/bin/env bash
if [[ "$1" == is-active ]]; then [[ "$*" == *NetworkManager* ]] && exit 0; exit 1; fi
echo "systemctl $*" >> "$STUB_DIR/calls"
exit 0
"""
NMCLI = r"""#!/usr/bin/env bash
echo "nmcli $*" >> "$STUB_DIR/calls"
[[ "$*" == *general* ]] && { echo running; exit 0; }
if [[ "$*" == *"con show"* ]]; then
  [[ -f "$STUB_DIR/wifi_gone" ]] || printf 'netmon-wifi-district\n'
  printf 'Home\n'
fi
[[ "$*" == *"con delete netmon-wifi-district"* && ! -f "$STUB_DIR/wifi_sticks" ]] && touch "$STUB_DIR/wifi_gone"
exit 0
"""
SUDO = r"""#!/usr/bin/env bash
while [[ "${1:-}" == -* ]]; do shift; done
# rm_sticks: a Wi-Fi file that root cannot remove (the cleanup must notice).
[[ -f "$STUB_DIR/rm_sticks" && "$1" == rm && "$*" == *netmon-wifi-* ]] && exit 0
exec "$@"
"""
UNINSTALL = "#!/usr/bin/env bash\necho \"uninstall $*\" >> \"$STUB_DIR/calls\"\necho removed\n"

SECRET_FILES = ("enroll-token", "wifi-profiles.json", "dhcp-targets.json", "dhcp-tls-pins.json",
                "device-config-targets.json", "device_configs.json", "device-config-redact.key")


def _bash() -> str:
    if sys.platform == "win32":
        git = shutil.which("git")
        cands = [d / "bin" / "bash.exe" for d in Path(git).parents] if git else []
        found = next((str(c) for c in cands if c.exists()), None)
    else:
        found = shutil.which("bash")
    if not found:
        pytest.skip("bash is required")
    return found


def _volumes(box: dict) -> list[str]:
    return (box["stub"] / "volume").read_text().split()


def _posix(p: Path) -> str:
    """The script only clears an absolute /... state dir; Git bash spells C:\\x as /c/x."""
    s = str(p)
    if sys.platform == "win32" and len(s) > 2 and s[1] == ":":
        return "/" + s[0].lower() + s[2:].replace("\\", "/")
    return s


@pytest.fixture()
def box(tmp_path: Path) -> dict:
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / "config").mkdir()
    shutil.copytree(REPO_ROOT / "lib", root / "lib")
    shutil.copy(REPO_ROOT / "scripts" / "netmon-checkin.sh", root / "scripts" / "netmon-checkin.sh")
    stub = tmp_path / "stub"
    bin_dir = stub / "bin"
    bin_dir.mkdir(parents=True)
    for name, body in (("docker", DOCKER), ("systemctl", SYSTEMCTL), ("nmcli", NMCLI), ("sudo", SUDO),
                       ("logger", "#!/usr/bin/env bash\nexit 0\n")):
        f = bin_dir / name
        f.write_text(body, newline="\n")
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    # Ours (what netmon-postgres mounts), and another compose project's postgres-data,
    # which must never be touched.
    (stub / "volume").write_text("repo_postgres-data\nother_postgres-data\n", newline="\n")
    (stub / "mount").write_text("repo_postgres-data\n", newline="\n")
    u = root / "scripts" / "install-auto-update.sh"
    u.write_text(UNINSTALL, newline="\n")
    u.chmod(u.stat().st_mode | stat.S_IEXEC)
    st = tmp_path / "state"
    (st / "bundles").mkdir(parents=True)
    (st / "bundles" / "b.zip").write_text("snmp_credentials.json")
    (st / "db-snapshots").mkdir()
    (st / "db-snapshots" / "netmon_1.sql.gz").write_text("dump")
    for f in SECRET_FILES:
        (st / f).write_text("secret")
    (st / "applied-config-version").write_text("7")
    (st / "decommissioned").write_text("{}")
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "netmon.env").write_text(
        "NETMON_SNMP_COMMUNITIES=public,secret1\nNETMON_WIFI_JOIN_SECRET=psk123\n"
        "NETMON_ENROLL_TOKEN=nms1_abc\nNETMON_BOOTSTRAP_KEY=k\nNETMON_SNMP_CREDENTIAL_OVERRIDES=x\n"
        "NETMON_SFTP_PASSWORD=pw\nNETMON_DASHBOARD_URL=https://d.example\nNETMON_UPDATE_CHANNEL=stable\n",
        newline="\n",
    )
    (etc / "snmp.yaml").write_text("communities: [public]")
    (etc / "provisioning.env").write_text("NETMON_BOOTSTRAP_KEY=k")
    (root / "config" / "provisioning.env").write_text("NETMON_BOOTSTRAP_KEY=k")
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "STUB_DIR": str(stub),
        "NETMON_STATE_DIR": _posix(st),
        "NETMON_ETC_DIR": str(etc),
        "NETMON_ENV_FILE": str(etc / "netmon.env"),
        "NETMON_LOCK_DIR": str(tmp_path),
        "NETMON_NM_KEYFILE_DIR": _posix(tmp_path / "nm"),
        "NETMON_WPA_RUN_DIR": _posix(tmp_path / "wpa"),
    }
    return {"bash": _bash(), "root": root, "stub": stub, "state": st, "etc": etc, "env": env}


def _wrapper(box: dict) -> subprocess.CompletedProcess:
    return subprocess.run([box["bash"], "scripts/netmon-checkin.sh"], cwd=box["root"], env=box["env"],
                          capture_output=True, text=True, timeout=120)


def _calls(box: dict) -> list[str]:
    f = box["stub"] / "calls"
    return f.read_text().splitlines() if f.exists() else []


def test_the_stop_runs_in_order_and_wipes_everything(box):
    p = _wrapper(box)
    out = p.stdout + p.stderr
    assert p.returncode == 0, out
    calls = _calls(box)
    i_stop = next(i for i, c in enumerate(calls) if c.startswith("systemctl stop netmon-update.timer"))
    i_down = next(i for i, c in enumerate(calls) if "compose down -v" in c)
    i_wifi = calls.index("nmcli con delete netmon-wifi-district")
    i_un = calls.index("uninstall --uninstall")
    assert i_stop < i_down < i_wifi < i_un, calls
    assert i_un == len(calls) - 1                        # nothing after the timers go
    assert not any("Home" in c and "delete" in c for c in calls)     # only our joins
    for u in ("netmon-update", "netmon-deep-refresh", "netmon-watchdog", "netmon-console-poll",
              "netmon-wifi-survey", "netmon-wifi-experience"):
        assert any(c.startswith(f"systemctl stop {u}.timer {u}.service") for c in calls), u
    st, etc = box["state"], box["etc"]
    for f in SECRET_FILES:
        assert not (st / f).exists(), f
    assert not (st / "bundles").exists() and not (st / "db-snapshots").exists()
    assert not (etc / "snmp.yaml").exists() and not (etc / "provisioning.env").exists()
    assert not (box["root"] / "config" / "provisioning.env").exists()
    env = (etc / "netmon.env").read_text()
    for k in ("NETMON_SNMP_COMMUNITIES", "NETMON_WIFI_JOIN_SECRET", "NETMON_ENROLL_TOKEN", "NETMON_BOOTSTRAP_KEY",
              "NETMON_SNMP_CREDENTIAL_OVERRIDES", "NETMON_SFTP_PASSWORD"):
        assert f"{k}=\n" in env, k
    assert "NETMON_DASHBOARD_URL=https://d.example" in env and "NETMON_UPDATE_CHANNEL=stable" in env
    assert _volumes(box) == ["other_postgres-data"]       # ours went with down -v; theirs stays
    assert (st / "applied-config-version").exists()      # not a secret: left alone
    assert (st / "decommissioned").exists()              # only a reinstall clears it


def test_a_stack_that_will_not_go_down_keeps_the_timer(box):
    (box["stub"] / "down_rc").write_text("1")
    (box["stub"] / "left").write_text("abc123\n")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    calls = _calls(box)
    assert any(c.startswith("docker rm -f -v netmon-collector") for c in calls)   # tried directly
    assert not any(c.startswith("uninstall") for c in calls)                       # retry kept
    assert not (box["state"] / "enroll-token").exists()                            # wiped anyway


def test_docker_not_answering_keeps_the_timer(box):
    (box["stub"] / "ps_rc").write_text("1")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert not any(c.startswith("uninstall") for c in _calls(box))


GUARDED = ["scripts/auto-update.sh", "scripts/host-action.sh", "scripts/netmon-watchdog.sh",
           "scripts/weekly-deep-refresh.sh", "scripts/netmon-console-poll.sh", "scripts/netmon-wifi-survey.sh",
           "scripts/netmon-wifi-experience.sh", "scripts/netmon-wifi-experience-tick.sh"]


@pytest.mark.parametrize("script", GUARDED)
def test_every_scheduled_script_does_nothing_on_a_decommissioned_box(box, script):
    shutil.copy(REPO_ROOT / script, box["root"] / script)
    p = subprocess.run([box["bash"], script], cwd=box["root"], env=box["env"],
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "decommissioned" in p.stdout
    assert _calls(box) == []


def test_every_timer_unit_is_guarded_or_is_the_check_in():
    for unit in sorted((REPO_ROOT / "systemd").glob("*.service.template")):
        exec_line = next(line for line in unit.read_text().splitlines() if line.startswith("ExecStart="))
        script = exec_line.split("${REPO_DIR}/", 1)[1].split()[0]
        assert script in GUARDED or script == "scripts/netmon-checkin.sh", script


def test_the_updater_abandons_on_a_decommissioned_answer():
    s = (REPO_ROOT / "scripts" / "auto-update.sh").read_text(encoding="utf-8")
    fn = s[s.index("post_update_checkin() {"):]
    fn = fn[: fn.index("\n}\n")]
    case13 = fn[fn.index("            13)"): fn.index("            10|11|12)")]
    assert "abandon_decommissioned" in case13 and "roll_back" not in case13
    helper = s[s.index("abandon_decommissioned() {"):]
    helper = helper[: helper.index("\n}\n")]
    assert "exit 0" in helper and "roll_back" not in helper
    assert s.index("abandon_decommissioned() {") < s.index("post_update_checkin() {")


@pytest.mark.parametrize("script", ["install.sh", "setup.sh"])
def test_a_reinstall_clears_the_marker(script):
    s = (REPO_ROOT / script).read_text(encoding="utf-8")
    assert 'rm -f "${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned"' in s


def test_uninstall_covers_every_timer_and_ends_with_the_check_in():
    s = (REPO_ROOT / "scripts" / "install-auto-update.sh").read_text(encoding="utf-8")
    units = s[s.index("UNITS=("): s.index(")", s.index("UNITS=("))]
    for t in sorted((REPO_ROOT / "systemd").glob("*.timer")):
        assert f'"{t.stem}"' in units, t.stem
    un = s[s.index('if [[ "${1:-}" == "--uninstall" ]]'):]
    un = un[: un.index("exit 0")]
    assert "ORDER+=(netmon-checkin)" in un
    assert un.index("daemon-reload") < un.index("rm -f /etc/sudoers.d/netmon-update")


def test_a_failed_down_still_removes_the_database_volume(box):
    # The down times out before the volume; the containers go by hand, and the named
    # volume, which `docker rm -v` keeps, is removed explicitly.
    (box["stub"] / "down_rc").write_text("124")
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    calls = _calls(box)
    assert any(c.startswith("docker volume rm -f repo_postgres-data") for c in calls), calls
    assert not any("other_postgres-data" in c for c in calls), calls
    assert _volumes(box) == ["other_postgres-data"]


def test_a_database_volume_that_survives_keeps_the_timer(box):
    (box["stub"] / "down_rc").write_text("1")
    (box["stub"] / "volume_sticks").write_text("")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "database volume repo_postgres-data is still there" in p.stdout
    assert not any(c.startswith("uninstall") for c in _calls(box))


def test_a_wifi_join_that_survives_keeps_the_timer(box):
    (box["stub"] / "wifi_sticks").write_text("")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "netmon-wifi NetworkManager connection is still there" in p.stdout
    assert not any(c.startswith("uninstall") for c in _calls(box))


def test_a_leftover_supplicant_config_keeps_the_timer(box, tmp_path):
    (tmp_path / "wpa").mkdir()
    (tmp_path / "wpa" / "netmon-wifi-district.conf").write_text("psk=secret")
    (box["stub"] / "rm_sticks").write_text("")       # root's rm leaves it in place
    (box["stub"] / "wifi_gone").write_text("")       # NetworkManager side is clean
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "keyfile, supplicant config or network file is still there" in p.stdout
    assert not any(c.startswith("uninstall") for c in _calls(box))


def test_an_odd_state_dir_is_never_cleared_recursively(box):
    env = {**box["env"], "NETMON_STATE_DIR": "relative/state"}
    (box["root"] / "relative" / "state").mkdir(parents=True)
    (box["root"] / "relative" / "state" / "decommissioned").write_text("{}")
    (box["root"] / "relative" / "state" / "bundles").mkdir()
    p = subprocess.run([box["bash"], "scripts/netmon-checkin.sh"], cwd=box["root"], env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 1, p.stdout + p.stderr
    assert (box["root"] / "relative" / "state" / "bundles").exists()


def test_a_reused_volume_without_labels_is_removed_by_its_mounted_name(box):
    # Compose reuses an existing volume (a restored database) without adding its
    # labels; the mount, not a label, names it.
    (box["stub"] / "volume").write_text("restored-db\nother_postgres-data\n", newline="\n")
    (box["stub"] / "mount").write_text("restored-db\n", newline="\n")
    (box["stub"] / "down_rc").write_text("124")
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    assert _volumes(box) == ["other_postgres-data"]


def test_a_retry_after_the_container_is_gone_still_knows_the_volume(box):
    (box["stub"] / "volume").write_text("restored-db\n", newline="\n")
    (box["stub"] / "mount").write_text("restored-db\n", newline="\n")
    (box["stub"] / "down_rc").write_text("1")
    (box["stub"] / "volume_sticks").write_text("")
    assert _wrapper(box).returncode == 1
    (box["stub"] / "mount").unlink()                 # netmon-postgres is gone now
    (box["stub"] / "volume_sticks").unlink()
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    assert _volumes(box) == []


def test_a_networkd_file_left_behind_keeps_the_timer(box, tmp_path):
    nd = tmp_path / "networkd"
    nd.mkdir()
    (nd / "05-netmon-wifi-district.network").write_text("[Match]")
    env = {**box["env"], "NETMON_NETWORKD_RUN_DIR": _posix(nd)}
    (box["stub"] / "rm_sticks").write_text("")
    p = subprocess.run([box["bash"], "scripts/netmon-checkin.sh"], cwd=box["root"], env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "network file is still there" in p.stdout


def test_a_running_supplicant_keeps_the_timer(box):
    pg = box["stub"] / "bin" / "pgrep"
    pg.write_text('#!/usr/bin/env bash\n[[ -f "$STUB_DIR/supplicant" ]] && exit 0; exit 1\n', newline="\n")
    pg.chmod(pg.stat().st_mode | stat.S_IEXEC)
    (box["stub"] / "supplicant").write_text("")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "wpa_supplicant is still running" in p.stdout


def test_docker_not_saying_which_volume_stops_before_the_teardown(box):
    (box["stub"] / "ps_pg_rc").write_text("1")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "not stopping yet" in p.stdout
    calls = _calls(box)
    assert not any(" down " in c or c.startswith("docker rm") for c in calls), calls


def test_without_the_container_compose_still_names_the_volume(box):
    (box["stub"] / "mount").unlink()                  # no netmon-postgres container
    (box["stub"] / "down_rc").write_text("1")
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    assert _volumes(box) == ["other_postgres-data"]


def test_an_in_use_volume_that_down_leaves_keeps_the_timer(box):
    # compose down -v exits 0 but only warns when the volume is in use elsewhere.
    (box["stub"] / "mount").unlink()
    (box["stub"] / "volume_sticks").write_text("")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "database volume repo_postgres-data is still there" in p.stdout


def test_compose_not_naming_the_volume_stops_before_the_teardown(box):
    (box["stub"] / "config_rc").write_text("1")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "not stopping yet" in p.stdout
    assert not any(" down " in c for c in _calls(box))


def test_the_record_goes_once_the_volume_is_verified_gone(box, tmp_path):
    # A later step fails (a Wi-Fi join survives); the deleted volume's name must not
    # stay recorded for a retry to aim at a new volume of the same name.
    (box["stub"] / "wifi_sticks").write_text("")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert not (box["state"] / "decommission-volume").exists()


def test_the_record_is_cleared_after_a_finished_stop(box):
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    assert not (box["state"] / "decommission-volume").exists()


def test_reinstall_clears_the_volume_record_too():
    for f in ("install.sh", "setup.sh"):
        assert "decommission-volume" in (REPO_ROOT / f).read_text()


def test_a_partial_removal_keeps_only_the_survivor_recorded(box):
    # The mounted volume goes, the compose-named one is held by another container:
    # only the survivor stays recorded for the retry.
    (box["stub"] / "volume").write_text("restored-db\nrepo_postgres-data\n", newline="\n")
    (box["stub"] / "mount").write_text("restored-db\n", newline="\n")
    (box["stub"] / "down_rc").write_text("1")
    (box["stub"] / "keep").write_text("repo_postgres-data")
    p = _wrapper(box)
    assert p.returncode == 1, p.stdout + p.stderr
    assert _volumes(box) == ["repo_postgres-data"]
    assert (box["state"] / "decommission-volume").read_text().split() == ["repo_postgres-data"]


def test_half_written_secret_files_are_wiped_too(box):
    """A write cut off before its rename leaves `<name>.tmp` holding the credentials
    (the collector's atomic writer); the wipe must not leave those behind."""
    st, etc = box["state"], box["etc"]
    for f in SECRET_FILES:
        (st / f"{f}.tmp").write_text("secret")
    (etc / "netmon.env.tmp").write_text("NETMON_WIFI_JOIN_SECRET=psk123\n")
    p = _wrapper(box)
    assert p.returncode == 0, p.stdout + p.stderr
    for f in SECRET_FILES:
        assert not (st / f"{f}.tmp").exists(), f
    assert not (etc / "netmon.env.tmp").exists()
