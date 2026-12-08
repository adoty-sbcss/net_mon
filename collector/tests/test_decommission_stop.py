"""SEC-16 (sensor side): a box its dashboard decommissioned stops itself.

The dashboard answers a deleted or refused box's token with 410
{ decommissioned: true }. Three consecutive such check-ins (persisted across runs)
write a marker and exit 13; the wrapper then stops the stack and removes every
timer; every scheduled script does nothing while the marker exists; only a
reinstall clears it. A 410 without that body (a proxy) or any other answer resets
the count.
"""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path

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

    monkeypatch.setattr(checkin.urllib.request, "urlopen", urlopen)
    payload, status = checkin._post_status("https://d.example/api/sensor/checkin", "tok", {})
    assert payload is None and status == 410
    assert checkin._LAST_ERROR_BODY == {"error": "decommissioned", "decommissioned": True}


def test_post_status_keeps_no_body_for_other_errors(monkeypatch):
    def urlopen(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"decommissioned":true}'))

    monkeypatch.setattr(checkin.urllib.request, "urlopen", urlopen)
    checkin._post_status("https://d.example/api/sensor/checkin", "tok", {})
    assert checkin._LAST_ERROR_BODY is None


def test_run_checkin_exits_13_on_the_third_decommissioned_answer(monkeypatch, state):
    from types import SimpleNamespace

    monkeypatch.setattr(checkin, "get_settings", lambda: SimpleNamespace(dashboard_url="https://d.example", update_channel="stable"))
    monkeypatch.setattr(checkin, "_current_token", lambda s: "tok")
    for name in ("_read_applied_version", "_current_sha", "_last_update", "_last_host_action", "_main_tip", "_image_source"):
        monkeypatch.setattr(checkin, name, lambda *a, **k: None)
    monkeypatch.setattr(checkin, "_local_net", lambda: (None, None, None))
    monkeypatch.setattr(checkin, "_note_checkin_auth", lambda *a, **k: None)

    # Driving run_checkin end to end needs every payload builder stubbed, which is
    # fragile: drive the decision function as run_checkin calls it, three times, and
    # pin the call site in run_checkin's source.
    _answer({"decommissioned": True})
    results = [checkin._note_decommission(410) for _ in range(3)]
    assert results == [False, False, True]
    src = (REPO_ROOT / "collector" / "src" / "collector" / "checkin.py").read_text(encoding="utf-8")
    i = src.index("_note_checkin_auth(settings, http_status)")
    assert "if _note_decommission(http_status):\n        return EXIT_DECOMMISSIONED" in src[i:i + 200]


# --- host scripts ------------------------------------------------------------------

def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def test_the_wrapper_stops_the_box_on_13_and_on_an_existing_marker():
    w = _read("scripts/netmon-checkin.sh")
    fn = w[w.index("decommission_box() {"):]
    fn = fn[: fn.index("\n}") + 2]
    assert '"${DC[@]}" down' in fn and "install-auto-update.sh\" --uninstall" in fn
    assert 'elif [ "$rc" = "13" ]; then\n    decommission_box\n    exit 0' in w
    # The marker is checked before anything else runs (before the lock and the check-in).
    assert w.index('if [ -e "$DECOMMISSIONED_MARKER" ]; then') < w.index("flock -w 540 8")


@pytest.mark.parametrize("script", [
    "scripts/auto-update.sh", "scripts/host-action.sh", "scripts/netmon-watchdog.sh",
    "scripts/weekly-deep-refresh.sh", "scripts/netmon-console-poll.sh", "scripts/netmon-wifi-survey.sh",
    "scripts/netmon-wifi-experience.sh", "scripts/netmon-wifi-experience-tick.sh",
])
def test_every_scheduled_script_does_nothing_on_a_decommissioned_box(script):
    s = _read(script)
    guard = s.index('if [ -e "${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned" ]; then')
    assert s.count("\n", 0, guard) < 60                       # in the preamble, before any work
    assert "exit 0" in s[guard: guard + 300]


@pytest.mark.parametrize("script", ["install.sh", "setup.sh"])
def test_a_reinstall_clears_the_marker(script):
    s = _read(script)
    assert 'rm -f "${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned"' in s


def test_uninstall_covers_every_netmon_timer():
    s = _read("scripts/install-auto-update.sh")
    units = s[s.index("UNITS=("): s.index(")", s.index("UNITS=("))]
    for u in ("netmon-checkin", "netmon-console-poll", "netmon-update", "netmon-watchdog",
              "netmon-deep-refresh", "netmon-wifi-survey", "netmon-wifi-experience"):
        assert f'"{u}"' in units, u


def test_the_stop_wipes_pushed_credentials_before_removing_sudo():
    w = _read("scripts/netmon-checkin.sh")
    fn = w[w.index("decommission_box() {"):]
    fn = fn[: fn.index("\n}") + 2]
    assert fn.index("wipe_pushed_secrets") < fn.index("--uninstall")       # sudo still there
    wipe = w[w.index("wipe_pushed_secrets() {"):]
    wipe = wipe[: wipe.index("\n}") + 2]
    for f in ("enroll-token", "wifi-profiles.json", "dhcp-targets.json", "device-config-targets.json",
              "device_configs.json", "device-config-redact.key", "/etc/netmon/snmp.yaml", "netmon-wifi-"):
        assert f in wipe, f
    assert "PASSWORD|SECRET|TOKEN|BOOTSTRAP_KEY|COMMUNITIES|CREDENTIAL" in wipe


def test_the_env_wipe_blanks_secret_values_only(tmp_path):
    import re

    w = _read("scripts/netmon-checkin.sh")
    expr = re.search(r"sed -i -E '([^']+)'", w).group(1)
    env = tmp_path / "netmon.env"
    env.write_text(
        "NETMON_SNMP_COMMUNITIES=public,secret1\nNETMON_WIFI_JOIN_SECRET=psk123\n"
        "NETMON_ENROLL_TOKEN=nms1_abc\nNETMON_BOOTSTRAP_KEY=k\nNETMON_SNMP_CREDENTIAL_OVERRIDES=x\n"
        "NETMON_SFTP_PASSWORD=pw\nNETMON_DASHBOARD_URL=https://d.example\nNETMON_UPDATE_CHANNEL=stable\n"
    )
    # The script's sed expression, applied with Python's re: the same ERE semantics
    # for this pattern, and re reads the \1 backreference the same way (Git-for-Windows
    # sed loses it when pytest hands it the argument).
    m = re.match(r"s/(.*)/(.*)/$", expr)
    pattern, repl = m.group(1), m.group(2)
    assert repl == r"\1="
    env.write_text(re.sub(pattern, repl, env.read_text(), flags=re.M))
    out = env.read_text()
    for k in ("NETMON_SNMP_COMMUNITIES", "NETMON_WIFI_JOIN_SECRET", "NETMON_ENROLL_TOKEN", "NETMON_BOOTSTRAP_KEY",
              "NETMON_SNMP_CREDENTIAL_OVERRIDES", "NETMON_SFTP_PASSWORD"):
        assert f"{k}=\n" in out, k
    assert "NETMON_DASHBOARD_URL=https://d.example" in out and "NETMON_UPDATE_CHANNEL=stable" in out
