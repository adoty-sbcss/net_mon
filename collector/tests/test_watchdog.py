"""REL-11: the watchdog restarts at most once per upload stall and honours its
Postgres debounce, and never restarts anything while an update holds the lock.

Behavioural: scripts/netmon-watchdog.sh is SOURCED for its functions
(NETMON_WATCHDOG_FUNCTIONS_ONLY=1) with stub docker, sudo, flock and logger on
PATH, and check_upload_stall / check_db_stall run against stub answers. Every
decision is the real script's.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

DOCKER = r"""#!/usr/bin/env bash
# Stub docker compose. State in $STUB_DIR:
#   running     lines `docker compose ps --status running` prints
#   hours, last_ok, pending   psql answers (missing file = empty answer)
#   ready_seq   comma list of pg_isready exit codes, consumed one per call (last repeats)
#   restart_rc  exit code of `restart`
echo "docker $*" >> "$STUB_DIR/calls"
[[ "$1" == compose ]] && shift
case "$1" in
  ps) cat "$STUB_DIR/running" 2>/dev/null; exit 0 ;;
  restart) exit "$(cat "$STUB_DIR/restart_rc" 2>/dev/null || echo 0)" ;;
  exec)
    if [[ "$*" == *pg_isready* ]]; then
      seq="$(cat "$STUB_DIR/ready_seq")"; first="${seq%%,*}"
      [[ "$seq" == *,* ]] && printf '%s' "${seq#*,}" > "$STUB_DIR/ready_seq"
      exit "$first"
    fi
    if [[ "$*" == *psql* ]]; then
      sql="${@: -1}"
      if [[ "$sql" == *"/ 3600"* ]]; then cat "$STUB_DIR/hours" 2>/dev/null
      elif [[ "$sql" == *"MAX(uploaded_at))::bigint"* ]]; then cat "$STUB_DIR/last_ok" 2>/dev/null
      elif [[ "$sql" == *"COUNT(*)"* ]]; then cat "$STUB_DIR/pending" 2>/dev/null
      fi
      exit 0
    fi
    exit 0 ;;
esac
exit 0
"""
SUDO = "#!/usr/bin/env bash\nwhile [[ \"${1:-}\" == -* ]]; do shift; done\nexec \"$@\"\n"
FLOCK = "#!/usr/bin/env bash\n[[ -n \"${STUB_FLOCK_BUSY:-}\" ]] && exit 1\nexit 0\n"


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


@pytest.fixture()
def wd(tmp_path: Path) -> dict:
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / "lib").mkdir()
    shutil.copy(REPO_ROOT / "scripts" / "netmon-watchdog.sh", root / "scripts" / "netmon-watchdog.sh")
    shutil.copy(REPO_ROOT / "lib" / "update-common.sh", root / "lib" / "update-common.sh")
    stub = tmp_path / "stub"
    bin_dir = stub / "bin"
    bin_dir.mkdir(parents=True)
    for name, body in (("docker", DOCKER), ("sudo", SUDO), ("flock", FLOCK),
                       ("logger", "#!/usr/bin/env bash\nexit 0\n")):
        f = bin_dir / name
        f.write_text(body, newline="\n")
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    (stub / "running").write_text("netmon-postgres\nnetmon-collector\n")
    (stub / "ready_seq").write_text("0")
    state = tmp_path / "state"
    state.mkdir()
    lock = tmp_path / "lock"
    lock.mkdir()
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "STUB_DIR": str(stub),
        "NETMON_STATE_DIR": str(state),
        "NETMON_LOCK_DIR": str(lock),
        "NETMON_WATCHDOG_FUNCTIONS_ONLY": "1",
        "NETMON_DB_STALL_POLL_SEC": "1",
    }
    return {"bash": _bash(), "root": root, "stub": stub, "state": state, "env": env}


def run(wd: dict, fn: str, **extra: str) -> str:
    """Source the watchdog (from scripts/, so its REPO_DIR resolves) and run one check."""
    env = {**wd["env"], **extra}
    p = subprocess.run(
        [wd["bash"], "-c", f". ./netmon-watchdog.sh; {fn}; echo ACTIONS=$ACTIONS"],
        cwd=wd["root"] / "scripts", env=env, capture_output=True, text=True, timeout=120,
    )
    out = p.stdout + p.stderr
    assert p.returncode == 0 and "ACTIONS=" in out, out      # the shell itself must not have failed
    return out


def calls(wd: dict) -> str:
    f = wd["stub"] / "calls"
    return f.read_text() if f.exists() else ""


def stalled(wd: dict, last_ok: str = "1796300000") -> None:
    (wd["stub"] / "hours").write_text("9\n")
    (wd["stub"] / "pending").write_text("4\n")
    (wd["stub"] / "last_ok").write_text(last_ok + "\n")


def restarts(wd: dict, svc: str) -> int:
    return calls(wd).count(f"docker compose restart {svc}")


def test_an_upload_stall_restarts_the_collector_once(wd):
    stalled(wd)
    out = run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 1, out
    assert (wd["state"] / "watchdog-stall-restart").read_text().strip() == "1796300000"
    out2 = run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 1, out2              # same stall: not again
    assert "already restarted the collector once for this stall" in out2


def test_a_new_stall_after_a_success_gets_its_own_restart(wd):
    stalled(wd)
    run(wd, "check_upload_stall")
    (wd["stub"] / "last_ok").write_text("1796400000\n")        # uploads worked, then stalled again
    run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 2


def test_a_failed_restart_is_retried_next_pass(wd):
    stalled(wd)
    (wd["stub"] / "restart_rc").write_text("1")
    out = run(wd, "check_upload_stall")
    assert "restart failed" in out
    assert not (wd["state"] / "watchdog-stall-restart").exists()
    (wd["stub"] / "restart_rc").write_text("0")
    run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 2


def test_an_unknown_last_success_never_suppresses_the_next_restart(wd):
    stalled(wd, last_ok="")
    (wd["stub"] / "last_ok").unlink()
    run(wd, "check_upload_stall")
    run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 2
    assert not (wd["state"] / "watchdog-stall-restart").exists()


def test_no_restart_while_an_update_holds_the_lock(wd):
    stalled(wd)
    out = run(wd, "check_upload_stall", STUB_FLOCK_BUSY="1")
    assert restarts(wd, "collector") == 0, out
    assert "an update or rollback is running" in out
    assert not (wd["state"] / "watchdog-stall-restart").exists()


def test_no_stall_no_restart(wd):
    (wd["stub"] / "hours").write_text("1\n")
    run(wd, "check_upload_stall")
    assert restarts(wd, "collector") == 0


def test_postgres_that_recovers_within_the_debounce_is_not_restarted(wd):
    (wd["stub"] / "ready_seq").write_text("1,0")
    out = run(wd, "check_db_stall", NETMON_DB_STALL_MINUTES="1")
    assert restarts(wd, "postgres") == 0, out
    assert "postgres recovered after" in out


def test_postgres_down_past_the_debounce_is_restarted_once(wd):
    (wd["stub"] / "ready_seq").write_text("1")
    out = run(wd, "check_db_stall", NETMON_DB_STALL_MINUTES="0")
    assert restarts(wd, "postgres") == 1, out
    assert "DB STALL" in out


def test_postgres_is_not_restarted_while_an_update_holds_the_lock(wd):
    (wd["stub"] / "ready_seq").write_text("1")
    out = run(wd, "check_db_stall", NETMON_DB_STALL_MINUTES="0", STUB_FLOCK_BUSY="1")
    assert restarts(wd, "postgres") == 0, out


def test_a_bad_poll_setting_cannot_spin(wd):
    (wd["stub"] / "ready_seq").write_text("1,0")
    out = run(wd, "check_db_stall", NETMON_DB_STALL_MINUTES="1", NETMON_DB_STALL_POLL_SEC="0")
    assert "postgres recovered after" in out                 # fell back to a sane poll
