"""REL-8: the box runs only images CI published, and rolls back to what passed.

These tests EXECUTE scripts/auto-update.sh and scripts/rollback.sh end to end.
The scripts are copied into a scratch git repository (commit A = what the box
runs, commit B = origin/main) and run with stub `docker`, `sudo`, `flock`,
`logger` and `systemctl` on PATH, so every decision is the real script's:

  * a commit with no CI image is refused before anything changes;
  * a failed post-update check rolls back to the last commit that PASSED, and a
    commit is refused only after two failures (one blip is not a verdict);
  * when the box could not check in before the update either, a failed check-in
    afterwards does not blame the release;
  * a pin on a commit with no image is reported as failed, not skipped;
  * a busy update lock skips the run without overwriting the last result.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE = "ghcr.io/adoty-sbcss/netmon-collector"


def _bash() -> str:
    if sys.platform == "win32":
        git = shutil.which("git")
        candidates = [d / "bin" / "bash.exe" for d in Path(git).parents] if git else []
        found = next((str(c) for c in candidates if c.exists()), None)
    else:
        found = shutil.which("bash")
    if not found or not shutil.which("git"):
        pytest.skip("bash and git are required")
    return found


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    )
    return out.stdout.strip()


DOCKER_STUB = r"""#!/usr/bin/env bash
# Stub docker. State lives in $STUB_DIR:
#   images      one tag per line that "the registry" has
#   calls       every invocation, one per line
#   health      "ok" or "fail"     checkin_rc  exit code of `collector checkin`
#   images may also hold a digest's hex: "the registry has IMAGE@sha256:<hex>"
#   local_digests  hex digests already on the box (REL-9)
echo "docker $*" >> "$STUB_DIR/calls"
has() { grep -qx "$1" "$STUB_DIR/images" 2>/dev/null; }
case "$1" in
  tag) exit 0 ;;
  pull)
    ref="${@: -1}"; tag="${ref##*:}"
    has "$tag" && exit 0
    echo "Error response from daemon: manifest unknown" >&2; exit 1 ;;
  manifest)
    ref="${@: -1}"; tag="${ref##*:}"
    has "$tag" && { echo '{}'; exit 0; }
    echo "no such manifest: $ref" >&2; exit 1 ;;
  image)
    case "$2" in
      inspect)
        if [[ "$*" == *"range .RepoDigests"* ]]; then
          cat "$STUB_DIR/repodigests" 2>/dev/null; exit 0
        fi
        if [[ "$*" == *"{{.Id}}"* && "${@: -1}" == *@sha256:* ]]; then
          ref="${@: -1}"; grep -qx "${ref##*:}" "$STUB_DIR/local_digests" 2>/dev/null && exit 0
          exit 1
        fi
        if [[ "$*" == *RepoDigests* ]]; then
          # Pulled earlier from the registry only if the registry has it.
          ref="${@: -1}"; tag="${ref##*:}"; has "$tag" && echo 1 || echo 0; exit 0
        fi
        echo "sha256:img"; exit 0 ;;
      ls) exit 0 ;;
      *) exit 0 ;;
    esac ;;
  inspect) echo "sha256:img"; exit 0 ;;
  info) echo /var/lib/docker; exit 0 ;;
  compose)
    shift
    here="$(git -C "$PWD" rev-parse HEAD 2>/dev/null)"
    if [[ "$1" == exec && "$*" == *"collector healthcheck"* ]]; then
      h="$(cat "$STUB_DIR/health")"
      [[ "$h" == ok ]] && exit 0
      [[ "$h" == fail ]] && exit 1
      [[ "$h" == "fail-on:$here" ]] && exit 1   # only that commit is broken
      exit 0
    fi
    if [[ "$1" == exec && "$*" == *"collector checkin"* && -f "$STUB_DIR/checkin_fail_on" ]]; then
      [[ "$(cat "$STUB_DIR/checkin_fail_on")" == "$here" ]] && exit 1
    fi
    if [[ "$1" == exec && "$*" == *"collector checkin"* && -f "$STUB_DIR/checkin_writes" ]]; then
      cat "$STUB_DIR/checkin_writes" >> "$NETMON_ENV_FILE"; rm -f "$STUB_DIR/checkin_writes"
    fi
    if [[ "$1" == exec && "$*" == *"collector checkin"* ]]; then
      seq="$(cat "$STUB_DIR/checkin_rc")"; first="${seq%%,*}"
      [[ "$seq" == *,* ]] && printf '%s' "${seq#*,}" > "$STUB_DIR/checkin_rc"
      exit "$first"
    fi
    if [[ "$1" == exec && "$*" == *"--version"* ]]; then exit 0; fi
    if [[ "$1" == exec && "$*" == *pg_isready* ]]; then exit 0; fi
    exit 0 ;;
esac
exit 0
"""

SUDO_STUB = """#!/usr/bin/env bash
while [[ "${1:-}" == -* ]]; do shift; done
exec "$@"
"""

FLOCK_STUB = """#!/usr/bin/env bash
[[ -n "${STUB_FLOCK_BUSY:-}" ]] && exit 1
exit 0
"""


@pytest.fixture()
def box(tmp_path: Path) -> dict:
    bash = _bash()
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    # Only the library the update paths share: lib/paths.sh would really create
    # /etc/netmon and /var/lib/netmon on the test machine.
    (root / "lib").mkdir()
    shutil.copy(REPO_ROOT / "lib" / "update-common.sh", root / "lib" / "update-common.sh")
    (root / "lib" / "update-common.sh").chmod(0o644)
    for name in ("auto-update.sh", "rollback.sh"):
        shutil.copy(REPO_ROOT / "scripts" / name, root / "scripts" / name)
    # The snapshot is not under test; a stub keeps it off the real /var/lib.
    (root / "scripts" / "db-snapshot.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
    for p in (root / "scripts").iterdir():
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    (root / "docker-compose.yml").write_text("services: {}\n")
    (root / ".gitignore").write_text(".env\n")
    _git(root, "init", "-q", "-b", "main")   # CI runners default to "master"
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "A")
    a = _git(root, "rev-parse", "HEAD")
    (root / "release.txt").write_text("b\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "B")
    b = _git(root, "rev-parse", "HEAD")
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(root), str(origin)], check=True)
    _git(root, "remote", "add", "origin", str(origin))
    _git(root, "fetch", "-q", "origin")
    _git(root, "checkout", "-q", "--detach", a)

    stub = tmp_path / "stub"
    bin_dir = stub / "bin"
    bin_dir.mkdir(parents=True)
    for name, body in (("docker", DOCKER_STUB), ("sudo", SUDO_STUB), ("flock", FLOCK_STUB),
                       ("logger", "#!/usr/bin/env bash\nexit 0\n"),
                       ("systemctl", "#!/usr/bin/env bash\nexit 1\n")):
        f = bin_dir / name
        f.write_text(body, newline="\n")
        f.chmod(0o755)
    (stub / "health").write_text("ok")
    (stub / "checkin_rc").write_text("0")
    state = tmp_path / "state"
    state.mkdir()
    (state / "current-sha").write_text(a + "\n")   # A passed when it was installed
    envf = tmp_path / "netmon.env"
    envf.write_text("NETMON_UPDATE_CHANNEL=stable\n")
    lock = tmp_path / "lock"
    lock.mkdir()
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "STUB_DIR": str(stub),
        "NETMON_STATE_DIR": str(state),
        "NETMON_ENV_FILE": str(envf),
        "NETMON_LOCK_DIR": str(lock),
        "NETMON_UPDATE_LOG": str(tmp_path / "auto-update.log"),
        "NETMON_HEALTHCHECK_WAIT": "0",
        "NETMON_POSTUPDATE_CHECKIN_RETRY": "0",
        "NETMON_ROLLBACK_HEALTH_TRIES": "1",
        "NETMON_ROLLBACK_HEALTH_WAIT": "0",
    }
    return {"bash": bash, "root": root, "a": a, "b": b, "stub": stub, "state": state,
            "env": env, "envf": envf}


def images(box: dict, *shas: str) -> None:
    (box["stub"] / "images").write_text("".join(s + "\n" for s in shas))


def run_update(box: dict, **extra: str) -> dict:
    env = {**box["env"], **extra}
    p = subprocess.run([box["bash"], str(box["root"] / "scripts" / "auto-update.sh")],
                       cwd=box["root"], env=env, capture_output=True, text=True, timeout=120)
    result_file = box["state"] / "last-update-result"
    result = json.loads(result_file.read_text()) if result_file.exists() else None
    return {"rc": p.returncode, "out": p.stdout + p.stderr, "result": result}


def head(box: dict) -> str:
    return _git(box["root"], "rev-parse", "HEAD")


def calls(box: dict) -> str:
    f = box["stub"] / "calls"
    return f.read_text() if f.exists() else ""


def state(box: dict, name: str) -> str:
    f = box["state"] / name
    return f.read_text().strip() if f.exists() else ""


def test_no_ci_image_is_refused_before_anything_changes(box: dict) -> None:
    images(box, box["a"])                       # CI has not published B
    r = run_update(box)
    assert r["result"]["status"] == "skipped", r["out"]
    assert "no CI image published" in r["result"]["reason"]
    assert head(box) == box["a"]                # git never moved
    c = calls(box)
    assert "compose build" not in c and "compose up" not in c, c
    assert state(box, "current-sha") == box["a"]


def test_image_present_and_checks_pass_updates_and_shifts_the_anchor(box: dict) -> None:
    images(box, box["a"], box["b"])
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert "healthcheck and check-in passed" in r["result"]["reason"]
    assert head(box) == box["b"]
    assert state(box, "current-sha") == box["b"]
    assert state(box, "last-known-good-sha") == box["a"]     # rollback anchor = previous pass
    c = calls(box)
    assert "--no-build" in c and "compose build" not in c, c
    assert f"NETMON_IMAGE_TAG={box['b']}" in (box["root"] / ".env").read_text()


def test_failed_healthcheck_rolls_back_to_last_pass_and_strikes_twice(box: dict) -> None:
    images(box, box["a"], box["b"])
    (box["stub"] / "health").write_text(f"fail-on:{box['b']}")
    r = run_update(box)
    assert r["result"]["status"] == "rolled_back", r["out"]
    assert head(box) == box["a"]
    assert state(box, "current-sha") == box["a"]
    assert "rollback.sh" in r["out"] or "rolling back" in r["out"]
    # One failure is not a verdict: the next night tries B again…
    r2 = run_update(box)
    assert r2["result"]["status"] == "rolled_back", r2["out"]
    # …and after the second, B is refused with the box untouched.
    (box["stub"] / "calls").write_text("")
    r3 = run_update(box)
    assert r3["result"]["status"] == "skipped", r3["out"]
    assert "failed its post-update check" in r3["result"]["reason"]
    assert head(box) == box["a"]
    assert "compose up" not in calls(box)


def test_dashboard_down_before_and_after_does_not_blame_the_release(box: dict) -> None:
    images(box, box["a"], box["b"])
    (box["stub"] / "checkin_rc").write_text("1")   # no check-in works tonight
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert "healthcheck only" in r["result"]["reason"]
    assert "unreachable before the update" in r["result"]["reason"]
    assert head(box) == box["b"]
    assert state(box, "failed-shas") == ""


def test_failed_checkin_after_update_rolls_back(box: dict) -> None:
    images(box, box["a"], box["b"])
    # A checks in; B cannot: B cut the box off.
    (box["stub"] / "checkin_fail_on").write_text(box["b"])
    r = run_update(box)
    assert r["result"]["status"] == "rolled_back", r["out"]
    assert "check-in failed" in r["result"]["reason"]
    assert head(box) == box["a"]
    assert box["b"] in state(box, "failed-shas")   # A checks in, so B is to blame


def test_pin_on_a_commit_without_image_is_failed_not_skipped(box: dict) -> None:
    images(box, box["a"])
    box["envf"].write_text(f"NETMON_UPDATE_CHANNEL=stable\nNETMON_UPDATE_REF={box['b']}\n")
    r = run_update(box)
    assert r["result"]["status"] == "failed", r["out"]
    assert head(box) == box["a"]


def test_local_build_only_when_allowed(box: dict) -> None:
    images(box, box["a"])
    box["envf"].write_text("NETMON_UPDATE_CHANNEL=stable\nNETMON_ALLOW_LOCAL_BUILD=1\n")
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert "compose build" in calls(box)
    assert head(box) == box["b"]


def test_busy_lock_skips_without_overwriting_the_last_result(box: dict) -> None:
    (box["state"] / "last-update-result").write_text('{"status":"failed","reason":"earlier"}\n')
    images(box, box["a"], box["b"])
    r = run_update(box, STUB_FLOCK_BUSY="1")
    assert r["rc"] == 0
    assert r["result"] == {"status": "failed", "reason": "earlier"}
    assert head(box) == box["a"]


def test_manual_rollback_goes_to_the_anchor_and_reports_it(box: dict) -> None:
    images(box, box["a"], box["b"])
    assert run_update(box)["result"]["status"] == "ok"
    p = subprocess.run([box["bash"], str(box["root"] / "scripts" / "rollback.sh")],
                       cwd=box["root"], env=box["env"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert head(box) == box["a"]
    assert state(box, "current-sha") == box["a"]
    # Already there: exit 3, so a caller cannot read "nothing done" as success.
    p2 = subprocess.run([box["bash"], str(box["root"] / "scripts" / "rollback.sh"), "--to", box["a"]],
                        cwd=box["root"], env=box["env"], capture_output=True, text=True, timeout=120)
    assert p2.returncode == 3, p2.stdout + p2.stderr


def test_compose_names_the_image_the_gate_fetches() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    common = (REPO_ROOT / "lib" / "update-common.sh").read_text(encoding="utf-8")
    assert f"image: {IMAGE}:" in compose
    assert f'NETMON_COLLECTOR_IMAGE:-{IMAGE}' in common


def test_no_compose_up_can_build_implicitly() -> None:
    # `up` builds a missing image from `build:` on its own; every start in the
    # update paths must say --no-build.
    for rel in ("scripts/auto-update.sh", "scripts/rollback.sh", "scripts/weekly-deep-refresh.sh",
                "scripts/host-action.sh", "scripts/netmon-checkin.sh", "setup.sh", "install.sh",
                "lib/lifecycle.sh"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for line in text.splitlines():
            code = line.split("#", 1)[0]
            if " up -d" in code and ("compose" in code or "DC[@]" in code or code.strip().startswith(("dc ", "_dc "))):
                assert "--no-build" in code, f"{rel}: {line.strip()}"


def test_an_update_interrupted_after_the_reset_is_finished_or_rolled_back(box: dict) -> None:
    # The box died after `git reset` to B: HEAD is B, nothing verified, the marker
    # says where it came from. Main is still B, so this is a "no change" night.
    images(box, box["a"], box["b"])
    _git(box["root"], "checkout", "-q", "--detach", box["b"])
    (box["state"] / "update-in-flight").write_text(f"{box['a']} {box['b']}\n")
    (box["stub"] / "health").write_text(f"fail-on:{box['b']}")
    r = run_update(box)
    assert r["result"]["status"] == "rolled_back", r["out"]
    assert head(box) == box["a"]                                  # back to where it came from
    assert state(box, "current-sha") == box["a"]
    assert not (box["state"] / "update-in-flight").exists()


def test_an_interrupted_update_that_is_healthy_is_completed(box: dict) -> None:
    images(box, box["a"], box["b"])
    _git(box["root"], "checkout", "-q", "--detach", box["b"])
    (box["state"] / "update-in-flight").write_text(f"{box['a']} {box['b']}\n")
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert state(box, "current-sha") == box["b"]
    assert state(box, "last-known-good-sha") == box["a"]
    assert not (box["state"] / "update-in-flight").exists()


def test_a_no_change_night_does_not_fail_on_a_dashboard_blip(box: dict) -> None:
    images(box, box["a"], box["b"])
    assert run_update(box)["result"]["status"] == "ok"
    (box["stub"] / "checkin_rc").write_text("1")
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert "healthcheck only" in r["result"]["reason"]
    # A quiet night says so, rather than blaming a dashboard outage it never measured.
    assert "nothing new to install" in r["result"]["reason"], r["result"]["reason"]
    assert "unreachable" not in r["result"]["reason"]


def test_a_pushed_config_is_loaded_and_checked_in_again(box: dict) -> None:
    images(box, box["a"], box["b"])
    (box["stub"] / "checkin_rc").write_text("0,11,0")   # baseline, post-update (config!), final
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    c = calls(box)
    assert "compose up -d --no-build --force-recreate collector" in c, c
    assert "final check-in reached the dashboard" in r["out"]


def test_a_healthy_rollback_is_required_before_the_box_reports_it(box: dict) -> None:
    images(box, box["a"], box["b"])
    assert run_update(box)["result"]["status"] == "ok"            # on B, anchor A
    (box["stub"] / "health").write_text("fail")
    p = subprocess.run([box["bash"], str(box["root"] / "scripts" / "rollback.sh")],
                       cwd=box["root"], env=box["env"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 4, p.stdout + p.stderr
    assert state(box, "current-sha") == box["b"]                  # NOT moved to an unhealthy A


def test_the_env_tag_reader_survives_a_fresh_checkout(tmp_path: Path) -> None:
    # setup.sh runs under set -euo pipefail, and a new box has no .env.
    script = tmp_path / "t.sh"
    script.write_text(
        "set -euo pipefail\n"
        f". '{(REPO_ROOT / 'lib' / 'update-common.sh').as_posix()}'\n"
        f"cd '{tmp_path.as_posix()}'\n"
        'T="$(image_tag_from_env .)"; echo "tag=[${T:-stable}]"\n'
        "printf 'NETMON_IMAGE_TAG=abc\\r\\n' > .env\n"
        'T="$(image_tag_from_env .)"; echo "tag=[$T]"\n',
        newline="\n",
    )
    p = subprocess.run([_bash(), script.as_posix()], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert p.stdout.split() == ["tag=[stable]", "tag=[abc]"], p.stdout


def test_setup_and_install_use_the_safe_tag_reader() -> None:
    for rel in ("setup.sh", "install.sh", "lib/lifecycle.sh", "scripts/host-action.sh",
                "scripts/netmon-watchdog.sh", "scripts/weekly-deep-refresh.sh"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "grep -E '^NETMON_IMAGE_TAG='" not in text, rel


def test_a_rollback_onto_an_unhealthy_commit_reports_failed(box: dict) -> None:
    images(box, box["a"], box["b"])
    (box["stub"] / "health").write_text("fail")                  # nothing is healthy
    r = run_update(box)
    assert r["result"]["status"] == "failed", r["out"]
    assert "fails its health check too" in r["result"]["reason"], r["result"]
    assert state(box, "current-sha") == box["a"]                  # unchanged: A passed earlier, not now


def test_a_failed_final_checkin_after_a_config_push_rolls_back(box: dict) -> None:
    images(box, box["a"], box["b"])
    # baseline ok, post-update says "config pushed" (11), then B cannot check in.
    (box["stub"] / "checkin_rc").write_text("0,11,1,1,0")
    r = run_update(box)
    assert r["result"]["status"] == "rolled_back", r["out"]
    assert head(box) == box["a"]


def test_recovery_keeps_the_interrupted_runs_checkin_verdict(box: dict) -> None:
    images(box, box["a"], box["b"])
    _git(box["root"], "checkout", "-q", "--detach", box["b"])
    (box["state"] / "update-in-flight").write_text(f"{box['a']} {box['b']} 1\n")   # A checked in before
    (box["stub"] / "checkin_fail_on").write_text(box["b"])                          # B cannot
    r = run_update(box)
    assert r["result"]["status"] == "rolled_back", r["out"]
    assert head(box) == box["a"]


def test_recovery_finishes_the_interrupted_release_before_a_newer_target(box: dict) -> None:
    # A -> B was interrupted; main has moved on to C, which has no image yet.
    root = box["root"]
    _git(root, "checkout", "-q", "--detach", box["b"])
    (root / "release.txt").write_text("c\n")
    _git(root, "commit", "-q", "-am", "C")
    c = _git(root, "rev-parse", "HEAD")
    _git(root, "push", "-q", "origin", f"{c}:refs/heads/main")
    _git(root, "checkout", "-q", "--detach", box["b"])
    images(box, box["a"], box["b"])
    (box["state"] / "update-in-flight").write_text(f"{box['a']} {box['b']} 0\n")
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]               # B verified, not refused for C
    assert head(box) == box["b"]
    assert state(box, "current-sha") == box["b"]
    assert not (box["state"] / "update-in-flight").exists()


# --- REL-9: a pinned release's image is fetched by its digest -------------------

DIGEST_HEX = "d" * 64


def pin_with_digest(box: dict, sha: str, hex_: str = DIGEST_HEX, extra: str = "") -> None:
    box["envf"].write_text(
        f"NETMON_UPDATE_CHANNEL=stable\nNETMON_UPDATE_REF={box['b']}\n"
        f"NETMON_UPDATE_IMAGE_DIGEST={sha}@sha256:{hex_}\n{extra}"
    )


def test_a_digest_pin_pulls_exactly_that_digest_and_tags_it_as_the_commit(box: dict) -> None:
    images(box, box["a"], box["b"], DIGEST_HEX)
    pin_with_digest(box, box["b"])
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert head(box) == box["b"]
    c = calls(box)
    assert f"pull --quiet {IMAGE}@sha256:{DIGEST_HEX}" in c, c
    assert f"tag {IMAGE}@sha256:{DIGEST_HEX} {IMAGE}:{box['b']}" in c, c
    assert f"pull --quiet {IMAGE}:{box['b']}" not in c, c   # never the tag alone


def test_a_digest_the_registry_does_not_have_is_refused_even_though_the_tag_exists(box: dict) -> None:
    images(box, box["a"], box["b"])                  # :b exists, the pinned digest does not
    pin_with_digest(box, box["b"])
    r = run_update(box)
    assert r["result"]["status"] == "failed", r["out"]   # a pin's refusal is failed
    assert "no CI image published" in r["result"]["reason"]
    assert head(box) == box["a"]
    assert "compose up" not in calls(box)


def test_offline_an_image_already_here_with_the_pinned_digest_is_used(box: dict) -> None:
    images(box, box["a"])                            # registry unreachable for the digest
    (box["stub"] / "local_digests").write_text(DIGEST_HEX + "\n")
    pin_with_digest(box, box["b"])
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    assert f"tag {IMAGE}@sha256:{DIGEST_HEX} {IMAGE}:{box['b']}" in calls(box)


def test_a_digest_pinned_for_another_commit_is_ignored(box: dict) -> None:
    images(box, box["a"], box["b"])
    pin_with_digest(box, box["a"])                   # left over from an older pin
    r = run_update(box)
    assert r["result"]["status"] == "ok", r["out"]
    c = calls(box)
    assert f"pull --quiet {IMAGE}:{box['b']}" in c, c
    assert "@sha256:" not in c, c


def test_a_digest_pin_is_never_built_locally(box: dict) -> None:
    images(box, box["a"], box["b"])
    pin_with_digest(box, box["b"], extra="NETMON_ALLOW_LOCAL_BUILD=1\n")
    r = run_update(box)
    assert r["result"]["status"] == "failed", r["out"]
    assert "compose build" not in calls(box)
    assert head(box) == box["a"]


def test_the_fetch_records_mains_tip_for_the_dashboard(box: dict) -> None:
    images(box, box["a"])
    run_update(box)
    assert state(box, "main-tip") == box["b"]


def test_any_digest_pin_turns_local_builds_off_even_for_another_commit(box: dict) -> None:
    # Codex review: the build guard must not trust that the tag names the checkout.
    images(box, box["a"])
    pin_with_digest(box, "f" * 40, extra="NETMON_ALLOW_LOCAL_BUILD=1\n")
    box["envf"].write_text(box["envf"].read_text().replace(f"NETMON_UPDATE_REF={box['b']}\n", ""))
    r = run_update(box)
    assert "compose build" not in calls(box), r["out"]


def test_a_digest_pin_arriving_with_the_baseline_checkin_stops_a_local_build(box: dict) -> None:
    # Codex re-check: the gate chose a local build, then the baseline check-in applied a pin.
    images(box, box["a"])                                   # no CI image for B
    box["envf"].write_text("NETMON_UPDATE_CHANNEL=stable\nNETMON_ALLOW_LOCAL_BUILD=1\n")
    (box["stub"] / "checkin_writes").write_text(f"NETMON_UPDATE_IMAGE_DIGEST={'f' * 40}@sha256:{DIGEST_HEX}\n")
    r = run_update(box)
    assert "digest-pinned release arrived" in r["result"]["reason"], r["out"]
    assert "compose build" not in calls(box), r["out"]
    assert head(box) == box["a"]
