#!/usr/bin/env bash
# auto-update.sh — move the box to the release its update channel names, using
# only an image CI published for that commit, with rollback safety.
#
# Designed for nightly systemd timer execution. Safe to run by hand too.
# Logs to syslog via `logger` so journalctl picks it up; also echoes to stdout
# for interactive runs.
#
# Behavior:
#   0. Take the update lock shared with weekly-deep-refresh.sh and rollback.sh
#      (another one running: skip this run)
#   1. git fetch — bail clean if remote is unreachable
#   2. Resolve the target commit and immutable image for the configured channel
#   3. REL-8 gate, BEFORE anything changes: refuse a commit that already failed
#      its post-update check on this box, and pull CI's image for the commit
#      (ghcr.io/…/netmon-collector:<sha>). No image: stay where we are and say so.
#      A local build happens only when NETMON_ALLOW_LOCAL_BUILD=1 is set.
#   4. Pre-update snapshot: pg_dump current DB to /var/lib/netmon/db-snapshots/
#   5. Reset the checkout to the resolved target
#   6. docker compose up -d --no-build  (applies migrations on collector startup)
#   7. Post-update check: the blocking readiness command, then a real check-in
#      with the dashboard
#   8. Passed: the previous passing commit becomes the rollback anchor
#      (last-known-good-sha), and older collector images are pruned.
#      Failed: scripts/rollback.sh --to the last commit that passed, and the
#      commit is remembered as failed on this box.
#
# Exit codes:
#   0 — successful reconciliation/update, a refusal reported as skipped, or a
#       successful auto-rollback
#   1 — recoverable failure (network, git, docker, healthcheck) — try again next run
#   2 — non-recoverable (working tree dirty, fast-forward not possible)

set -euo pipefail

# SEC-16: a box its dashboard decommissioned (deleted or refused) does nothing until
# it is reinstalled; install.sh / setup.sh clear the marker.
if [ -e "${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned" ]; then
    echo "netmon: this sensor was decommissioned by its dashboard; nothing to do (reinstall to bring it back)"
    exit 0
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"
# shellcheck source=../lib/update-common.sh
. "$REPO_DIR/lib/update-common.sh"
# --lock-held: this run was re-executed by an instance that holds the update lock
# (selfheal_reclone), on the same fd 6. Only ever passed by this script itself.
[[ "${1:-}" == "--lock-held" ]] && UPDATE_LOCK_HELD=1

# State files (lib/update-common.sh): current-sha (the commit that last PASSED its
# post-update check, reported at check-in), last-known-good-sha (the rollback
# anchor), failed-shas, image-source.
ENV_FILE="$NETMON_ENV_FILE"
HEALTHCHECK_WAIT_SECONDS="${NETMON_HEALTHCHECK_WAIT:-120}"

# The account netmon-update.service actually runs as. EVERY ownership decision
# in this script must target this user, never `id -un`: the documented manual
# force update (`sudo bash scripts/auto-update.sh`) makes `id -un` return root,
# and the self-heal below used to chown the whole checkout to root:root while
# the unit stays User=<service account> - manufacturing the exact "dubious
# ownership" freeze it exists to prevent (hit on the verification sensor, 2026-09-04).
# Resolution order: the installed unit (authoritative) -> the sudo invoker ->
# the repo's current owner -> ourselves.
UPDATE_UNIT="/etc/systemd/system/netmon-update.service"
valid_user() { [[ -n "${1:-}" ]] && id -u "$1" >/dev/null 2>&1; }
netmon_service_user() {
    local u=""
    if [[ -r "$UPDATE_UNIT" ]]; then
        u="$(sed -n 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*//p' "$UPDATE_UNIT" | tail -1)"
        u="${u%%[[:space:]]*}"            # drop trailing CR/whitespace
        u="${u#\"}"; u="${u%\"}"          # drop optional quoting
    fi
    # Validate EVERY candidate, not just the last one. A non-empty but invalid
    # value (the service account was renamed, a typo, a unit left behind for a
    # deleted user) used to satisfy a bare -n test, skip the remaining
    # candidates and land on `id -un` - which under sudo is root, reproducing
    # the exact bug this function exists to prevent.
    valid_user "$u" || u="${SUDO_USER:-}"
    valid_user "$u" || u="$(stat -c %U "$REPO_DIR" 2>/dev/null || true)"
    valid_user "$u" || u="$(id -un)"
    printf '%s' "$u"
}
SERVICE_USER="$(netmon_service_user)"
SERVICE_GROUP="$(id -gn "$SERVICE_USER" 2>/dev/null || printf '%s' "$SERVICE_USER")"
# systemd accepts a numeric User=, so "is the service account root?" has to be
# asked of the uid: `User=0` is root but is not the string "root", and every
# guard below turns on that question. -gt 0 also rejects an unresolvable -1.
SERVICE_UID="$(id -u "$SERVICE_USER" 2>/dev/null || echo -1)"

# Run a privileged command: directly when already root, else via the
# passwordless sudo that install-auto-update.sh's sudoers drop-in provides.
priv() {
    if [[ "$(id -u)" -eq 0 ]]; then "$@"; else sudo -n "$@"; fi
}

# Update observability: the update runs host-side and async, so its outcome never
# reached the dashboard (fire-and-forget) and its log only went to syslog (no SSH
# = no way to read it). Fix both:
#   - RESULT_FILE: a one-line JSON outcome the next check-in reports back, so the
#     dashboard shows "last update: failed (dubious ownership)" instead of nothing.
#   - UPDATE_LOG: a copy of this run's log under /var/log/netmon (a host<->container
#     bind mount) so `collect-logs` can retrieve it without SSH.
# Both live on bind mounts the collector container can read.
RESULT_FILE="$NETMON_STATE_DIR/last-update-result"
UPDATE_LOG="${NETMON_UPDATE_LOG:-/var/log/netmon/auto-update.log}"

# Record the terminal outcome for the dashboard. Driven by an EXIT trap so EVERY
# exit path (including an unexpected set -e abort) reports something — the trap
# writes whatever RESULT_STATUS/RESULT_REASON were last set to. LOCAL/NEW_HEAD may
# be unset at early exits (set -u), hence the :- defaults.
RESULT_STATUS="failed"
RESULT_REASON="update did not complete"
# Set when this run never started (another update/refresh/rollback held the
# lock): that run reports its own outcome, and ours must not overwrite it.
SKIP_RESULT=0
record_result() {
    [[ "$SKIP_RESULT" -eq 1 ]] && return 0
    local at; at="$(date -Iseconds 2>/dev/null || echo unknown)"
    local from="${LOCAL:-}" to="${NEW_HEAD:-${LOCAL:-}}" chan="${UPDATE_CHANNEL:-stable}"
    # REL-8: which kind of image the box runs after this run (ci | local-build).
    local img; img="$(state_read "$IMAGE_SOURCE_FILE")"
    local json
    json="{\"status\":\"${RESULT_STATUS}\",\"reason\":\"${RESULT_REASON}\",\"from\":\"${from:0:12}\",\"to\":\"${to:0:12}\",\"channel\":\"${chan:-stable}\",\"image\":\"${img}\",\"at\":\"${at}\"}"
    { printf '%s\n' "$json" >"$RESULT_FILE"; } 2>/dev/null \
        || { printf '%s\n' "$json" | sudo -n tee "$RESULT_FILE" >/dev/null 2>&1; } \
        || true
}
# Guard for every recursive chown below. REPO_DIR is derived from $0, so a run
# launched by an unexpected path can resolve it to / or /etc - and `chown -R`
# there, as root, would be far more destructive than anything it is meant to
# repair. selfheal_reclone already refuses to operate on such a path for the
# same reason; a real checkout always has a .git entry.
repo_dir_is_sane() {
    [[ -n "${REPO_DIR:-}" && -e "$REPO_DIR/.git" ]] || return 1
    case "$REPO_DIR" in
        /|/etc|/etc/netmon|/var|/var/lib|/var/lib/netmon|/usr|/home|/root|"${HOME:-}") return 1 ;;
    esac
    return 0
}

# A root-run update writes as root throughout: git creates new objects, replaces
# .git/index via lock+rename, and `reset --hard` re-creates every changed
# working-tree file - all owned by root:root, even once the top-level chown
# below targets the right user. Left alone the checkout drifts out of the
# service user's hands one manual run at a time, which is how the freeze starts.
# Put it back on the way out, on every exit path.
restore_repo_ownership() {
    [[ "$(id -u)" -eq 0 ]] || return 0
    [[ -n "${SERVICE_USER:-}" && "${SERVICE_UID:-0}" -gt 0 ]] || return 0
    repo_dir_is_sane || return 0
    chown -R "$SERVICE_USER:$SERVICE_GROUP" "$REPO_DIR" 2>/dev/null || true
    # Same trap for the retrievable log: a root run that creates it first leaves
    # it root-owned, and every later unprivileged run silently fails to append
    # (that write is best-effort), so `collect-logs` quietly goes stale.
    if [[ -e "$UPDATE_LOG" ]]; then
        chown "$SERVICE_USER:$SERVICE_GROUP" "$UPDATE_LOG" 2>/dev/null || true
    fi
    return 0
}

# Both run on EVERY exit path; ownership first, so even a box left mid-failure
# is handed back to the service user.
on_exit() { restore_repo_ownership; record_result; }
trap on_exit EXIT

# SEC-16: a check-in this run made says the dashboard DECOMMISSIONED the box (the
# check-in wrote the marker, exit 13). No rollback (an older release would not know
# how to stop) and no more work: end the run here, releasing the locks, and the
# check-in timer stops and wipes the box.
abandon_decommissioned() {
    log "  ${1:-post-update} check-in: this sensor was DECOMMISSIONED by its dashboard; abandoning the update"
    RESULT_STATUS="failed"; RESULT_REASON="decommissioned by the dashboard; update abandoned"
    exit 0
}

# Keep the retrievable log from growing without bound (best-effort).
if [[ -f "$UPDATE_LOG" ]]; then
    log_lines="$(wc -l <"$UPDATE_LOG" 2>/dev/null || echo 0)"
    if [[ "${log_lines:-0}" -gt 1000 ]]; then
        { tail -n 500 "$UPDATE_LOG" >"${UPDATE_LOG}.tmp" && mv "${UPDATE_LOG}.tmp" "$UPDATE_LOG"; } 2>/dev/null || true
    fi
fi

# Read a NETMON_* key from the env file (root-owned 0600). Empty if absent.
read_env() {
    # Read directly when we can; sudo only when we must. Either way a failure
    # yields "" — so callers that must not mistake "unreadable" for "unset"
    # (the update channel) check channel_env_known first.
    if [[ -r "$ENV_FILE" ]]; then
        grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' || true
    else
        sudo -n grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' || true
    fi
}
# Persist the live commit SHA so the dashboard can show exactly which release a
# box is on (release-channel rollout view). Best-effort.
record_current_sha() {
    sudo -n install -d -m 755 "$NETMON_STATE_DIR" 2>/dev/null || true
    state_write "$CURRENT_SHA_STATE" "$(git rev-parse HEAD 2>/dev/null)" || true
}

# REL-3: persist the image tag compose should run, in the repo-root .env that
# `docker compose` auto-reads — so EVERY compose invocation (auto-update, the
# netmon CLI, rollback) selects the same image. .env is gitignored, so git
# reset --hard never clobbers it. Preserves any other keys already in .env.
ENV_DOTFILE="$REPO_DIR/.env"
write_image_tag_env() {
    local tag="$1"
    if [[ -f "$ENV_DOTFILE" ]] && grep -q '^NETMON_IMAGE_TAG=' "$ENV_DOTFILE"; then
        sed -i "s|^NETMON_IMAGE_TAG=.*|NETMON_IMAGE_TAG=${tag}|" "$ENV_DOTFILE"
    else
        echo "NETMON_IMAGE_TAG=${tag}" >> "$ENV_DOTFILE"
    fi
}

LOG_TAG="netmon-update"
log() {
    local msg="$*"
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" "$msg"
    fi
    local line; line="[$(date -Iseconds)] $msg"
    printf '%s\n' "$line"
    # Mirror to the bind-mounted log so `collect-logs` can retrieve it (best-effort).
    { printf '%s\n' "$line" >>"$UPDATE_LOG"; } 2>/dev/null || true
}

# REL-8: one update, weekly refresh or rollback at a time. Taken before any
# self-heal below, which already rewrites ownership and the checkout. A busy lock
# means the other run is doing this job: skip quietly and leave its result alone.
# A lock that cannot be opened at all is reported, and the run does not proceed:
# unlocked, it could reset git under a running rollback.
lock_rc=0
update_lock_take 0 || lock_rc=$?
if [[ "$lock_rc" -eq 1 ]]; then
    log "another update, weekly refresh or rollback is running; skipping this run"
    SKIP_RESULT=1
    exit 0
elif [[ "$lock_rc" -ne 0 ]]; then
    log "FATAL: cannot open the update lock $UPDATE_LOCK_FILE; not updating this run"
    RESULT_STATUS="failed"; RESULT_REASON="cannot open the update lock ${UPDATE_LOCK_FILE}; not updating"
    exit 1
fi

# Source paths.sh so we can run ensure_paths after the git pull lands new
# code. Migrating from the old in-repo layout to /etc/netmon + /var/lib/netmon
# happens on the next call. Older clones won't have lib/, so guard the source.
ensure_paths_if_available() {
    if [[ -f "$REPO_DIR/lib/common.sh" ]] && [[ -f "$REPO_DIR/lib/paths.sh" ]]; then
        # shellcheck source=/dev/null
        . "$REPO_DIR/lib/common.sh"
        # shellcheck source=/dev/null
        . "$REPO_DIR/lib/paths.sh"
        ensure_paths
    fi
}

# REL-2: a repo owned by a different user than the one netmon-update.service
# runs as makes EVERY git command fail with "fatal: detected dubious ownership".
# That used to surface as the misleading "git fetch failed (network down?)" and
# silently froze the box dozens of commits behind.
#
# The invariant is "the checkout belongs to $SERVICE_USER", NOT "the checkout
# belongs to whoever is running me". Those diverge exactly when an operator runs
# the documented manual force update, `sudo bash scripts/auto-update.sh`: this
# used to chown the whole tree to root:root, which satisfied the root process it
# was running under while handing the next nightly run (User=<service account>)
# the very freeze this function exists to prevent. The verification sensor hit it 2026-09-04.
ensure_repo_ownership() {
    local repo_uid want_uid owner
    repo_uid="$(stat -c %u "$REPO_DIR/.git" 2>/dev/null || stat -c %u "$REPO_DIR" 2>/dev/null || echo -1)"
    want_uid="$SERVICE_UID"
    [[ "$repo_uid" == "$want_uid" ]] && return 0
    # Never hand a user-owned checkout to root. Resolution can only land on root
    # if the unit really says so or every candidate failed, and in both cases
    # chowning a real account's tree to root is the failure mode this function
    # exists to prevent, not a repair. Root can already write anywhere, and
    # ensure_git_trusts_repo below makes git accept the tree, so leaving it
    # alone costs nothing.
    if [[ "${SERVICE_UID:-0}" -eq 0 && "$repo_uid" != "0" ]]; then
        log "WARN: resolved service user is 'root' but $REPO_DIR belongs to uid $repo_uid - leaving ownership alone. If this box really should run as root, that is what $UPDATE_UNIT says; otherwise fix User= there."
        return 0
    fi
    if ! repo_dir_is_sane; then
        log "WARN: refusing to touch ownership of '$REPO_DIR' - it does not look like the NetMon checkout (no .git, or a system directory)"
        return 0
    fi
    owner="$(stat -c %U "$REPO_DIR" 2>/dev/null || echo '?')"
    log "repo $REPO_DIR is owned by '$owner' (uid $repo_uid) but netmon-update.service runs as '$SERVICE_USER' (uid $want_uid); git would refuse with 'dubious ownership'. Self-healing."
    if priv chown -R "$SERVICE_USER:$SERVICE_GROUP" "$REPO_DIR" 2>/dev/null; then
        log "self-healed: chowned $REPO_DIR to $SERVICE_USER:$SERVICE_GROUP (root-clone bug; see lesson_autoupdate_root_clone)"
    else
        log "WARN: could not chown $REPO_DIR (no passwordless sudo). Trusting the path for this process so fetch/status work, but 'git pull' may still fail on write until an admin runs:  sudo chown -R $SERVICE_USER:$SERVICE_GROUP $REPO_DIR"
    fi
    return 0
}
ensure_repo_ownership

# git refuses to touch a repo owned by anyone but the caller. Under `sudo` it
# makes an exception for the invoking user (it matches $SUDO_UID), which is why
# the manual force update still works with the tree owned by $SERVICE_USER - but
# a root cron or `su -` has no SUDO_UID and WOULD be refused, driving the fetch
# failure below into selfheal_reclone for no reason.
#
# Prefer trusting the path for THIS PROCESS only, so we leave no entry behind in
# whichever ~/.gitconfig root happened to be pointed at. That form is only
# honoured from git 2.38 ("protected configuration"); older builds - Ubuntu
# 22.04 ships 2.34 - ignore it silently. So PROBE rather than match on a version
# string, and fall back to the durable global entry, deduped: the unconditional
# `git config --global --add` this replaces has already stacked five copies of
# the same path in the service user's ~/.gitconfig on the verification sensor.
ensure_git_trusts_repo() {
    local repo_uid
    repo_uid="$(stat -c %u "$REPO_DIR/.git" 2>/dev/null || stat -c %u "$REPO_DIR" 2>/dev/null || echo -1)"
    [[ "$repo_uid" == "$(id -u)" ]] && return 0
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="safe.directory" GIT_CONFIG_VALUE_0="$REPO_DIR"
    git -C "$REPO_DIR" rev-parse --git-dir >/dev/null 2>&1 && return 0
    if ! git config --global --get-all safe.directory 2>/dev/null | grep -qxF "$REPO_DIR"; then
        git config --global --add safe.directory "$REPO_DIR" 2>/dev/null || true
        log "git: this build ignores safe.directory from the environment (pre-2.38); added a global entry for $REPO_DIR instead"
    fi
    return 0
}
ensure_git_trusts_repo

# The companion self-heal for /etc/netmon/netmon.env: the collector container
# runs as root with /etc/netmon bind-mounted, and (before the collector-side
# ownership fix in checkin.py) any dashboard config push rewrote netmon.env as
# root:root 0600. docker compose reads that env_file while building its project
# model, so EVERY unprivileged compose command then failed with "permission
# denied" — the nightly update failed, the pre-update DB snapshot silently
# skipped, and the rollback path (also compose) failed the same way, leaving
# the box down until a human logged in (the verification sensor lost ~1.3 days to this).
# Heal it up front, before anything reads the env or touches compose, exactly
# like the repo-ownership self-heal above. chown never touches the 0600 mode.
ensure_env_readable() {
    [[ -e "$ENV_FILE" ]] || return 0    # pre-setup box: nothing to heal
    # A privileged run can read this file no matter who owns it, so the check
    # below returns "fine" while the unprivileged nightly still cannot read it:
    # a manual `sudo` validation reporting green on a box that is still broken.
    # Say so rather than heal it - this is the file whose ownership caused a P0,
    # so a root run warns and deliberately leaves ownership alone.
    local env_owner
    env_owner="$(stat -c %U "$ENV_FILE" 2>/dev/null || echo '?')"
    if [[ "$(id -u)" -eq 0 && "$env_owner" != "$SERVICE_USER" && "$env_owner" != '?' ]]; then
        log "WARN: $ENV_FILE is owned by '$env_owner', not the service user '$SERVICE_USER'. THIS run can read it only because it is privileged; netmon-update.service and netmon-checkin.service cannot, and their docker compose calls will fail with 'permission denied'. Fix with:  sudo chown $SERVICE_USER:$SERVICE_GROUP $ENV_FILE"
    fi
    [[ -r "$ENV_FILE" ]] && return 0    # already readable: silent no-op
    local me grp owner
    me="$(id -un)"; grp="$(id -gn)"; owner="$(stat -c %U "$ENV_FILE" 2>/dev/null || echo '?')"
    log "env file $ENV_FILE is owned by '$owner' and unreadable by '$me' — every docker compose command (update AND rollback) would fail with 'permission denied'. Self-healing."
    if sudo -n chown "$me:$grp" "$ENV_FILE" 2>/dev/null; then
        log "self-healed: chowned $ENV_FILE back to $me:$grp (root-owned env drift from a root-run config apply; mode stays 0600)"
    else
        log "WARN: could not chown $ENV_FILE (no passwordless sudo). docker compose will keep failing with 'permission denied' until an admin runs:  sudo chown $me:$grp $ENV_FILE"
    fi
}
ensure_env_readable

# REL-3/REL-2 last-resort self-heal: if git is wedged by ownership and we couldn't
# chown (a locked-down box with no passwordless sudo — exactly what stranded a
# field box on old code), re-clone the repo FRESH to a dir we own and swap it in.
# SAFE: all config/state lives OUTSIDE the repo (/etc/netmon, /var/lib/netmon), so
# the repo is pure code — re-cloning loses nothing. CONSERVATIVE: only the
# dubious-ownership fetch failure below calls this; the broken repo is moved aside
# (never deleted) and restored if the swap fails; a marker prevents loops. On
# success it re-execs the fresh script (forcing an image refresh) and never returns.
selfheal_reclone() {
    [[ -n "${NETMON_RECLONED:-}" ]] && { log "self-heal: already re-cloned this run; not looping"; return 1; }
    # Never operate on a data/system dir, even if REPO_DIR is somehow misset.
    case "$REPO_DIR" in
        /|/etc|/etc/netmon|/var|/var/lib|/var/lib/netmon|"$HOME")
            log "self-heal: refusing to re-clone suspicious REPO_DIR=$REPO_DIR"; return 1 ;;
    esac
    git config --global --add safe.directory "$REPO_DIR" 2>/dev/null || true
    local url; url="$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null || true)"
    [[ -z "$url" ]] && { log "self-heal: cannot read origin URL; not re-cloning"; return 1; }
    local parent; parent="$(dirname "$REPO_DIR")"
    # The re-clone must not move the box: a fresh clone sits on main's tip, which
    # may be a commit with no CI image, or newer than a hold or a pin. Come back
    # to the commit the box runs; the re-executed run then decides as usual.
    local was_on; was_on="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || true)"
    [[ -w "$parent" ]] || { log "self-heal: parent dir $parent not writable; can't re-clone (needs an admin chown)"; return 1; }

    local fresh="${REPO_DIR}.fresh.$$"
    rm -rf "$fresh" 2>/dev/null || true
    log "self-heal: re-cloning $url -> fresh tree for $SERVICE_USER"
    if ! git clone --quiet "$url" "$fresh"; then
        log "self-heal: fresh clone failed (registry/network?); leaving existing repo untouched"
        rm -rf "$fresh" 2>/dev/null || true
        return 1
    fi
    if is_full_sha "$was_on" && ! git -C "$fresh" -c advice.detachedHead=false checkout --quiet --detach "$was_on" 2>/dev/null; then
        log "self-heal: the fresh clone does not have ${was_on:0:8}, the commit this box runs; discarding it"
        rm -rf "$fresh" 2>/dev/null || true
        return 1
    fi
    if [[ ! -f "$fresh/docker-compose.yml" || ! -x "$fresh/scripts/auto-update.sh" ]]; then
        log "self-heal: fresh clone failed validation; discarding"
        rm -rf "$fresh" 2>/dev/null || true
        return 1
    fi
    # Preserve the gitignored repo-root .env (image-tag selection) if present.
    if [[ -f "$REPO_DIR/.env" ]]; then cp -p "$REPO_DIR/.env" "$fresh/.env" 2>/dev/null || true; fi
    # The clone inherits the ownership of whoever is running us; a root-run
    # re-clone left root-owned would swap one dubious-ownership freeze for
    # another. The exec below skips the EXIT trap, so settle it here.
    if [[ "$(id -u)" -eq 0 && "${SERVICE_UID:-0}" -gt 0 ]]; then
        chown -R "$SERVICE_USER:$SERVICE_GROUP" "$fresh" 2>/dev/null || true
    fi

    local aside="${REPO_DIR}.broken.$(date +%s 2>/dev/null || echo old)"
    if ! mv "$REPO_DIR" "$aside" 2>/dev/null; then
        log "self-heal: could not move old repo aside; aborting (repo untouched)"
        rm -rf "$fresh" 2>/dev/null || true
        return 1
    fi
    if ! mv "$fresh" "$REPO_DIR" 2>/dev/null; then
        log "self-heal: CRITICAL: could not move fresh repo into place; restoring original"
        mv "$aside" "$REPO_DIR" 2>/dev/null || true
        rm -rf "$fresh" 2>/dev/null || true
        return 1
    fi
    log "self-heal: re-clone complete (old repo saved at $aside); re-executing auto-update with fresh code"
    export NETMON_RECLONED=1
    exec "$REPO_DIR/scripts/auto-update.sh" --lock-held
}

# A dirty working tree used to be an unconditional refusal ("we'd lose local
# changes"). On a sensor APPLIANCE that default is wrong and strands the box on
# old code forever: there are no legitimate local edits (all config lives in
# /etc/netmon + /var/lib/netmon — the checkout is pure code), yet a repo cloned
# by a different user than the one running this script leaves permanent exec-bit
# / filemode drift that git reports as modified. That "dirt" is never real, but
# the guard refused every nightly run (District A elem-mdf + datacenter sat 16h+
# stuck on 2026-07-29, "No version reported"). Self-heal instead of refusing —
# this is exactly what docs/help/recover-stuck-sensor tells an admin to do by
# hand, done automatically:
#   1. stop counting exec-bit/filemode drift as a change (core.fileMode false)
#   2. if the tree is STILL dirty, hard-reset to HEAD — safe here: pure code,
#      nothing to preserve. `git reset --hard` also re-normalizes file modes.
# Only a tree that survives BOTH steps (e.g. reset failed on a read-only repo)
# still blocks, so a genuinely unwritable repo is surfaced, not silently ignored.
git config core.fileMode false 2>/dev/null || true
if [[ -n "$(git status --porcelain)" ]]; then
    log "working tree dirty after normalizing filemode; restoring to HEAD (appliance checkout is pure code — see docs/help/recover-stuck-sensor)"
    git reset --hard 2>/dev/null || true
    # `reset --hard` does NOT remove UNTRACKED files, so one stray file (nohup.out,
    # a .orig from a failed merge, an operator's scratch copy) would leave the tree
    # permanently dirty and re-wedge the box exactly the way the District A exec-bit
    # did. -d also clears untracked directories.
    # Deliberately NOT -x: gitignored state must survive — above all the repo-root
    # .env that pins NETMON_IMAGE_TAG, which every later compose call reads.
    git clean -fd 2>/dev/null || true
fi
if [[ -n "$(git status --porcelain)" ]]; then
    log "FATAL: working tree still dirty after self-heal (fileMode + reset + clean); refusing to auto-update"
    log "Resolve manually:  cd $REPO_DIR && git status"
    RESULT_STATUS="failed"; RESULT_REASON="working tree still dirty after self-heal (fileMode+reset+clean); refusing to auto-update"
    exit 2
fi

# 1. Fetch latest refs. Distinguish a genuine network failure from a lingering
# ownership problem (REL-2) so the journal says something actionable.
# --no-tags, and the full ref name below: a tag is fetched along with main unless
# told otherwise, and git resolves the short name "origin/main" to a TAG of that name
# before the branch. Tags are not protected the way main is, so one named origin/main
# pointing at an old commit would have steered every unpinned box back to it
# (security review 2026-12-21). The fetch names both sides in full for the same
# reason (a TAG named "main" would otherwise be what "origin main" fetches, and the
# branch ref would silently stop moving), and so it does not depend on how the
# clone's fetch mapping happens to be configured.
MAIN_REF="refs/remotes/origin/main"
if ! fetch_err="$(git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main' 2>&1)"; then
    if printf '%s' "$fetch_err" | grep -qi "dubious ownership"; then
        log "git fetch failed: dubious repo ownership persists after self-heal. Run:  sudo chown -R $SERVICE_USER:$SERVICE_GROUP $REPO_DIR"
        # Last-resort: re-clone fresh + re-exec. exec's away on success; returns
        # here only if it couldn't (then we record a clear, actionable failure).
        selfheal_reclone || true
        RESULT_STATUS="failed"; RESULT_REASON="git fetch failed: dubious repo ownership; auto re-clone unavailable (needs an admin: sudo chown -R the repo to the service user)"
    else
        log "git fetch failed (network down?); will retry next run"
        RESULT_STATUS="failed"; RESULT_REASON="git fetch failed (registry/network unreachable)"
    fi
    exit 1
fi
# REL-9: tell the dashboard where main is (reported at check-in as mainTip), so it
# can choose the canary's next release without asking GitHub itself.
state_write "$MAIN_TIP_FILE" "$(git rev-parse --verify --quiet "$MAIN_REF^{commit}" 2>/dev/null || true)" || true

LOCAL=$(git rev-parse HEAD)

# 1b. Release channel: resolve the TARGET this box should converge to. Default
# (unset/unknown channel) == 'stable' with no pin == track origin/main, i.e. the
# historical behavior — so shipping this is a no-op until channels are set from
# the dashboard. 'canary' tracks origin/main (latest); 'hold' pauses updates;
# 'stable' with a pin (NETMON_UPDATE_REF) converges to that exact commit.
#
# A hold or a pin is a statement that this box must NOT follow main, so neither
# may degrade into following it:
#   - the values are normalized first (case, stray whitespace/CR/quotes from a
#     hand edit), so "Hold" or "hold " still holds;
#   - a pin that does not resolve to a commit STOPS the run where it is and
#     reports why. It used to log a WARN and track origin/main — the opposite of
#     what a pin asks for, visible only in the journal;
#   - an unrecognized channel is treated as stable, so it still honours a pin;
#   - a pin must be a commit ON main, not merely one this checkout happens to
#     hold;
#   - if the env file is there but cannot be read, the channel is UNKNOWN and the
#     run stops. read_env turns every error into an empty value, and an empty
#     channel means "follow main" — so without this an unreadable file would
#     read as "no hold, no pin".
channel_env_known() {
    [[ -r "$ENV_FILE" ]] && return 0                       # read_env reads it directly
    sudo -n cat "$ENV_FILE" >/dev/null 2>&1 && return 0    # read_env's sudo read works
    # Not readable either way: fine only if it is verifiably ABSENT (a box not
    # set up yet), never merely invisible.
    sudo -n test ! -e "$ENV_FILE" 2>/dev/null && return 0
    local dir; dir="$(dirname "$ENV_FILE")"
    [[ ! -e "$ENV_FILE" ]] && { [[ ! -e "$dir" ]] || [[ -x "$dir" ]]; }
}
if ! channel_env_known; then
    log "FATAL: cannot read $ENV_FILE to learn the update channel (no passwordless sudo?); staying on ${LOCAL:0:8}"
    RESULT_STATUS="failed"; RESULT_REASON="cannot read the env file to learn the update channel; staying on ${LOCAL:0:8}"
    exit 1
fi
UPDATE_CHANNEL="$(read_env NETMON_UPDATE_CHANNEL | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
UPDATE_REF="$(read_env NETMON_UPDATE_REF | tr -d "[:space:]'")"
case "$UPDATE_CHANNEL" in
    hold)
        log "update channel=hold; skipping auto-update"
        RESULT_STATUS="skipped"; RESULT_REASON="update channel=hold (updates paused)"
        exit 0
        ;;
    canary)
        REMOTE=$(git rev-parse --verify "$MAIN_REF^{commit}")
        IMAGE_TAG="$REMOTE"
        log "update channel=canary -> origin/main ${REMOTE:0:8} (immutable image :${REMOTE:0:8})"
        ;;
    *)
        case "$UPDATE_CHANNEL" in
            stable|"") ;;
            *) log "WARN: unknown update channel '${UPDATE_CHANNEL}'; treating it as stable" ;;
        esac
        if [[ -z "$UPDATE_REF" ]]; then
            REMOTE=$(git rev-parse --verify "$MAIN_REF^{commit}")
            IMAGE_TAG="$REMOTE"
            log "update channel=stable -> origin/main ${REMOTE:0:8} (immutable image :${REMOTE:0:8})"
        elif REMOTE=$(git rev-parse --verify --quiet "${UPDATE_REF}^{commit}" 2>/dev/null) \
                && [[ "$REMOTE" =~ ^[0-9a-f]{40,64}$ ]] \
                && git merge-base --is-ancestor "$REMOTE" "$MAIN_REF" 2>/dev/null; then
            # Pinned to an exact commit -> the immutable per-commit image tag.
            IMAGE_TAG="$REMOTE"
            log "update channel=stable; pinned -> ${REMOTE:0:8} (image :${REMOTE:0:8})"
        else
            # The ref is operator-supplied text headed for a JSON string and the
            # journal: keep only characters a ref can legitimately contain.
            SAFE_REF="${UPDATE_REF//[^A-Za-z0-9._\/~^-]/?}"
            SAFE_REF="${SAFE_REF:0:64}"
            log "FATAL: pinned ref '${SAFE_REF}' is not a commit on origin/main (after fetching it); staying on ${LOCAL:0:8}"
            log "       Fix NETMON_UPDATE_REF (a commit on main) or clear it. This box will NOT follow main while the pin is set."
            RESULT_STATUS="failed"; RESULT_REASON="pinned ref '${SAFE_REF}' not found on origin/main; staying on ${LOCAL:0:8} (fix or clear the pinned release)"
            exit 1
        fi
        ;;
esac

# REL-8: how a refusal is reported (used by the gate in step 3).
PINNED=0
[[ "${UPDATE_CHANNEL:-}" != "canary" && -n "${UPDATE_REF:-}" ]] && PINNED=1
REFUSE_ESCALATE_DAYS="${NETMON_REFUSE_ESCALATE_DAYS:-3}"
refuse() {   # refuse <reason>: stay on LOCAL and report
    NEW_HEAD="$LOCAL"
    local since days
    since="$(refused_since)"
    days=$(( ($(date +%s) - since) / 86400 ))
    if [[ "$PINNED" -eq 1 ]]; then
        RESULT_STATUS="failed"
    elif (( days >= REFUSE_ESCALATE_DAYS )); then
        # Amber for a night is "not ready yet"; amber for days is a stuck box.
        RESULT_STATUS="failed"
    else
        RESULT_STATUS="skipped"
    fi
    RESULT_REASON="$1; staying on ${LOCAL:0:8}"
    (( days >= 1 )) && RESULT_REASON+=" (refusing for ${days} day(s))"
    log "REFUSED: $RESULT_REASON"
    exit 0
}
# Reconcile image and container state even when Git is already current. This is
# what lets the next timer run recover after a prior pull/build/recreate failure.
TARGET_CHANGED=1
if [[ "$LOCAL" == "$REMOTE" ]]; then
    TARGET_CHANGED=0
    log "source is current at ${LOCAL:0:8}; reconciling image and container state"
else
    log "update available: ${LOCAL:0:8} -> ${REMOTE:0:8} (channel=${UPDATE_CHANNEL:-stable})"
fi

# 2. Inspect what changed.
CHANGED=$(git diff --name-only "$LOCAL" "$REMOTE")
log "files changed:"
echo "$CHANGED" | while read -r f; do log "  $f"; done

# Code changes ship IN the CI image, so nothing here decides whether to build from
# the diff. The container is recreated by `up -d` when the image changes.

NEEDS_RECREATE=0
if echo "$CHANGED" | grep -qE '^docker-compose\.yml$'; then
    NEEDS_RECREATE=1
fi

# A real check-in with the dashboard, the box's only line home. Run the way the
# check-in timer runs it (inside its lock), but here, so the result is ours to
# read: 0 = the dashboard answered. 10/11/12 also mean it answered, with work; 10
# and 12 carry a pushed config the collector has already acknowledged, so it is
# recreated here exactly as netmon-checkin.sh would, or it would run the old
# settings while reporting the new version (R4-4). A queued host action (12) stays
# queued for the next timer check-in; an update request (11) is this run. Nothing
# here drains host actions or starts an update: netmon-checkin.sh would do both.
CHECKIN_TRIES="${NETMON_POSTUPDATE_CHECKIN_TRIES:-3}"
CHECKIN_RETRY_SECONDS="${NETMON_POSTUPDATE_CHECKIN_RETRY:-60}"
#   0  the dashboard answered
#   3  it answered with a pushed config, and the collector was recreated to load
#      it: run the health check again before trusting the release
#   1  no answer after CHECKIN_TRIES tries
# Runs under the check-in lock this script holds (3a'), so it takes none itself.
post_update_checkin() {
    local what="${1:-post-update}" i rc
    for (( i = 1; i <= CHECKIN_TRIES; i++ )); do
        rc=0
        local out
        out="$(timeout 600 docker compose exec -T collector python -m collector checkin 2>&1 6>&- 8>&-)" || rc=$?
        case "$rc" in
            0) log "  $what check-in reached the dashboard"; return 0 ;;
            13) abandon_decommissioned "$what" ;;
            10|11|12)
                # All three imply a config apply the collector has already
                # acknowledged (checkin.py), so it is recreated to load it.
                log "  $what check-in reached the dashboard (rc=$rc); recreating the collector to load any pushed config"
                if ! timeout 300 docker compose up -d --no-build --force-recreate collector >/dev/null 2>&1; then
                    # As netmon-checkin.sh does: drop the acknowledgement so the next
                    # check-in applies the config again.
                    rm -f "$NETMON_STATE_DIR/applied-config-version" 2>/dev/null \
                        || sudo -n rm -f "$NETMON_STATE_DIR/applied-config-version" 2>/dev/null || true
                    log "  WARN: recreate after the check-in failed; the config is left pending for the next check-in"
                fi
                return 3 ;;
        esac
        log "  $what check-in attempt $i/$CHECKIN_TRIES failed (rc=$rc): $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"
        (( i < CHECKIN_TRIES )) && sleep "$CHECKIN_RETRY_SECONDS"
    done
    return 1
}

# 2b. An update that did not finish. The marker is written just before the git
# reset and cleared when the run ends verified or rolled back, so finding it with
# HEAD on its target means the last run died part-way (power, a kill, the unit
# timeout) with the checkout moved and the release never verified. That run is
# finished now: verified like a changed target, and rolled back to where it came
# from if it fails, instead of being treated as "the release this box runs".
INFLIGHT_FILE="$NETMON_STATE_DIR/update-in-flight"
INFLIGHT="$(state_read "$INFLIGHT_FILE")"
read -r INFLIGHT_FROM INFLIGHT_TO INFLIGHT_GATE <<<"$INFLIGHT" || true
INFLIGHT_FROM="${INFLIGHT_FROM:-}"; INFLIGHT_TO="${INFLIGHT_TO:-}"; INFLIGHT_GATE="${INFLIGHT_GATE:-0}"
RECOVERING=0
if [[ -n "$INFLIGHT" && "$INFLIGHT_TO" == "$LOCAL" ]] && is_full_sha "$INFLIGHT_FROM" && [[ "$INFLIGHT_FROM" != "$LOCAL" ]]; then
    RECOVERING=1
    log "the update ${INFLIGHT_FROM:0:8} -> ${LOCAL:0:8} did not finish last time; verifying it now"
    if [[ "$REMOTE" != "$LOCAL" ]]; then
        # Finish (or undo) that one first; the newer target is the next run's.
        log "  ${REMOTE:0:8} waits for the next run"
        REMOTE="$LOCAL"; IMAGE_TAG="$LOCAL"
        CHANGED=""
        NEEDS_RECREATE=0
    fi
    TARGET_CHANGED=1
else
    INFLIGHT_FROM=""
fi
inflight_clear() {
    [[ -e "$INFLIGHT_FILE" ]] || return 0
    rm -f "$INFLIGHT_FILE" 2>/dev/null || sudo -n rm -f "$INFLIGHT_FILE" 2>/dev/null || true
}

# 3. REL-8 gate. Everything below changes the box; nothing above did. A commit
# with no CI image (CI still running, CI red, or never published) or one that
# already failed its post-update check here stops the run with the box untouched.
# "Pinned" decides the status: a pin naming such a commit is an operator error the
# dashboard should flag (failed); main's tip simply is not ready yet (skipped).
if [[ "$TARGET_CHANGED" -eq 1 ]] && ! { [[ "$RECOVERING" -eq 1 && "$REMOTE" == "$LOCAL" ]]; } && sha_failed_here "$REMOTE"; then
    refuse "${REMOTE:0:8} failed its post-update check on this box ($(sha_failed_when "$REMOTE")); waiting for a newer release"
fi

IMAGE_SOURCE="ci"
log "fetching CI image $(collector_image_ref "${IMAGE_TAG:0:12}")…"
if ci_image_fetch "$IMAGE_TAG"; then
    log "  CI image present for ${IMAGE_TAG:0:8}"
elif local_build_allowed "$IMAGE_TAG"; then
    IMAGE_SOURCE="local-build"
    log "  no CI image (${IMAGE_FAIL_KIND}); NETMON_ALLOW_LOCAL_BUILD is set, so this box builds ${IMAGE_TAG:0:8} itself after the checkout moves"
elif [[ "$IMAGE_FAIL_KIND" == "missing" ]]; then
    refuse "no CI image published for ${REMOTE:0:8} (CI still running, failed, or the commit is not on main)"
else
    refuse "image registry unreachable, so the CI image for ${REMOTE:0:8} cannot be fetched (set NETMON_ALLOW_LOCAL_BUILD=1 on a box that can never reach ghcr.io)"
fi

# 3a. The rollback target is the last commit that PASSED its post-update check on
# this box, not whatever HEAD was. current-sha is written only after a passed check
# (both before and since REL-8), so while it equals HEAD, HEAD is that commit.
# Otherwise fall back to the rollback anchor, and only then to HEAD itself.
is_commit_here() { is_full_sha "$1" && git cat-file -e "${1}^{commit}" 2>/dev/null; }
PREV_GOOD=""
for cand in "${INFLIGHT_FROM:-}" "$(state_read "$CURRENT_SHA_STATE")" "$(state_read "$LKG_FILE")"; do
    if is_commit_here "$cand"; then PREV_GOOD="$cand"; break; fi
done
[[ -n "$PREV_GOOD" ]] || PREV_GOOD="$LOCAL"
log "pre-update: rollback target is ${PREV_GOOD:0:8} (last commit that passed here)"

# 3a'. Hold the check-in lock from here until the new release is verified, so the
# timer's check-in cannot recreate the collector under the health check (lock order
# is always update, then check-in). When netmon-checkin.sh itself ran this script
# inline it already holds that lock (NETMON_CHECKIN_LOCKED), on a descriptor we
# inherited.
CHECKIN_LOCK_FILE="${NETMON_LOCK_DIR:-/run/lock}/netmon-checkin.lock"
if [[ "${NETMON_CHECKIN_LOCKED:-}" != "1" ]] && command -v flock >/dev/null 2>&1; then
    # Created once, world-openable, opened read-only: the rules netmon-checkin.sh
    # and host-action.sh use for the same file.
    [[ -e "$CHECKIN_LOCK_FILE" ]] || ( umask 000; : >>"$CHECKIN_LOCK_FILE" ) 2>/dev/null \
        || sudo -n sh -c "umask 000; : >>'$CHECKIN_LOCK_FILE'" 2>/dev/null || true
    if ! { exec 8<"$CHECKIN_LOCK_FILE"; } 2>/dev/null \
            && ! { sudo -n chmod 0666 "$CHECKIN_LOCK_FILE" 2>/dev/null && { exec 8<"$CHECKIN_LOCK_FILE"; } 2>/dev/null; }; then
        refuse "cannot open the check-in lock $CHECKIN_LOCK_FILE, so the update could race a check-in"
    fi
    flock -w 600 8 || refuse "a check-in held the check-in lock for 10 minutes; trying again next run"
fi

# 3a''. Baseline: can the release the box runs NOW reach the dashboard? If not, the
# dashboard or the network is down tonight, and a failed post-update check-in would
# say nothing about the new release: verify with the health check alone, and say so.
# A night with nothing new (or one finishing an interrupted update, whose "before"
# cannot be measured) verifies with the health check alone: a dashboard or WAN blip
# must not turn "nothing changed" into a failed update.
CHECKIN_GATE=0
# Why the check-in does not gate tonight, for the result line the dashboard shows.
GATE_WHY="nothing new to install, so no check-in gate"
if [[ "$RECOVERING" -eq 1 ]]; then
    # The baseline was taken before the interrupted run's reset; keep its verdict.
    CHECKIN_GATE="$INFLIGHT_GATE"
    GATE_WHY="finishing an interrupted update whose baseline could not check in"
    [[ "$CHECKIN_GATE" == 1 ]] && log "pre-update: the interrupted run's baseline checked in, so ${LOCAL:0:8} must too"
elif [[ "$TARGET_CHANGED" -eq 1 ]]; then
    CHECKIN_GATE=1
    if CHECKIN_TRIES=1 post_update_checkin baseline; [[ $? -ne 1 ]]; then
        log "pre-update: ${LOCAL:0:8} checks in, so the new release must too"
    else
        CHECKIN_GATE=0
        GATE_WHY="the dashboard was unreachable before the update too"
        log "pre-update: ${LOCAL:0:8} cannot check in either (dashboard or network down?); tonight the post-update check is the health check alone"
    fi
fi

# 3a'''. The baseline check-in can apply new config, including a digest pin (REL-9),
# after the gate above chose to build locally. A digest pin turns local builds off,
# so ask again now, before the snapshot and the checkout move.
if [[ "$IMAGE_SOURCE" == "local-build" ]] && ! local_build_allowed "$IMAGE_TAG"; then
    refuse "a digest-pinned release arrived with this run's check-in, so ${REMOTE:0:8} is not built here; the next run fetches the pinned image"
fi

# 3b. pg_dump. Skip silently if the script isn't present (very old clones).
# db-snapshot.sh labels the dump with the commit it belongs to (latest.sha) when,
# and only when, it really made one; rollback.sh restores it only onto that commit.
if [[ "$TARGET_CHANGED" -eq 1 && "$RECOVERING" -eq 0 && -x "$REPO_DIR/scripts/db-snapshot.sh" ]]; then
    log "  taking pre-update DB snapshot"
    if ! "$REPO_DIR/scripts/db-snapshot.sh" --commit "$LOCAL" 2>&1 | while read -r ln; do log "    $ln"; done; then
        log "WARN: pre-update snapshot failed; rollback will lose any new DB state"
    fi
fi

# Roll back to the last commit that passed here, and remember the one that did not.
# blame=yes marks it failed outright; blame=if-checkin-works marks it only if the
# rolled-back commit can check in (otherwise the dashboard or the network is down,
# and the release is not what failed).
roll_back() {   # roll_back <what failed> <blame>
    local what="$1" blame="$2"
    log "CRITICAL: $what after update ${LOCAL:0:8} -> ${NEW_HEAD:0:8}; rolling back to ${PREV_GOOD:0:8}"
    if [[ "$NEW_HEAD" == "$PREV_GOOD" ]]; then
        RESULT_STATUS="failed"; RESULT_REASON="$what on ${NEW_HEAD:0:8}, the release this box already runs; nothing older to roll back to"
        exit 1
    fi
    if [[ ! -x "$REPO_DIR/scripts/rollback.sh" ]]; then
        log "FATAL: scripts/rollback.sh missing — box is stuck on ${NEW_HEAD:0:8}"
        RESULT_STATUS="failed"; RESULT_REASON="$what after update to ${NEW_HEAD:0:8}; rollback.sh missing (box stuck on new build)"
        exit 1
    fi
    local rb=0
    timeout 1800 "$REPO_DIR/scripts/rollback.sh" --lock-held --to "$PREV_GOOD" 2>&1 | while read -r ln; do log "  $ln"; done || rb=$?
    if [[ "$rb" -eq 4 ]]; then
        inflight_clear
        RESULT_STATUS="failed"; RESULT_REASON="$what after update to ${NEW_HEAD:0:8}; rolled back to ${PREV_GOOD:0:8}, but that fails its health check too (needs attention)"
        exit 1
    fi
    if [[ "$rb" -eq 3 ]]; then
        RESULT_STATUS="failed"; RESULT_REASON="$what after update to ${NEW_HEAD:0:8}; rollback found the box already on ${PREV_GOOD:0:8}, so it is still broken"
        exit 1
    fi
    if [[ "$rb" -ne 0 ]]; then
        log "FATAL: auto-rollback also failed — manual intervention required"
        RESULT_STATUS="failed"; RESULT_REASON="$what after update to ${NEW_HEAD:0:8}; auto-rollback to ${PREV_GOOD:0:8} ALSO failed (manual intervention needed)"
        exit 1
    fi
    inflight_clear
    local note=""
    strike_note() { local n; n="$(sha_strikes "$NEW_HEAD")"; if (( n >= FAILED_SHA_STRIKES )); then printf '%s is not tried again on this box' "${NEW_HEAD:0:8}"; else printf 'strike %s of %s for %s' "$n" "$FAILED_SHA_STRIKES" "${NEW_HEAD:0:8}"; fi; }
    if [[ "$blame" == "yes" ]]; then
        mark_sha_failed "$NEW_HEAD" "$what"
        note="; $(strike_note)"
    elif [[ "$blame" == "no" ]]; then
        note="; not the release's fault, so ${NEW_HEAD:0:8} will be retried"
    elif post_update_checkin after-rollback; [[ $? -ne 1 ]]; then
        mark_sha_failed "$NEW_HEAD" "$what"
        note="; ${PREV_GOOD:0:8} checks in, so this counts against ${NEW_HEAD:0:8} ($(strike_note))"
    else
        note="; ${PREV_GOOD:0:8} cannot check in either (dashboard or network down?), so ${NEW_HEAD:0:8} will be retried"
    fi
    log "auto-rollback completed; box is back on ${PREV_GOOD:0:8}$note"
    RESULT_STATUS="rolled_back"; RESULT_REASON="$what after update to ${NEW_HEAD:0:8}; auto-rolled-back to ${PREV_GOOD:0:8}$note"
    exit 0
}

# 4. Move to the resolved target (channel-aware). reset --hard is safe here: the
# dirty-tree guard at the top already refused to run with local changes, and
# REMOTE is always a fetched commit (origin/main or a verified pin). This handles
# pinned downgrades and canary-ahead alike, where a plain --ff-only could not.
if [[ "$REMOTE" != "$LOCAL" ]] || [[ "$RECOVERING" -eq 1 ]]; then
    state_write "$INFLIGHT_FILE" "$PREV_GOOD $REMOTE $CHECKIN_GATE" || log "WARN: could not record the in-flight update"
fi
if ! git reset --hard --quiet "$REMOTE"; then
    log "FATAL: git reset to ${REMOTE:0:8} failed; manual intervention needed"
    RESULT_STATUS="failed"; RESULT_REASON="git reset to ${REMOTE:0:8} failed (repo not writable?)"
    exit 2
fi
NEW_HEAD=$(git rev-parse HEAD)
log "updated to ${NEW_HEAD:0:8}"

# 4b. Run path migration with the freshly-pulled code.
log "ensuring canonical paths (and migrating legacy layout if needed)"
ensure_paths_if_available 2>&1 | while read -r ln; do log "  $ln"; done || log "WARN: path migration reported errors"

# 4c. If install-auto-update.sh or any systemd unit file changed in this
# pull AND the boxes' update timer is already installed (i.e. setup.sh has
# been run at least once), re-run the installer so any NEW timers added
# in this release land on the box automatically. Skips if the user never
# enabled the timers in the first place.
if systemctl list-unit-files netmon-update.timer 2>/dev/null | grep -q netmon-update; then
    if echo "$CHANGED" | grep -qE '^(scripts/install-auto-update\.sh|systemd/)'; then
        log "systemd units or installer changed; re-running install-auto-update.sh"
        if [[ -x "$REPO_DIR/scripts/install-auto-update.sh" ]]; then
            "$REPO_DIR/scripts/install-auto-update.sh" 2>&1 \
                | while read -r ln; do log "  $ln"; done || \
                log "WARN: installer re-run reported errors"
        fi
    fi
fi

# 5. The image. The CI image was fetched by the gate above; a box allowed to build
# its own builds it now, from the checkout that just moved to the target.
if [[ "$IMAGE_SOURCE" == "local-build" ]]; then
    log "building collector ${IMAGE_TAG:0:8} locally (NETMON_ALLOW_LOCAL_BUILD)"
    if ! NETMON_IMAGE_TAG="$IMAGE_TAG" docker compose build --pull --quiet collector 2>&1 | while read -r ln; do log "  $ln"; done; then
        roll_back "local build of ${IMAGE_TAG:0:8} failed (build deps unreachable?)" no
    fi
fi

# Persist the target only after the image exists locally. A failed pull/build
# must not leave future compose invocations pointing at an unavailable image.
write_image_tag_env "$IMAGE_TAG" || roll_back "could not record the image tag in .env" no

# 6. Bring containers up. --no-build: compose builds a missing image from the
# `build:` stanza on its own, which would be exactly the un-CI'd image the gate
# above exists to keep off the box.
COMPOSE_ARGS="up -d --no-build --remove-orphans"
if [[ $NEEDS_RECREATE -eq 1 ]]; then
    COMPOSE_ARGS="up -d --no-build --force-recreate --remove-orphans"
fi

log "docker compose $COMPOSE_ARGS"
if ! timeout 900 docker compose $COMPOSE_ARGS 2>&1 | while read -r ln; do log "  $ln"; done; then
    roll_back "docker compose up failed" yes
fi

# Collector applies any pending db/migrations/*.sql at startup.
if echo "$CHANGED" | grep -q '^db/migrations/'; then
    log "new schema migrations included; collector will apply on startup"
fi

# 7. Post-update check. Wait HEALTHCHECK_WAIT_SECONDS for the collector to settle,
# run the blocking readiness command, then require a real check-in: a release
# that is healthy locally but cannot reach the dashboard has cut the box off.
log "post-update healthcheck: waiting ${HEALTHCHECK_WAIT_SECONDS}s for collector to settle"
sleep "$HEALTHCHECK_WAIT_SECONDS"

healthy() { timeout 300 docker compose exec -T collector python -m collector healthcheck --verbose >/dev/null 2>&1; }
if ! healthy; then
    roll_back "post-update healthcheck failed" yes
fi
record_image_source "$NEW_HEAD"
IMAGE_SOURCE="$(state_read "$IMAGE_SOURCE_FILE")"; IMAGE_SOURCE="${IMAGE_SOURCE%% *}"
VERIFIED_BY="healthcheck and check-in"
if [[ "$CHECKIN_GATE" -eq 0 ]]; then
    VERIFIED_BY="healthcheck only (${GATE_WHY})"
    log "healthcheck passed; not gating on check-in tonight"
else
    log "healthcheck passed; checking in with the dashboard"
    ci_rc=0
    post_update_checkin || ci_rc=$?
    if [[ "$ci_rc" -eq 1 ]]; then
        roll_back "post-update check-in failed $CHECKIN_TRIES times" if-checkin-works
    elif [[ "$ci_rc" -eq 3 ]]; then
        log "re-running the health check, and a check-in, on the recreated collector"
        sleep 30
        healthy || roll_back "healthcheck failed after loading the pushed config" yes
        fc=0
        CHECKIN_TRIES=2 post_update_checkin final || fc=$?
        if [[ "$fc" -eq 1 ]]; then
            roll_back "check-in failed after loading the pushed config" if-checkin-works
        fi
    fi
fi

# 8. Passed. The commit the box ran before becomes the rollback anchor if it had
# passed here too; then everything but this image and the anchor's is pruned.
record_current_sha
refused_clear
inflight_clear
if [[ "$PREV_GOOD" != "$NEW_HEAD" ]]; then
    state_write "$LKG_FILE" "$PREV_GOOD" || log "WARN: could not record the rollback anchor"
fi
ANCHOR="$(state_read "$LKG_FILE")"
pruned="$(prune_collector_images "$IMAGE_TAG" "$ANCHOR")"
log "pruned ${pruned:-0} old collector image(s); kept ${IMAGE_TAG:0:8} and the rollback anchor ${ANCHOR:0:8}"
log "update complete at ${NEW_HEAD:0:8} (${IMAGE_SOURCE} image)"
RESULT_STATUS="ok"
if [[ "$TARGET_CHANGED" -eq 1 ]]; then
    RESULT_REASON="updated ${LOCAL:0:8} -> ${NEW_HEAD:0:8}; ${VERIFIED_BY} passed (${IMAGE_SOURCE} image)"
else
    RESULT_REASON="already on ${NEW_HEAD:0:8}; image and containers reconciled, ${VERIFIED_BY} passed (${IMAGE_SOURCE} image)"
fi
exit 0
