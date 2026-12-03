#!/usr/bin/env bash
# rollback.sh — restore the box to a commit that passed its post-update check.
#
#   rollback.sh               to the rollback anchor (last-known-good-sha: the
#                             passing commit before the one running now)
#   rollback.sh --to <sha>    to that commit (auto-update.sh passes the last
#                             commit that passed, after a failed update)
#
# Three components get rolled back together:
#   1. Git: reset --hard to the target commit
#   2. Docker image: the CI image for that commit, :<sha> (pulled, or still in the
#      local cache from when it ran). Built locally only on a box with
#      NETMON_ALLOW_LOCAL_BUILD=1 (REL-8).
#   3. Database: restore from /var/lib/netmon/db-snapshots/latest.sql.gz
#
# Called from:
#   - scripts/auto-update.sh on a failed post-update check (automatic, --to)
#   - sudo netmon-rollback (manual, via ./netmon -> System -> Rollback)
#   - the dashboard's rollback host action (scripts/host-action.sh)
#
# Takes the update lock shared with auto-update.sh and weekly-deep-refresh.sh
# (or runs under the caller's, when auto-update.sh starts it).
#
# Exits 0 on success; 3 when the box is already on the target (nothing was rolled
# back, so a broken box is still broken); 4 when the rolled-back release fails its
# health check (current-sha is then NOT moved); other non-zero on failure (and leaves
# the box in whatever state we reached — at worst, you re-run setup.sh).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/update-common.sh
. "$REPO_DIR/lib/update-common.sh"
SNAP_DIR="$NETMON_STATE_DIR/db-snapshots"
SHA_FILE="$LKG_FILE"
LATEST_SNAP="$SNAP_DIR/latest.sql.gz"
ENV_FILE="$NETMON_ENV_FILE"
TO_SHA=""
UPDATE_LOCK_HELD_BY_CALLER=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --to) TO_SHA="${2:-}"; shift 2 || shift ;;
        # Only auto-update.sh passes this: it holds the update lock on fd 6, which
        # this process inherited.
        --lock-held) UPDATE_LOCK_HELD=1; UPDATE_LOCK_HELD_BY_CALLER=1; shift ;;
        *) echo "usage: $0 [--to <commit sha>]" >&2; exit 2 ;;
    esac
done

LOG_TAG="netmon-rollback"
log() {
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" "$*"
    fi
    printf '[%s] %s\n' "$(date -Iseconds)" "$*"
}

if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    DC=(docker compose)
else
    DC=(sudo docker compose)
fi

# Self-heal a root-owned netmon.env before the first compose call (mirrors
# ensure_env_readable in scripts/auto-update.sh): compose reads the env_file
# while building its project model, so an unprivileged rollback would fail on
# `down`/`up` with "permission denied" — i.e. the exact drift that broke the
# update would break its safety net too. chown never touches the 0600 mode.
ensure_env_readable() {
    [[ -e "$ENV_FILE" ]] || return 0    # pre-setup box: nothing to heal
    [[ -r "$ENV_FILE" ]] && return 0    # already readable: silent no-op
    local me grp owner
    me="$(id -un)"; grp="$(id -gn)"; owner="$(stat -c %U "$ENV_FILE" 2>/dev/null || echo '?')"
    log "env file $ENV_FILE is owned by '$owner' and unreadable by '$me' — docker compose would fail with 'permission denied'. Self-healing."
    if sudo -n chown "$me:$grp" "$ENV_FILE" 2>/dev/null; then
        log "self-healed: chowned $ENV_FILE back to $me:$grp (root-owned env drift from a root-run config apply; mode stays 0600)"
    else
        log "WARN: could not chown $ENV_FILE (no passwordless sudo). If compose fails with 'permission denied', run:  sudo chown $me:$grp $ENV_FILE"
    fi
}
ensure_env_readable

# The snapshot directory is 0700 and owned by the update user (the dumps hold the
# SNMP communities). A rollback started by a different account must still find
# the snapshot: a plain `[[ -e ]]` answers "no" for a directory it cannot search,
# which would skip the DB restore and say only "no snapshot". So fall back to
# sudo for both the test and the read.
snap_exists() {   # the file resolved by snap_resolve (one snapshot, start to finish)
    [[ -n "$SNAP_FILE" ]] || return 1
    [[ -e "$SNAP_FILE" ]] || sudo -n test -e "$SNAP_FILE" 2>/dev/null
}
# latest.sql.gz is a symlink that db-snapshot.sh re-points. Resolve it ONCE to the
# timestamped file it names (netmon_<stamp>.sql.gz) and use exactly that file for
# the label check, the integrity check and the restore. (The timestamped file is
# never rewritten, and the newest one is never pruned.) If it cannot be pinned to
# such a file, there is no snapshot to restore: never fall back to the symlink
# path, which a snapshot taken meanwhile could re-point (REL-8 review).
SNAP_FILE=""
snap_resolve() {
    local f
    f="$(readlink -f "$LATEST_SNAP" 2>/dev/null || sudo -n readlink -f "$LATEST_SNAP" 2>/dev/null || true)"
    case "$(basename "${f:-x}")" in
        netmon_*.sql.gz) SNAP_FILE="$f" ;;
        *) SNAP_FILE="" ;;
    esac
}
snap_cat() {
    [[ -n "$SNAP_FILE" ]] || return 1
    if [[ -r "$SNAP_FILE" ]]; then
        gunzip -c "$SNAP_FILE"
    else
        sudo -n gunzip -c "$SNAP_FILE"
    fi
}
# True only if the WHOLE snapshot decompresses and ends with pg_dump's own
# trailer. The restore below sends "DROP SCHEMA …" ahead of the dump on one
# stream, and psql commits whatever it has received when that stream ends — it
# cannot see that the decompressor upstream failed. So an unreadable, truncated
# or half-written snapshot must be caught HERE, before anything is dropped:
# checked afterwards, the database is already empty. `tail` reads to the end, so
# with pipefail a gunzip failure anywhere in the file fails this too.
snap_intact() {
    snap_cat 2>/dev/null | tail -n 20 | grep -q 'PostgreSQL database dump complete'
}

cd "$REPO_DIR"

lock_rc=0
update_lock_take 600 || lock_rc=$?
if [[ "$lock_rc" -ne 0 ]]; then
    log "FATAL: another update, weekly refresh or rollback still holds the update lock after 10 minutes (or it cannot be opened); not rolling back now"
    exit 1
fi
# A rollback stops and restarts the collector, so no check-in may run beside it
# (lock order: update, then check-in). Already held when auto-update.sh started us
# (--lock-held) or when the check-in wrapper drains a dashboard rollback.
if [[ "$UPDATE_LOCK_HELD_BY_CALLER" -eq 0 && "${NETMON_CHECKIN_LOCKED:-}" != "1" ]] && command -v flock >/dev/null 2>&1; then
    CHECKIN_LOCK_FILE="${NETMON_LOCK_DIR:-/run/lock}/netmon-checkin.lock"
    [[ -e "$CHECKIN_LOCK_FILE" ]] || ( umask 000; : >>"$CHECKIN_LOCK_FILE" ) 2>/dev/null || true
    if ! { exec 8<"$CHECKIN_LOCK_FILE"; } 2>/dev/null || ! flock -w 600 8; then
        log "FATAL: a check-in still holds the check-in lock after 10 minutes (or it cannot be opened); not rolling back now"
        exit 1
    fi
fi

log "=== NetMon rollback starting ==="

# --- 1. Validate we have something to roll back to ----------------------

if [[ -n "$TO_SHA" ]]; then
    TARGET_SHA="$TO_SHA"
else
    TARGET_SHA="$(state_read "$SHA_FILE")"
    if [[ -z "$TARGET_SHA" ]]; then
        log "FATAL: no rollback anchor at $SHA_FILE — no earlier release has passed its post-update check on this box"
        log "       Manual recovery: git log; git reset --hard <sha>; ./netmon restart"
        exit 1
    fi
fi
if ! is_full_sha "$TARGET_SHA" || ! git -C "$REPO_DIR" cat-file -e "${TARGET_SHA}^{commit}" 2>/dev/null; then
    log "FATAL: rollback target '${TARGET_SHA:0:40}' is not a commit in this checkout"
    exit 1
fi

# The image comes first: without one for the target there is nothing to roll back
# to, and nothing below should be undone for it.
log "fetching the collector image for :${TARGET_SHA:0:8}..."
ROLLBACK_IMAGE_SOURCE="ci"
if ci_image_fetch "$TARGET_SHA"; then
    log "  CI image present"
elif local_build_allowed "$TARGET_SHA"; then
    ROLLBACK_IMAGE_SOURCE="local-build"
    log "  no CI image (${IMAGE_FAIL_KIND}); NETMON_ALLOW_LOCAL_BUILD is set, so it is built after the checkout moves"
else
    log "FATAL: no CI image for ${TARGET_SHA:0:8} (${IMAGE_FAIL_KIND}) and this box may not build its own; not rolling back"
    exit 1
fi

CURRENT_SHA="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
log "current SHA: $CURRENT_SHA"
log "target  SHA: $TARGET_SHA"

if [[ "$CURRENT_SHA" == "$TARGET_SHA" ]]; then
    log "already on the rollback target — nothing to roll back"
    log "(if the box is actually broken, the rollback target is itself broken;"
    log " run: ./netmon factory-reset and re-run the wizard from a backup)"
    exit 3
fi

# --- 2. Stop containers (they hold the DB and the current image) --------

log "stopping containers..."
"${DC[@]}" down >/dev/null 2>&1 || true

# --- 3. Select the rolled-back image -------------------------------------
# Compose reads the tag from the repo-root .env. Point it at the rollback
# target's SHA; the image was fetched (or is about to be built) above.
ENV_DOTFILE="$REPO_DIR/.env"
if [[ -f "$ENV_DOTFILE" ]] && grep -q '^NETMON_IMAGE_TAG=' "$ENV_DOTFILE"; then
    sed -i "s|^NETMON_IMAGE_TAG=.*|NETMON_IMAGE_TAG=${TARGET_SHA}|" "$ENV_DOTFILE"
else
    echo "NETMON_IMAGE_TAG=${TARGET_SHA}" >> "$ENV_DOTFILE"
fi
log "rollback image tag set to :${TARGET_SHA:0:8}"

# --- 4. Git rollback ----------------------------------------------------

log "git reset --hard $TARGET_SHA"
git -C "$REPO_DIR" reset --hard "$TARGET_SHA" >/dev/null 2>&1 || {
    log "FATAL: git reset failed"
    exit 1
}

# --- 5. Start postgres only, restore from snapshot ---------------------

# The snapshot is restored only onto the commit whose schema it holds: the label
# db-snapshot.sh writes beside each dump (<dump>.sha) before it is published. A
# dump with no label predates REL-8 (a new one that cannot be labelled is
# discarded) and is restored as it always was.
snap_resolve
SNAP_SHA="$(state_read "$SNAP_FILE.sha")"
if [[ -n "$SNAP_SHA" && "$SNAP_SHA" != "$TARGET_SHA" ]]; then
    log "snapshot was taken on ${SNAP_SHA:0:8}, not on the target ${TARGET_SHA:0:8} — NOT restoring it; the DB keeps its current state"
elif snap_exists; then
    log "starting postgres for snapshot restore..."
    "${DC[@]}" up -d --no-build postgres >/dev/null
    # Wait for postgres health
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if "${DC[@]}" exec -T postgres pg_isready -U netmon -d netmon >/dev/null 2>&1; then
            break
        fi
        sleep 2
    done

    # SNAP_FILE was resolved ONCE, above, and its label checked: a snapshot taken
    # since then is not the one that was checked, so it is not re-resolved here.
    log "restoring DB snapshot: $(basename "$SNAP_FILE")"
    # Reset the schema, then load, in ONE transaction. The plain pg_dump carries
    # no DROP statements, so loading it into the current (post-update) schema used
    # to collide on the first CREATE and abort under ON_ERROR_STOP — a silent
    # no-op restore that left old code running on the new schema. Prepending
    # "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" clears the target so the
    # dump loads cleanly; --single-transaction means a dump that fails to LOAD
    # rolls back and leaves the DB exactly as it was. It does NOT protect against a
    # dump that fails to ARRIVE (see snap_intact), which is why that is checked
    # first and the restore is skipped outright if the snapshot is not whole.
    # netmon is the DB superuser/owner so the reset is permitted, and the collector
    # is down (compose down, above) so nothing else is connected.
    # The password is handed to psql by the shell INSIDE the container, from the
    # POSTGRES_PASSWORD the container already holds — never `exec -e PGPASSWORD=…`,
    # which put it in the argv of docker compose (and sudo) for any local user to
    # read with ps.
    # shellcheck disable=SC2016  # expanded by the container's shell, not this one
    if ! snap_intact; then
        log "WARN: snapshot is unreadable, truncated or incomplete — NOT restoring it."
        log "      DB left on the post-update schema unchanged; investigate $LATEST_SNAP"
    elif { printf 'DROP SCHEMA public CASCADE; CREATE SCHEMA public;\n'; snap_cat; } \
            | "${DC[@]}" exec -T postgres sh -c \
              'PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -U netmon -d netmon --single-transaction -v ON_ERROR_STOP=1' \
              >/dev/null; then
        log "snapshot restored (schema reset + reload, atomic)"
    else
        log "WARN: snapshot restore failed and was rolled back — DB left on the"
        log "      post-update schema unchanged; investigate the snapshot before retrying"
    fi
else
    log "no snapshot at $LATEST_SNAP — DB will continue with current state"
fi

# --- 6. Build (allowed boxes only), then bring everything up ---------------
# --no-build: compose would otherwise build a missing image from `build:` itself.

if [[ "$ROLLBACK_IMAGE_SOURCE" == "local-build" ]]; then
    log "building collector :${TARGET_SHA:0:8} locally (NETMON_ALLOW_LOCAL_BUILD)..."
    "${DC[@]}" build --pull collector >/dev/null 2>&1 || log "  WARN: local build failed"
fi

log "starting all containers..."
"${DC[@]}" up -d --no-build >/dev/null
record_image_source "$TARGET_SHA"

# The rolled-back release must be HEALTHY, not merely start: the blocking
# readiness command, retried while the collector settles (up to ~5 minutes).
log "waiting for the collector to pass its health check..."
healthy=0
for _ in $(seq 1 "${NETMON_ROLLBACK_HEALTH_TRIES:-10}"); do
    if timeout 300 "${DC[@]}" exec -T collector python -m collector healthcheck --verbose >/dev/null 2>&1; then
        healthy=1
        break
    fi
    sleep "${NETMON_ROLLBACK_HEALTH_WAIT:-30}"
done
if [[ "$healthy" -ne 1 ]]; then
    log "FATAL: rolled back to ${TARGET_SHA:0:8}, but its health check does not pass — the box needs attention"
    exit 4
fi

# Healthy again on a commit that passed here before: it is the release the box
# reports, and the one the next update rolls back to.
state_write "$CURRENT_SHA_STATE" "$TARGET_SHA" || log "WARN: could not record current-sha"

log "=== rollback complete; now on $(git -C "$REPO_DIR" rev-parse --short HEAD), health check passed ==="
exit 0
