#!/usr/bin/env bash
# weekly-deep-refresh.sh — weekly housekeeping for the images a box runs.
# Runs weekly via netmon-deep-refresh.timer; safe to run by hand.
#
# REL-8 (suite review R4-3): this used to be a second, ungated deploy path — git
# pull, an on-box `build --pull --no-cache` with unpinned dependencies, a
# force-recreate, no health check and no rollback. Now it changes no code:
#
#   1. Takes the update lock shared with auto-update.sh and rollback.sh.
#   2. Pulls and applies the current postgres:16-alpine (Alpine and 16.x patch
#      releases; `up -d` recreates only if the digest changed).
#   3. On a box with NETMON_ALLOW_LOCAL_BUILD=1 only: rebuilds the collector for
#      the commit it already runs (--pull --no-cache), keeping the previous image
#      under a :pre-refresh tag as the way back.
#   4. Runs the post-update health check, re-records which image runs, and prunes
#      collector images other than the current one and the rollback anchor.
#
# Every line also goes to /var/log/netmon/auto-update.log, which the dashboard's
# Collect logs retrieves. On a CI-image box the collector image is immutable
# (:<sha>), so base-image patches arrive with the next released commit, not here.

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

UPDATE_LOG="${NETMON_UPDATE_LOG:-/var/log/netmon/auto-update.log}"
LOG_TAG="netmon-deep-refresh"
log() {
    local msg="$*"
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" "$msg"
    fi
    local line; line="[$(date -Iseconds)] [weekly refresh] $msg"
    printf '%s\n' "$line"
    { printf '%s\n' "$line" >>"$UPDATE_LOG"; } 2>/dev/null || true
}

lock_rc=0
update_lock_take 1800 || lock_rc=$?
if [[ "$lock_rc" -eq 1 ]]; then
    log "an update or rollback held the update lock for 30 minutes; skipping this week's refresh"
    exit 0
elif [[ "$lock_rc" -ne 0 ]]; then
    log "ERROR: cannot open the update lock $UPDATE_LOCK_FILE; skipping this week's refresh"
    exit 1
fi

HEAD_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
TAG="$(image_tag_from_env "$REPO_DIR")"
[[ -n "$TAG" ]] || TAG="$HEAD_SHA"
log "starting; the box runs ${HEAD_SHA:0:8} (image :${TAG:0:12}); no code changes here"

log "pulling the current postgres image"
if ! timeout 600 docker compose pull postgres 2>&1 | while read -r ln; do log "  $ln"; done; then
    log "WARN: postgres image pull failed; continuing with the current image"
else
    log "applying the postgres image (recreates only if the digest changed)"
    if ! timeout 300 docker compose up -d --no-build postgres 2>&1 | while read -r ln; do log "  $ln"; done; then
        log "WARN: postgres up -d reported errors"
    fi
fi

if local_build_allowed "$TAG"; then
    ref="$(collector_image_ref "$TAG")"
    docker image tag "$ref" "$NETMON_COLLECTOR_IMAGE:pre-refresh" 2>/dev/null || true
    log "NETMON_ALLOW_LOCAL_BUILD: rebuilding collector :${TAG:0:12} with fresh packages (previous image kept as :pre-refresh)"
    if ! NETMON_IMAGE_TAG="$TAG" timeout 1800 docker compose build --pull --no-cache collector 2>&1 | while read -r ln; do log "  $ln"; done; then
        log "ERROR: rebuild failed; the collector keeps running its current image"
        exit 1
    fi
    if ! timeout 300 docker compose up -d --no-build --force-recreate collector 2>&1 | while read -r ln; do log "  $ln"; done; then
        log "ERROR: restart on the rebuilt image failed"
        exit 1
    fi
    sleep "${NETMON_HEALTHCHECK_WAIT:-120}"
fi

# A recreated postgres takes a moment, so the check is retried before it fails.
healthy_now() {
    local i
    for i in 1 2 3 4; do
        timeout 300 docker compose exec -T collector python -m collector healthcheck --verbose >/dev/null 2>&1 && return 0
        sleep "${NETMON_REFRESH_HEALTH_WAIT:-30}"
    done
    return 1
}
if healthy_now; then
    log "health check passed"
    HEALTH=ok
else
    HEALTH=failed
    log "ERROR: health check FAILED after the refresh"
    if local_build_allowed "$TAG" && docker image inspect "$NETMON_COLLECTOR_IMAGE:pre-refresh" >/dev/null 2>&1; then
        log "restoring the pre-refresh collector image"
        docker image tag "$NETMON_COLLECTOR_IMAGE:pre-refresh" "$(collector_image_ref "$TAG")" 2>/dev/null || true
        timeout 300 docker compose up -d --no-build --force-recreate collector >/dev/null 2>&1 || log "ERROR: restoring the previous image failed"
    fi
fi
record_image_source
log "running image: $(state_read "$IMAGE_SOURCE_FILE")"

if [[ "$HEALTH" == ok ]]; then
    docker image rm "$NETMON_COLLECTOR_IMAGE:pre-refresh" >/dev/null 2>&1 || true
    pruned="$(prune_collector_images "$TAG" "$(state_read "$LKG_FILE")")"
    log "pruned ${pruned:-0} old collector image(s)"
    log "weekly refresh complete"
    exit 0
fi
exit 1
