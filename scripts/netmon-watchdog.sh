#!/usr/bin/env bash
# netmon-watchdog.sh — periodic self-healing checks, run every 15 min by
# netmon-watchdog.timer.
#
# Cheap. Logs one summary line per invocation. Only acts when something is
# wrong. Each check is independent — a failure in one doesn't block others.
#
# Checks:
#   1. Disk hygiene: delete bundles + log files > N days old.
#                    Uploaded bundles go first; un-uploaded only if disk pressure.
#   2. Disk pressure: first a database-free pass (old DB snapshots, then old
#                    collector images + build cache; REL-8), then, if
#                    /var/lib/netmon usage > 85%, an emergency pass that
#                    deletes ALL uploaded bundles regardless of age.
#   3. Upload stall:  if no successful bundle upload in 6h AND there are
#                    pending bundles, restart the collector + log to syslog.
#   4. DB stall:      if postgres unreachable for > 5min, restart it.
#
# Tunable via env (override in systemd unit if needed):
#   NETMON_RETENTION_DAYS         (default 7)
#   NETMON_DISK_PRESSURE_PCT      (default 85)
#   NETMON_UPLOAD_STALL_HOURS     (default 6)
#   NETMON_DB_STALL_MINUTES       (default 5)

set -uo pipefail   # NOT -e: a check failure must not skip the others

# SEC-16: a box its dashboard decommissioned (deleted or refused) does nothing until
# it is reinstalled; install.sh / setup.sh clear the marker.
if [ -e "${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned" ]; then
    echo "netmon: this sensor was decommissioned by its dashboard; nothing to do (reinstall to bring it back)"
    exit 0
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
cd "$REPO_DIR"

RETENTION_DAYS="${NETMON_RETENTION_DAYS:-7}"
DISK_PRESSURE_PCT="${NETMON_DISK_PRESSURE_PCT:-85}"
UPLOAD_STALL_HOURS="${NETMON_UPLOAD_STALL_HOURS:-6}"
DB_STALL_MINUTES="${NETMON_DB_STALL_MINUTES:-5}"

BUNDLES_DIR="/var/lib/netmon/bundles"
# REL-11: the last-success time one upload-stall restart was already spent on.
STALL_MARKER="${NETMON_STATE_DIR:-/var/lib/netmon}/watchdog-stall-restart"

# REL-11: an update, weekly refresh or rollback holds the update lock while it
# recreates the stack and runs its own health check; a restart from here in that
# window fails that check and rolls a good release back. So a restart HOLDS the
# update lock (taken without waiting) for as long as it runs, as the image prune
# above does: 0 restarted, 1 restart failed, 3 an update is running (skipped).
restart_service() {
    local svc="$1"
    if [[ ! -f "$REPO_DIR/lib/update-common.sh" ]]; then
        "${DC[@]}" restart "$svc" >/dev/null 2>&1
        return
    fi
    (
        . "$REPO_DIR/lib/update-common.sh"
        update_lock_take 0 || exit 3
        "${DC[@]}" restart "$svc" >/dev/null 2>&1
    )
}
LOG_DIR="/var/log/netmon"

LOG_TAG="netmon-watchdog"
log() {
    local msg="$*"
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" "$msg"
    fi
    printf '[%s] %s\n' "$(date -Iseconds)" "$msg"
}

if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    DC=(docker compose)
else
    DC=(sudo docker compose)
fi

ACTIONS=0

# ----- 1. Routine disk hygiene -------------------------------------------

prune_old_uploaded() {
    # Get list of uploaded bundle filenames from db, delete the local files
    # whose mtime is older than RETENTION_DAYS.
    if ! "${DC[@]}" ps --status running 2>/dev/null | grep -q netmon-postgres; then
        return 0
    fi
    local uploaded_list
    uploaded_list="$("${DC[@]}" exec -T postgres psql -U netmon -d netmon -t -A -c \
        "SELECT local_path FROM bundle_uploads WHERE uploaded_at IS NOT NULL AND built_at < NOW() - INTERVAL '${RETENTION_DAYS} days';" \
        2>/dev/null)"
    [[ -z "$uploaded_list" ]] && return 0

    local n=0
    while IFS= read -r path; do
        [[ -z "$path" ]] && continue
        if [[ -f "$path" ]]; then
            rm -f "$path"
            n=$((n + 1))
        fi
    done <<< "$uploaded_list"
    if (( n > 0 )); then
        log "pruned $n uploaded bundle(s) older than ${RETENTION_DAYS}d"
        ACTIONS=$((ACTIONS + 1))
    fi
}

prune_old_logs() {
    # Delete log files (NOT collector.log itself — rotation handles that)
    # that haven't been touched in RETENTION_DAYS. Targets the rotated copies
    # like collector.log.1.gz, audit.log.5.gz.
    if [[ ! -d "$LOG_DIR" ]]; then return 0; fi
    local found
    found="$(find "$LOG_DIR" -type f \( -name '*.gz' -o -name '*.1' -o -name '*.2' -o -name '*.3' -o -name '*.4' -o -name '*.5' \) -mtime "+${RETENTION_DAYS}" -print 2>/dev/null)"
    [[ -z "$found" ]] && return 0
    local n
    n="$(printf '%s\n' "$found" | wc -l)"
    echo "$found" | xargs -r sudo rm -f
    log "pruned $n rotated log file(s) older than ${RETENTION_DAYS}d"
    ACTIONS=$((ACTIONS + 1))
}

# ----- 2. Disk-pressure emergency cleanup --------------------------------

disk_pct() {
    df --output=pcent "$1" 2>/dev/null | tail -1 | tr -d ' %'
}

# REL-8 (suite review R4-7): a cleanup that needs no database. The bundle cleanup
# below asks Postgres which bundles were uploaded, and a full disk is what takes
# Postgres (and then dockerd) down, so under pressure this runs first: files,
# then docker. Measures both / and docker's own root.
free_disk_without_db() {
    local root pct worst=0 p
    root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)"
    for p in / "$root" /var/lib/netmon; do
        [[ -e "$p" ]] || continue
        pct="$(disk_pct "$p")"
        [[ "$pct" =~ ^[0-9]+$ ]] && (( pct > worst )) && worst="$pct"
    done
    (( worst >= DISK_PRESSURE_PCT )) || return 0
    log "DISK PRESSURE: ${worst}% used (threshold ${DISK_PRESSURE_PCT}%) — database-free cleanup"

    # Files first: DB snapshots beyond the newest two (they hold the whole DB).
    local snaps n=0 f
    snaps="$(ls -1t /var/lib/netmon/db-snapshots/netmon_*.sql.gz 2>/dev/null || sudo -n ls -1t /var/lib/netmon/db-snapshots/netmon_*.sql.gz 2>/dev/null || true)"
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        rm -f "$f" 2>/dev/null || sudo -n rm -f "$f" 2>/dev/null || continue
        n=$((n + 1))
    done < <(printf '%s\n' "$snaps" | tail -n +3)
    (( n > 0 )) && log "  removed $n old DB snapshot(s), kept the newest 2"

    # Docker: never while an update, refresh or rollback runs (an image it just
    # pulled is not yet the current one), and never the running image or the
    # rollback anchor.
    # The prune HOLDS the update lock (taken without waiting) for as long as it
    # runs, so an update cannot start pulling in the middle of it.
    local removed=""
    if [[ -f "$REPO_DIR/lib/update-common.sh" ]]; then
        removed="$(
            . "$REPO_DIR/lib/update-common.sh"
            update_lock_take 0 || exit 0
            prune_collector_images "$(image_tag_from_env "$REPO_DIR")" "$(state_read "$LKG_FILE")"
            _docker builder prune -f >/dev/null 2>&1 || true
        )"
    fi
    if [[ -n "$removed" ]]; then
        log "  pruned $removed old collector image(s) and the build cache"
    else
        log "  an update, refresh or rollback is running (or the update lock is unavailable); image prune left for the next pass"
    fi
    ACTIONS=$((ACTIONS + 1))
}

emergency_cleanup_if_pressured() {
    [[ -d "$BUNDLES_DIR" ]] || return 0
    local pct
    pct="$(disk_pct "$BUNDLES_DIR")"
    [[ -z "$pct" ]] && return 0
    if (( pct < DISK_PRESSURE_PCT )); then
        return 0
    fi
    log "DISK PRESSURE: /var/lib/netmon at ${pct}% (threshold ${DISK_PRESSURE_PCT}%) — emergency cleanup"

    if "${DC[@]}" ps --status running 2>/dev/null | grep -q netmon-postgres; then
        # Delete ALL uploaded bundles regardless of age.
        local uploaded_list
        uploaded_list="$("${DC[@]}" exec -T postgres psql -U netmon -d netmon -t -A -c \
            "SELECT local_path FROM bundle_uploads WHERE uploaded_at IS NOT NULL;" 2>/dev/null)"
        local n=0
        while IFS= read -r path; do
            [[ -z "$path" ]] && continue
            if [[ -f "$path" ]]; then
                rm -f "$path"
                n=$((n + 1))
            fi
        done <<< "$uploaded_list"
        log "emergency: deleted $n uploaded bundle(s)"
    fi

    # Re-check; if still over, warn loudly (don't touch un-uploaded data).
    pct="$(disk_pct "$BUNDLES_DIR")"
    if [[ -n "$pct" ]] && (( pct >= DISK_PRESSURE_PCT )); then
        log "WARNING: still at ${pct}% after emergency cleanup; manual triage needed"
        log "         un-uploaded bundles are protected — fix the upload path first, then they ship out"
    fi
    ACTIONS=$((ACTIONS + 1))
}

# ----- 3. Upload-stall check ----------------------------------------------

check_upload_stall() {
    if ! "${DC[@]}" ps --status running 2>/dev/null | grep -q netmon-postgres; then
        return 0
    fi
    # Has there been any successful upload in the last UPLOAD_STALL_HOURS? The last
    # success itself (epoch, or "never") identifies the stall: one restart per stall.
    local hours_since last_ok
    hours_since="$("${DC[@]}" exec -T postgres psql -U netmon -d netmon -t -A -c \
        "SELECT COALESCE(EXTRACT(EPOCH FROM (NOW() - MAX(uploaded_at))) / 3600, 9999)::int FROM bundle_uploads WHERE uploaded_at IS NOT NULL;" \
        2>/dev/null | tr -d ' ')"
    [[ -z "$hours_since" ]] && return 0
    last_ok="$("${DC[@]}" exec -T postgres psql -U netmon -d netmon -t -A -c \
        "SELECT COALESCE(EXTRACT(EPOCH FROM MAX(uploaded_at))::bigint::text, 'never') FROM bundle_uploads WHERE uploaded_at IS NOT NULL;" \
        2>/dev/null | tr -d ' ')"
    [[ -z "$last_ok" ]] && last_ok="unknown"
    if (( hours_since < UPLOAD_STALL_HOURS )); then
        return 0
    fi
    # Are there pending uploads queued?
    local pending
    pending="$("${DC[@]}" exec -T postgres psql -U netmon -d netmon -t -A -c \
        "SELECT COUNT(*) FROM bundle_uploads WHERE uploaded_at IS NULL;" 2>/dev/null | tr -d ' ')"
    if [[ -z "$pending" ]] || (( pending == 0 )); then
        # Nothing to upload, so "no recent uploads" is fine. Quiet hours.
        return 0
    fi
    log "UPLOAD STALL: ${hours_since}h since last success, ${pending} bundle(s) pending"
    # REL-11: at most ONE restart per stall (a long outage used to restart the
    # collector every 15 minutes, killing whatever it was doing each time).
    if [[ "$last_ok" != "unknown" && "$(cat "$STALL_MARKER" 2>/dev/null)" == "$last_ok" ]]; then
        log "  already restarted the collector once for this stall (last success ${last_ok}); not again"
        return 0
    fi
    log "  restarting collector to retry (once for this stall)"
    local rc=0
    restart_service collector || rc=$?
    if (( rc == 3 )); then
        log "  an update or rollback is running; not restarting now"
        return 0
    elif (( rc != 0 )); then
        log "  WARN: the restart failed; trying again next pass"
        return 0
    fi
    # Recorded only after a restart that worked, and only for a known last success,
    # so a failed restart or an unreadable database is retried next pass.
    if [[ "$last_ok" != "unknown" ]]; then
        { printf '%s\n' "$last_ok" > "${STALL_MARKER}.tmp" && mv -f "${STALL_MARKER}.tmp" "$STALL_MARKER"; } 2>/dev/null \
            || log "  WARN: could not record the stall restart (disk full?)"
    fi
    ACTIONS=$((ACTIONS + 1))
}

# ----- 4. DB-stall check --------------------------------------------------

# REL-11: honours NETMON_DB_STALL_MINUTES (declared, never read before): postgres is
# restarted only after it has failed pg_isready continuously for that long, re-polled
# within this pass (no state file: this is the last check, and a full disk is exactly
# when postgres dies). A postgres stopped on purpose is started again by the same rule.
check_db_stall() {
    # Each probe is bounded (a hung dockerd must not hang the pass), and so is the
    # whole wait, by the clock rather than by counting sleeps.
    db_ready() { timeout 15 "${DC[@]}" exec -T postgres pg_isready -U netmon -d netmon >/dev/null 2>&1; }
    db_ready && return 0
    local poll="${NETMON_DB_STALL_POLL_SEC:-15}" limit=$(( DB_STALL_MINUTES * 60 )) start=$SECONDS
    [[ "$poll" =~ ^[0-9]+$ ]] && (( poll >= 1 )) || poll=15
    log "DB not ready; re-checking for up to ${DB_STALL_MINUTES} min before restarting it"
    while (( SECONDS - start < limit )); do
        sleep "$poll"
        if db_ready; then
            log "  postgres recovered after $(( SECONDS - start ))s; no restart"
            return 0
        fi
    done
    log "DB STALL: postgres not responding to pg_isready for ${DB_STALL_MINUTES} min — restarting"
    local rc=0
    restart_service postgres || rc=$?
    if (( rc == 3 )); then
        log "  an update or rollback is running; not restarting now"
        return 0
    fi
    (( rc == 0 )) || log "  WARN: the postgres restart failed"
    ACTIONS=$((ACTIONS + 1))
}

# ----- run all checks -----------------------------------------------------

# Tests source this file for its functions only (collector/tests/test_watchdog.py).
if [[ -n "${NETMON_WATCHDOG_FUNCTIONS_ONLY:-}" ]]; then
    return 0 2>/dev/null || exit 0
fi

prune_old_uploaded
prune_old_logs
free_disk_without_db
emergency_cleanup_if_pressured
check_upload_stall
check_db_stall

if (( ACTIONS == 0 )); then
    log "watchdog ok — no action needed"
else
    log "watchdog done — $ACTIONS action(s) taken"
fi
exit 0
