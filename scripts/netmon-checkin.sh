#!/usr/bin/env bash
# netmon-checkin.sh — outbound dashboard check-in inside the collector container.
# Runs `python -m collector checkin`; if it applied new config (exit 10), restart
# the collector so the new config takes effect. Called every few minutes by
# netmon-checkin.timer. Outbound HTTPS only; opens no inbound path.

set -uo pipefail   # intentionally NOT -e: we must inspect the exit code

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_DIR"

LOG_TAG="netmon-checkin"
APPLIED_VERSION_FILE="/var/lib/netmon/applied-config-version"
log() {
    if command -v logger >/dev/null 2>&1; then
        logger -t "$LOG_TAG" "$*"
    fi
    printf '[%s] %s\n' "$(date -Iseconds)" "$*"
}

mark_config_pending() {
    # The collector records the desired version before asking this host wrapper
    # to recreate it. If recreation fails, remove that acknowledgement so the
    # next check-in reapplies the config and retries the recreate.
    if rm -f "$APPLIED_VERSION_FILE" 2>/dev/null; then
        log "config left pending for retry"
    elif sudo -n rm -f "$APPLIED_VERSION_FILE" 2>/dev/null; then
        log "config left pending for retry"
    else
        log "ERROR: could not mark config pending after recreate failure"
        return 1
    fi
}

# Self-heal a root-owned netmon.env before ANY compose call (mirrors
# ensure_env_readable in scripts/auto-update.sh + rollback.sh). This wrapper is
# the drift ORIGIN: the collector applies a pushed config and — before the
# collector-side ownership fix in checkin.py — rewrote netmon.env as root:root
# 0600, then this wrapper's unprivileged `docker compose` (even the `ps` probe
# below reads env_file while building its project model) failed with
# "permission denied" — so a drifted box silently reports "collector not
# running" and skips check-in forever. chown never touches the 0600 mode.
ENV_FILE="/etc/netmon/netmon.env"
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

if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    DC=(docker compose)
else
    DC=(sudo docker compose)
fi
ensure_env_readable

# SEC-16: the dashboard says this box is DECOMMISSIONED (it was deleted or refused):
# three consecutive check-ins answered 410 { decommissioned: true }, recorded by the
# check-in as a marker file (exit 13). Owner decision (2026-12-08): the box stops AND
# wipes what it holds for the district, so a box left on a shelf holds no district
# secrets. The stop, in order:
#   1. every other NetMon timer and any run of it in flight is stopped (an update or
#      a deep refresh past its own marker check would bring the stack back up);
#   2. the stack goes down WITH its database volume (the snmp_credentials table keeps
#      every working community in plain text), and is checked to be gone;
#   3. the wipe: secret env values blanked, secret state files, the provisioning file
#      (the bootstrap key), hourly bundles and database snapshots (both carry the SNMP
#      credentials) removed, and the analysis radio's Wi-Fi joins left (both backends);
#   4. only when 2 and 3 fully succeeded: every NetMon timer and the sudoers drop-in
#      are removed (install-auto-update.sh --uninstall).
# A step that fails leaves this timer in place, and the next run finishes the stop
# (the marker check below runs first, before the lock and the check-in). A reinstall
# (install.sh / setup.sh clear the marker) is the only way back.
DECOMMISSIONED_MARKER="${NETMON_STATE_DIR:-/var/lib/netmon}/decommissioned"
STATE_DIR="${NETMON_STATE_DIR:-/var/lib/netmon}"
ETC_DIR="${NETMON_ETC_DIR:-/etc/netmon}"
NETMON_ENV="${NETMON_ENV_FILE:-$ETC_DIR/netmon.env}"
DECOMMISSION_STOP_UNITS=(netmon-update netmon-deep-refresh netmon-watchdog netmon-console-poll
                         netmon-wifi-survey netmon-wifi-experience)
as_root() { "$@" 2>/dev/null || sudo -n "$@" 2>/dev/null; }
wipe_pushed_secrets() {
    local failed=0 f
    if [ -f "$NETMON_ENV" ]; then
        as_root sed -i -E 's/^(NETMON_[A-Z0-9_]*(PASSWORD|SECRET|TOKEN|BOOTSTRAP_KEY|COMMUNITIES|CREDENTIAL[A-Z0-9_]*))=.*/\1=/' "$NETMON_ENV" \
            || { log "WARN: could not blank the secrets in $NETMON_ENV"; failed=1; }
    fi
    for f in "$STATE_DIR"/enroll-token "$STATE_DIR"/wifi-profiles.json "$STATE_DIR"/dhcp-targets.json \
             "$STATE_DIR"/dhcp-tls-pins.json "$STATE_DIR"/device-config-targets.json \
             "$STATE_DIR"/device_configs.json "$STATE_DIR"/device-config-redact.key \
             "$ETC_DIR"/snmp.yaml "$ETC_DIR"/provisioning.env "$REPO_DIR"/config/provisioning.env \
             ${NETMON_PROVISIONING_FILE:+"$NETMON_PROVISIONING_FILE"}; do
        # ...and its "<name>.tmp": the collector writes each of these atomically
        # through that sibling, and a write cut off before the rename leaves the
        # credentials there.
        as_root rm -f "$f" "$f.tmp" || { log "WARN: could not remove $f"; failed=1; }
    done
    # Same for the env file's own half-written sibling (the env file itself stays,
    # blanked above).
    as_root rm -f "$NETMON_ENV.tmp" || { log "WARN: could not remove $NETMON_ENV.tmp"; failed=1; }
    # A recursive delete only under a RESOLVED absolute state dir that is not / (an
    # odd NETMON_STATE_DIR override, /./ or a symlink to /, must not aim it anywhere
    # else). A state dir that is not there has nothing to clear.
    local sd=""
    case "$STATE_DIR" in
        /?*) if as_root test -d "$STATE_DIR"; then
                 sd="$(as_root realpath -e -- "$STATE_DIR")" || sd=""
                 case "$sd" in
                     /?*) as_root rm -rf "$sd"/bundles "$sd"/db-snapshots \
                              || { log "WARN: could not remove the bundles and database snapshots"; failed=1; } ;;
                     *) log "WARN: refusing to clear bundles under the state dir '$STATE_DIR' ('$sd')"; failed=1 ;;
                 esac
             fi ;;
        *) log "WARN: refusing to clear bundles under the state dir '$STATE_DIR'"; failed=1 ;;
    esac
    # The analysis radio's joins, NetworkManager or networkd (lib/wifi.sh).
    if [ -f "$REPO_DIR/lib/wifi.sh" ]; then
        ( for _lib in common.sh paths.sh envfile.sh wifi.sh; do
              [ -f "$REPO_DIR/lib/$_lib" ] && . "$REPO_DIR/lib/$_lib"
          done
          wifi_leave_all ) >/dev/null 2>&1 || { log "WARN: could not leave the Wi-Fi networks"; failed=1; }
    fi
    # wifi_leave_all is best-effort by design (it ignores its own failures), so check
    # the result, and count a check that could not run as a failure too:
    #   - NetworkManager, when it is running, holds no netmon-wifi-* connection;
    #   - no keyfile, supplicant config or networkd .network file of ours is left;
    #   - no wpa_supplicant of ours still runs (it holds the PSK in memory).
    # Output is captured, never piped into grep -q (under pipefail an early grep exit
    # would turn a leftover into a miss).
    local wifi_left="" rc d glob
    local nm_state="" nm_rc=0
    if command -v nmcli >/dev/null 2>&1; then
        nm_state="$(nmcli -t -f RUNNING general 2>/dev/null)" || nm_rc=$?
        # nmcli exits 8 when NetworkManager is not running: nothing is loaded in it.
        if [ "$nm_rc" -ne 0 ] && [ "$nm_rc" -ne 8 ]; then
            log "WARN: could not ask NetworkManager whether it is running"; failed=1
        fi
    fi
    if [ "$nm_rc" -eq 0 ] && [ "$nm_state" = running ]; then
        if ! wifi_left="$(nmcli -t -f NAME con show 2>/dev/null)"; then
            log "WARN: could not list the NetworkManager connections"; failed=1
        elif [[ $'\n'"$wifi_left" == *$'\n'netmon-wifi-* ]]; then
            log "WARN: a netmon-wifi NetworkManager connection is still there"; failed=1
        fi
    fi
    for d in "${NETMON_NM_KEYFILE_DIR:-/etc/NetworkManager/system-connections}|netmon-wifi-*.nmconnection" \
             "${NETMON_WPA_RUN_DIR:-/run/netmon-wifi}|netmon-wifi-*.conf" \
             "${NETMON_NETWORKD_RUN_DIR:-/run/systemd/network}|05-netmon-wifi-*.network"; do
        glob="${d##*|}"; d="${d%|*}"
        as_root test -d "$d" || continue
        if ! wifi_left="$(as_root find "$d" -maxdepth 1 -name "$glob" -print)"; then
            log "WARN: could not look for netmon-wifi files in $d"; failed=1
        elif [ -n "$wifi_left" ]; then
            log "WARN: a netmon-wifi keyfile, supplicant config or network file is still there ($d)"; failed=1
        fi
    done
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f -- 'wpa_supplicant.*netmon-wifi-' >/dev/null 2>&1; rc=$?
        case "$rc" in
            0) log "WARN: a netmon-wifi wpa_supplicant is still running"; failed=1 ;;
            1) ;;
            *) log "WARN: could not look for a running netmon-wifi wpa_supplicant"; failed=1 ;;
        esac
    fi
    [ "$failed" -eq 0 ] && log "pushed credentials wiped (SNMP, Wi-Fi, DHCP and device logins, tokens, keys, bundles, snapshots)"
    return "$failed"
}
# The database volume, by ownership evidence only: the name netmon-postgres mounts
# at its data dir. No label search (com.docker.compose.volume holds only the key, so
# it matches other projects' postgres-data) and no guessed project names (Codex
# SEC16-09). Prints the name (or nothing: no such container); fails when docker
# could not answer, so an unknown is never mistaken for "no volume".
db_volume_from_container() {
    local id
    id="$(as_root docker ps -aq --filter 'name=^netmon-postgres$')" || return 1
    [ -n "$id" ] || return 0
    as_root docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}{{.Name}}{{end}}{{end}}' "$id"
}
# The database volume's name as THIS compose project resolves it (project name,
# .env and all): the name `down -v` itself would remove. Compose only warns when an
# in-use volume survives `down -v` (Codex SEC16-12), so the name is verified after.
compose_db_volume() {
    local cfg
    cfg="$(timeout 60 "${DC[@]}" config 2>/dev/null)" || return 1
    # The top-level volumes: block, its postgres-data: entry, and that entry's own
    # name: (any indent width; a line no deeper than the entry ends it).
    awk '/^volumes:/ {v=1; next}
         v && /^[^ ]/ {v=0}
         v && !p && /^ +postgres-data: *$/ {p=1; match($0, /^ */); ind=RLENGTH; next}
         p { match($0, /^ */); if (RLENGTH <= ind) p=0 }
         p && /^ +name:/ {gsub(/["'"'"']/, "", $2); print $2; exit}' <<< "$cfg"
}
decommission_box() {
    local failed=0 u left v all mounted project_vol recorded="" vol_names vol_record="$STATE_DIR/decommission-volume"
    log "DECOMMISSIONED by the dashboard: stopping and wiping this sensor"
    for u in "${DECOMMISSION_STOP_UNITS[@]}"; do
        as_root systemctl stop "$u.timer" "$u.service" >/dev/null || true
    done
    # Before the teardown, while netmon-postgres can still say what it mounts. The
    # name is recorded (and read back) first, so a retry after the container is gone
    # still knows it; a failure here stops before anything is torn down.
    if ! mounted="$(db_volume_from_container)"; then
        log "WARN: docker could not say which volume holds the database; not stopping yet"
        log "the stop did not finish; this timer stays, and the next run tries again"
        return 1
    fi
    if ! project_vol="$(compose_db_volume)" || [ -z "$project_vol" ]; then
        log "WARN: docker compose could not say which volume holds the database; not stopping yet"
        log "the stop did not finish; this timer stays, and the next run tries again"
        return 1
    fi
    if as_root test -e "$vol_record"; then
        recorded="$(as_root cat "$vol_record")" || {
            log "WARN: could not read $vol_record"; log "the stop did not finish; this timer stays, and the next run tries again"; return 1; }
    fi
    vol_names="$(printf '%s\n%s\n%s\n' "$recorded" "$mounted" "$project_vol" | sed '/^$/d' | sort -u)"
    if [ -n "$vol_names" ] && [ "$vol_names" != "$recorded" ]; then
        if ! as_root sh -c 'printf "%s\n" "$1" > "$2.tmp" && mv -f "$2.tmp" "$2"' _ "$vol_names" "$vol_record" \
            || [ "$(as_root cat "$vol_record")" != "$vol_names" ]; then
            log "WARN: could not record the database volume in $vol_record; not stopping yet"
            log "the stop did not finish; this timer stays, and the next run tries again"
            return 1
        fi
    fi
    if ! timeout 180 "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1; then
        log "WARN: docker compose down failed; removing the containers directly"
        as_root docker rm -f -v netmon-collector netmon-postgres netmon-checkin-oneshot >/dev/null || true
    fi
    # The database volume (the snmp_credentials table) must be gone: `docker rm -v`
    # keeps NAMED volumes, and a down that timed out may not have reached it.
    for v in $vol_names; do
        as_root docker volume rm -f "$v" >/dev/null || true
    done
    if ! all="$(as_root docker volume ls -q)"; then
        log "WARN: docker did not list its volumes, so the database volume may still be there"
        failed=1
    else
        # Each name verified gone leaves the record at once: only the names still
        # present are kept, so no deleted name waits for a NEW volume to take it.
        local still=""
        for v in $vol_names; do
            if [[ $'\n'"$all"$'\n' == *$'\n'"$v"$'\n'* ]]; then
                log "WARN: the NetMon database volume $v is still there"
                failed=1; still="${still:+$still$'\n'}$v"
            fi
        done
        if [ -z "$still" ]; then
            as_root rm -f "$vol_record" || { log "WARN: could not clear $vol_record"; failed=1; }
        elif ! as_root sh -c 'printf "%s\n" "$1" > "$2.tmp" && mv -f "$2.tmp" "$2"' _ "$still" "$vol_record"; then
            log "WARN: could not update $vol_record"; failed=1
        fi
    fi
    if ! left="$(timeout 60 "${DC[@]}" ps -aq 2>/dev/null)"; then
        log "WARN: docker did not answer, so the stack may still be up"
        failed=1
    elif [ -n "$left" ]; then
        log "WARN: NetMon containers are still there after the stop"
        failed=1
    fi
    wipe_pushed_secrets || failed=1
    if [ "$failed" -ne 0 ]; then
        log "the stop did not finish; this timer stays, and the next run tries again"
        return 1
    fi
    if [ -x "$REPO_DIR/scripts/install-auto-update.sh" ]; then
        "$REPO_DIR/scripts/install-auto-update.sh" --uninstall 2>&1 \
            | while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done || true
    fi
    as_root rm -f "$vol_record" || true
    log "this sensor is stopped and wiped; reinstall it to bring it back"
}
if [ -e "$DECOMMISSIONED_MARKER" ]; then
    # A stop that did not finish (this timer still fires): finish it.
    decommission_box || exit 1
    exit 0
fi

# Host actions left over from an earlier cycle: a request the box never drained
# (it rebooted between the check-in that queued it and the drain), or an action a
# reboot or kill cut short (host-action.sh's in-flight record). Picked up on any
# successful check-in, not only on the next exit 12 — which may never come.
HOST_ACTION_REQUEST="/var/lib/netmon/host-action-request"
HOST_ACTION_INFLIGHT="/var/lib/netmon/host-action-inflight"
# Every host-action.sh call goes through here: none at all in a cycle that could not
# take the lock (see below), and never with the lock's fd 8 (a long-lived child of
# the drain must not hold the check-in lock after we exit).
HOST_ACTIONS_OK=1
host_action() {
    [ -n "$HOST_ACTIONS_OK" ] || return 3
    [ -x "$REPO_DIR/scripts/host-action.sh" ] || return 4
    "$REPO_DIR/scripts/host-action.sh" "$@" 8>&-
}
drain_leftover_host_actions() {
    [ -s "$HOST_ACTION_REQUEST" ] || [ -s "$HOST_ACTION_INFLIGHT" ] || return 0
    [ -n "$HOST_ACTIONS_OK" ] || return 0
    # An update (exit 11) may still be pulling / rebuilding / health-checking; a
    # reboot or rebuild queued alongside it waits for the next check-in.
    # (REL-8: the update lock also covers the weekly refresh and a manual run.)
    if systemctl is-active --quiet netmon-update.service 2>/dev/null \
            || { [ -f "$REPO_DIR/lib/update-common.sh" ] && ( . "$REPO_DIR/lib/update-common.sh"; ! update_lock_free ); }; then
        log "leftover host action found; waiting — an update is in progress"
        # Date what was queued now, so its age is its own when it is finally drained.
        host_action --stamp >/dev/null 2>&1
        return 0
    fi
    log "leftover host action found; draining"
    host_action --drain-leftover 2>&1 \
        | while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done || true
}

# One check-in (or host action) at a time. The timer's oneshot already serialises
# itself, but a manual check-in or host-action.sh run beside it would let the queue
# be appended to while a drain rewrites it. The same lock host-action.sh takes
# when an operator runs it (see its _take_lock: created 0666, opened read-only,
# never replaced). FAILS OPEN: the check-in is the box's only line to the dashboard,
# so a lock that cannot be opened must never stop it (a root-made lock the service
# user can't open would otherwise silence the box for good) — it runs unlocked, as
# every check-in did before this lock existed. Children that could outlive us (the
# host-action drain) get 8>&-.
CHECKIN_LOCK="${NETMON_LOCK_DIR:-/run/lock}/netmon-checkin.lock"
open_checkin_lock() {
    [ -e "$CHECKIN_LOCK" ] || ( umask 000; : >> "$CHECKIN_LOCK" ) 2>/dev/null
    { exec 8<"$CHECKIN_LOCK"; } 2>/dev/null
}
if command -v flock >/dev/null 2>&1; then
    # Self-heal an unreadable lock (someone made it 0600 as root) the way
    # ensure_env_readable heals the env file: the service user has NOPASSWD sudo.
    if open_checkin_lock || { sudo -n chmod 0666 "$CHECKIN_LOCK" 2>/dev/null && open_checkin_lock; }; then
        # 540 s, under the unit's 600 s TimeoutStartSec, so a long update makes this
        # run skip cleanly instead of being killed as a failed unit.
        if ! flock -w 540 8; then
            log "another check-in, host action or update is still running after 9 minutes; skipping"
            exit 0
        fi
        # host-action.sh runs inside this lock: it must not try to take it again.
        export NETMON_CHECKIN_LOCKED=1
    else
        # Check in anyway (the heartbeat matters most) but run NO host action this
        # cycle: unlocked, a drain could take a live action for an interrupted one.
        # They stay queued for a cycle that gets the lock.
        log "WARN: cannot open ${CHECKIN_LOCK}; checking in, but running no host actions this cycle"
        HOST_ACTIONS_OK=""
    fi
fi

# REL-11: the check-in is the box's line to the dashboard even when its data side
# is broken. Probed AFTER the lock: an update or rollback holding it may have
# recreated the collector meanwhile. With the collector running, check in through
# it (exec); otherwise in a one-off container of the same image, with no deps (so a
# stopped or broken postgres does not block it). The one-off never builds: if the
# image is not on the box, there is nothing to run, and the box skips.
ONESHOT_NAME="netmon-checkin-oneshot"   # must not contain "netmon-collector" (the probes grep it)
if "${DC[@]}" ps --status running 2>/dev/null | grep -q netmon-collector; then
    CHECKIN_CMD=("${DC[@]}" exec -T collector python -m collector checkin)
else
    # The exact image compose runs for the collector (docker-compose.yml:
    # ghcr.io/…/netmon-collector:${NETMON_IMAGE_TAG:-stable}), never `config --images`,
    # which also lists postgres in no fixed order (review). With the image present
    # locally, `compose run` has nothing to pull and nothing to build.
    img="$( . "$REPO_DIR/lib/update-common.sh" 2>/dev/null || exit 0
            t="$(image_tag_from_env "$REPO_DIR")"; collector_image_ref "${t:-stable}" )"
    image_present() {
        [ -n "$img" ] || return 1
        docker image inspect "$img" >/dev/null 2>&1 || sudo -n docker image inspect "$img" >/dev/null 2>&1
    }
    if ! image_present; then
        log "collector not running and its image ${img:-?} is not on this box; skipping check-in"
        exit 0
    fi
    log "collector not running; checking in from a one-off container"
    docker rm -f "$ONESHOT_NAME" >/dev/null 2>&1 || sudo -n docker rm -f "$ONESHOT_NAME" >/dev/null 2>&1 || true
    CHECKIN_CMD=("${DC[@]}" run --rm -T --no-deps --name "$ONESHOT_NAME" -e NETMON_CHECKIN_ONESHOT=1 collector checkin)
fi

# Recreate the collector so it loads the new env: the collector ALONE (--no-deps).
# Postgres shares netmon.env, so a dependency-inclusive `up` would also recreate it
# on every config push now that the push writes NETMON_CONFIG_VERSION (review);
# postgres picks up its own settings at the next full `up` (an update). The
# collector waits for its database itself (REL-11), so a broken database no longer
# costs it its start; a postgres that is merely stopped is started, never recreated.
recreate_collector() {
    "${DC[@]}" up -d --no-build --force-recreate --no-deps collector >/dev/null 2>&1 || return 1
    if ! "${DC[@]}" ps --status running 2>/dev/null | grep -q netmon-postgres; then
        # --no-recreate: creates a postgres container that is missing, starts a
        # stopped one, never recreates an existing one (`start` cannot create).
        log "postgres is not running; starting it"
        "${DC[@]}" up -d --no-build --no-recreate --no-deps postgres >/dev/null 2>&1             || log "WARN: could not start postgres"
    fi
    return 0
}

# Date whatever is already queued BEFORE this check-in can append, so a request
# left from an earlier cycle (or an old box's stuck one) keeps its own age. If that
# fails, tell the drain how many lines were already there: undated, they are
# treated as old (they expire), never dated by this check-in's append.
if [ -n "$HOST_ACTIONS_OK" ] && [ -s "$HOST_ACTION_REQUEST" ]; then
    if ! host_action --stamp >/dev/null 2>&1; then
        backlog="$(grep -c '[^[:space:]]' "$HOST_ACTION_REQUEST" 2>/dev/null)"
        [[ "$backlog" =~ ^[0-9]+$ ]] || backlog=999999
        export NETMON_BACKLOG_LINES="$backlog"
        log "WARN: could not date the ${backlog} queued host action(s); they are treated as old and expire"
    fi
fi

out="$("${CHECKIN_CMD[@]}" 2>&1)"
rc=$?
while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done <<< "$out"

# Record the times NOW, whatever the exit code: an update (11) or a failed check-in
# leaves without a drain, and NETMON_BACKLOG_LINES (set above when the pre-check-in
# stamp failed) dies with this run. Dates what this check-in appended and, with that
# backlog count, marks the older undated lines as unknown age — durably, before the
# next check-in can append again.
[ -s "$HOST_ACTION_REQUEST" ] && host_action --stamp >/dev/null 2>&1

if [ "$rc" = "10" ]; then
    # MUST recreate, not restart: the collector reads its config from the
    # process environment that compose injects from env_file at CREATE time.
    # `docker compose restart` reuses the existing container, so a rewritten
    # netmon.env is NOT picked up. `up -d --force-recreate` rebuilds the
    # container with the new environment.
    log "config changed; recreating collector to load new env"
    if recreate_collector; then
        log "collector recreated"
    else
        log "collector recreate FAILED"
        mark_config_pending || true
        exit 1
    fi
    drain_leftover_host_actions
    exit 0
elif [ "$rc" = "11" ]; then
    # Dashboard queued an "update". 11 implies the config-recreate of 10, so
    # first apply any config pushed this cycle, then hand the CODE update to
    # netmon-update.service — which has the privileges, the 30-min timeout, and
    # the post-update healthcheck + auto-rollback. We must NOT run the update
    # inline: it rebuilds the very stack our `compose exec ... checkin` just used.
    log "dashboard requested update; recreating collector, then triggering auto-update"
    if recreate_collector; then
        log "collector recreated (any pushed config applied)"
    else
        log "collector recreate FAILED"
        mark_config_pending || true
    fi
    if systemctl list-unit-files netmon-update.service 2>/dev/null | grep -q netmon-update; then
        if [ "$(id -u)" = "0" ]; then
            START_UPDATE=(systemctl start --no-block netmon-update.service)
        else
            START_UPDATE=(sudo systemctl start --no-block netmon-update.service)
        fi
        if "${START_UPDATE[@]}"; then
            log "netmon-update.service started (git pull + rebuild + healthcheck/rollback)"
        else
            log "could not start netmon-update.service; running auto-update.sh inline"
            "$REPO_DIR/scripts/auto-update.sh" 2>&1 \
                | while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done || true
        fi
    else
        log "netmon-update.service not installed; running auto-update.sh inline"
        "$REPO_DIR/scripts/auto-update.sh" 2>&1 \
            | while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done || true
    fi
    exit 0
elif [ "$rc" = "12" ]; then
    # Dashboard queued a HOST-LEVEL action (restart/rebuild/reboot/rollback) the
    # in-container agent recorded to /var/lib/netmon/host-action-request. 12
    # implies the config-recreate of 10, so apply any pushed config first, then
    # hand the action(s) to scripts/host-action.sh (the host-side allow-list).
    log "host action requested; recreating collector, then draining host-action queue"
    if recreate_collector; then
        log "collector recreated (any pushed config applied)"
    else
        log "collector recreate FAILED"
        mark_config_pending || true
    fi
    if [ -z "$HOST_ACTIONS_OK" ]; then
        log "host action not run this cycle (no lock); it stays queued"
    elif [ -x "$REPO_DIR/scripts/host-action.sh" ]; then
        host_action --drain 2>&1 \
            | while IFS= read -r ln; do [ -n "$ln" ] && log "  $ln"; done || true
    else
        log "scripts/host-action.sh missing; cannot run host action"
    fi
    exit 0
elif [ "$rc" = "13" ]; then
    decommission_box || exit 1
    exit 0
elif [ "$rc" = "0" ]; then
    log "check-in ok"
    drain_leftover_host_actions
    exit 0
else
    log "check-in failed (rc=$rc)"
    exit 1
fi
