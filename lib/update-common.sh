# lib/update-common.sh — what auto-update.sh, rollback.sh, weekly-deep-refresh.sh,
# host-action.sh and lib/lifecycle.sh share about moving a box between releases
# (REL-8, suite review R4-1 / C4-1 / R4-3 / R4-5 / R4-7).
#
#   * ONE lock for update, weekly refresh and rollback, so two of them can never
#     reset git or recreate containers at the same time.
#   * The CI-image gate: a box runs only an image CI published for that exact
#     commit (ghcr.io/adoty-sbcss/netmon-collector:<sha>). A local build happens
#     only on a box whose env file sets NETMON_ALLOW_LOCAL_BUILD=1 (a site that
#     cannot reach ghcr.io), and the box reports which kind it runs.
#   * Commits that failed their post-update check on this box are remembered and
#     not tried again.
#   * Image pruning that keeps the current image and the rollback anchor.
#
# Every function is best-effort about privileges the same way the callers are:
# direct when it can, `sudo -n` when it must. Paths can be moved for tests with
# NETMON_STATE_DIR, NETMON_LOCK_DIR, NETMON_ENV_FILE and NETMON_COLLECTOR_IMAGE.
#
# Sourced, never executed. Defines no `log`: callers bring their own.

[[ -n "${_NETMON_UPDATE_COMMON_SH:-}" ]] && return 0
_NETMON_UPDATE_COMMON_SH=1

NETMON_STATE_DIR="${NETMON_STATE_DIR:-/var/lib/netmon}"
NETMON_ENV_FILE="${NETMON_ENV_FILE:-/etc/netmon/netmon.env}"
# The image CI publishes (build-collector.yml). docker-compose.yml names the same
# repository; collector/tests/test_update_gate.py pins the two together.
NETMON_COLLECTOR_IMAGE="${NETMON_COLLECTOR_IMAGE:-ghcr.io/adoty-sbcss/netmon-collector}"
UPDATE_LOCK_FILE="${NETMON_LOCK_DIR:-/run/lock}/netmon-update.lock"
LKG_FILE="$NETMON_STATE_DIR/last-known-good-sha"
CURRENT_SHA_STATE="$NETMON_STATE_DIR/current-sha"
FAILED_SHAS_FILE="$NETMON_STATE_DIR/failed-shas"
IMAGE_SOURCE_FILE="$NETMON_STATE_DIR/image-source"
# REL-9: main's tip as of the last fetch, reported at check-in so the dashboard
# can choose the canary's next release without asking GitHub itself.
MAIN_TIP_FILE="$NETMON_STATE_DIR/main-tip"
FAILED_SHAS_KEEP=50
# A commit is refused after this many failed post-update checks on this box within
# FAILED_SHA_DAYS. Two, not one: a single blip (a dashboard deploy restarting at
# 03:00) must not blacklist a good release; a real defect fails both times.
FAILED_SHA_STRIKES="${NETMON_FAILED_SHA_STRIKES:-2}"
FAILED_SHA_DAYS="${NETMON_FAILED_SHA_DAYS:-7}"
REFUSED_SINCE_FILE="$NETMON_STATE_DIR/update-refused-since"
# The lock is "already held" only when the caller says so on its command line
# (auto-update.sh starting rollback.sh, or re-executing itself). Never through the
# environment: an exported flag reaches every grandchild, including a queued
# rollback drained by a check-in, which would then run unlocked mid-update.
UPDATE_LOCK_HELD=0

# docker as the caller can run it: directly when this account may use the socket
# (root, or in the docker group), else through passwordless sudo. A first install
# has just added the user to the group, which this session does not have yet;
# lib/docker.sh's `dc` makes the same choice for compose.
# DOCKER_TIMEOUT=<seconds> bounds the call. `timeout` cannot run a shell function,
# so it is applied here, around the real command.
_docker() {
    local t=()
    [[ -n "${DOCKER_TIMEOUT:-}" ]] && t=(timeout "$DOCKER_TIMEOUT")
    if [[ "$(id -u)" -eq 0 ]] || id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        "${t[@]}" docker "$@"
    else
        "${t[@]}" sudo -n docker "$@"
    fi
}

# The collector tag compose runs (the repo-root .env auto-update writes), or empty.
# Never fails: callers run under set -euo pipefail, and a fresh checkout has no .env.
image_tag_from_env() {
    local dir="${1:-.}" v=""
    if [[ -f "$dir/.env" ]]; then
        v="$(grep -E '^NETMON_IMAGE_TAG=' "$dir/.env" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
    fi
    printf '%s' "${v//[$'\r\n\t ']/}"
}

# --- small helpers ---------------------------------------------------------

# Write $2 to state file $1 (one line), directly or through passwordless sudo.
state_write() {
    local f="$1" v="$2"
    { printf '%s\n' "$v" >"$f"; } 2>/dev/null && return 0
    printf '%s\n' "$v" | sudo -n tee "$f" >/dev/null 2>&1
}
# First line of state file $1, or empty.
state_read() {
    local f="$1" v=""
    if [[ -r "$f" ]]; then
        v="$(head -n1 "$f" 2>/dev/null || true)"
    else
        v="$(sudo -n head -n1 "$f" 2>/dev/null || true)"
    fi
    v="${v%$'\r'}"
    v="${v#"${v%%[![:space:]]*}"}"     # trim leading
    v="${v%"${v##*[![:space:]]}"}"     # and trailing whitespace; keep inner spaces
    printf '%s' "$v"
}
is_full_sha() { [[ "${1:-}" =~ ^[0-9a-f]{40}$ ]]; }

# Last value of KEY in the env file, unquoted. Empty when absent or unreadable.
netmon_env_value() {
    local text=""
    if [[ -r "$NETMON_ENV_FILE" ]]; then
        text="$(cat "$NETMON_ENV_FILE" 2>/dev/null || true)"
    else
        text="$(sudo -n cat "$NETMON_ENV_FILE" 2>/dev/null || true)"
    fi
    printf '%s\n' "$text" | { grep -E "^$1=" || true; } | tail -1 | cut -d= -f2- | tr -d "\"'[:space:]"
}

# True only when this box is explicitly allowed to build the collector itself.
# The environment wins (a first install has no env file yet), then the env file.
#
# local_build_allowed: never while the box is pinned to a release by digest
# (REL-9). A digest pin names the exact bytes the fleet must run; a box that cannot
# fetch them waits, rather than building something else. Not keyed on the commit
# being built: a checkout and an image tag can disagree mid-update (Codex review),
# so ANY digest pin turns local builds off. (The optional argument is ignored.)
local_build_allowed() {
    digest_pin_set && return 1
    local v="${NETMON_ALLOW_LOCAL_BUILD:-}"
    [[ -n "$v" ]] || v="$(netmon_env_value NETMON_ALLOW_LOCAL_BUILD)"
    case "${v,,}" in 1|true|yes|on) return 0 ;; esac
    return 1
}

# --- the one lock ----------------------------------------------------------

# update_lock_take [wait-seconds]
#   0  this process holds the update lock (or its caller passed --lock-held)
#   1  another update, refresh or rollback holds it
#   2  the lock file cannot be opened at all
# Holds fd 6 for the life of the process (host-action.sh uses 9 for its own lock). Opened read-only and created once with
# umask 000, never re-created: the same rules as the check-in lock, so a root run
# and a service-user run can both open it (fs.protected_regular).
update_lock_take() {
    [[ "$UPDATE_LOCK_HELD" == "1" ]] && return 0
    command -v flock >/dev/null 2>&1 || return 2
    if [[ ! -e "$UPDATE_LOCK_FILE" ]]; then
        ( umask 000; : >>"$UPDATE_LOCK_FILE" ) 2>/dev/null \
            || sudo -n sh -c "umask 000; : >>'$UPDATE_LOCK_FILE'" 2>/dev/null || true
    fi
    if ! { exec 6<"$UPDATE_LOCK_FILE"; } 2>/dev/null; then
        sudo -n chmod 0666 "$UPDATE_LOCK_FILE" 2>/dev/null || return 2
        { exec 6<"$UPDATE_LOCK_FILE"; } 2>/dev/null || return 2
    fi
    flock -w "${1:-0}" 6 || return 1
    UPDATE_LOCK_HELD=1
    return 0
}
# Is the update lock free right now? (Tries it on its own fd, 7, in a subshell.)
update_lock_free() {
    [[ -e "$UPDATE_LOCK_FILE" ]] || return 0
    command -v flock >/dev/null 2>&1 || return 0
    ( { exec 7<"$UPDATE_LOCK_FILE"; } 2>/dev/null || exit 0; flock -n 7 )
}

# --- the CI-image gate -----------------------------------------------------

collector_image_ref() { printf '%s:%s' "$NETMON_COLLECTOR_IMAGE" "$1"; }

# Was this local image pulled from the registry (it has a registry digest), as
# opposed to built on this box under the same name? A compose build tags its
# result with the compose `image:` name, so the name alone cannot tell.
image_is_from_registry() {
    local n
    n="$(_docker image inspect --format '{{len .RepoDigests}}' "$(collector_image_ref "$1")" 2>/dev/null || echo 0)"
    [[ "$n" =~ ^[0-9]+$ ]] && (( n > 0 ))
}

# REL-9: the image digest pinned for a commit. The dashboard reads the digest of
# CI's :<sha> image from the registry when it pins a release and pushes
# "<sha>@sha256:<hex>" (update_image_digest -> NETMON_UPDATE_IMAGE_DIGEST). It is
# bound to that one commit: a rollback, a recovery or a rebuild of any OTHER commit
# never sees it, and a digest left behind by an older pin is ignored. Prints the
# digest (sha256:<hex>) and returns 0 only when the env pins one for <sha>.
pinned_digest_for() {
    local want="$1" v
    v="${NETMON_UPDATE_IMAGE_DIGEST:-}"
    [[ -n "$v" ]] || v="$(netmon_env_value NETMON_UPDATE_IMAGE_DIGEST)"
    [[ "$v" =~ ^([0-9a-f]{40})@(sha256:[0-9a-f]{64})$ ]] || return 1
    [[ "${BASH_REMATCH[1]}" == "$want" ]] || return 1
    printf '%s' "${BASH_REMATCH[2]}"
}

# Is the box pinned to a release by digest at all (a well-formed value)?
digest_pin_set() {
    local v="${NETMON_UPDATE_IMAGE_DIGEST:-}"
    [[ -n "$v" ]] || v="$(netmon_env_value NETMON_UPDATE_IMAGE_DIGEST)"
    [[ "$v" =~ ^[0-9a-f]{40}@sha256:[0-9a-f]{64}$ ]]
}

# Does the local image <ref> carry the registry digest <digest> among its
# RepoDigests? (A box that also pulled the :stable alias holds a second digest for
# the same image, so this tests every entry, not the first.)
image_has_digest() {
    local d
    for d in $(_docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$1" 2>/dev/null); do
        [[ "$d" == *"@${2}" ]] && return 0
    done
    return 1
}

# The digest-pinned half of ci_image_fetch: pull exactly <digest> and give it the
# commit's tag, which is what compose runs. Offline, an image already here with that
# digest is used. Never the tag alone: a re-published :<sha> is not what was pinned.
ci_image_fetch_digest() {
    local sha="$1" digest="$2" ref byd out
    ref="$(collector_image_ref "$sha")"
    byd="${NETMON_COLLECTOR_IMAGE}@${digest}"
    image_has_digest "$ref" "$digest" && return 0
    if DOCKER_TIMEOUT=600 _docker pull --quiet "$byd" >/dev/null 2>&1 \
            || _docker image inspect --format '{{.Id}}' "$byd" >/dev/null 2>&1; then
        if _docker tag "$byd" "$ref" >/dev/null 2>&1; then
            return 0
        fi
        IMAGE_FAIL_KIND="unreachable"     # the bytes are here; tagging them failed
        return 1
    fi
    if out="$(DOCKER_TIMEOUT=120 _docker manifest inspect "$byd" 2>&1)"; then
        IMAGE_FAIL_KIND="unreachable"
    elif printf '%s' "$out" | grep -qiE 'no such manifest|manifest unknown'; then
        IMAGE_FAIL_KIND="missing"
    else
        IMAGE_FAIL_KIND="unreachable"
    fi
    return 1
}

# ci_image_fetch <sha>: make the CI image for <sha> available locally.
#   0  pulled now, or already here from an earlier pull (registry digest present)
#   1  not available; IMAGE_FAIL_KIND says why: "missing" (CI has not published
#      that commit: still running, failed, or not a main commit) or "unreachable"
#      (the registry could not be asked)
ci_image_fetch() {
    local sha="$1" ref out digest
    ref="$(collector_image_ref "$sha")"
    IMAGE_FAIL_KIND=""
    if digest="$(pinned_digest_for "$sha")"; then
        ci_image_fetch_digest "$sha" "$digest"
        return
    fi
    if DOCKER_TIMEOUT=600 _docker pull --quiet "$ref" >/dev/null 2>&1; then
        return 0
    fi
    # Offline, but pulled on an earlier night: still CI's image.
    if image_is_from_registry "$sha"; then
        return 0
    fi
    # (inside `if`: callers run under set -e, where a failed assignment exits)
    if out="$(DOCKER_TIMEOUT=120 _docker manifest inspect "$ref" 2>&1)"; then
        IMAGE_FAIL_KIND="unreachable"     # it exists; the pull itself failed
    elif printf '%s' "$out" | grep -qiE 'no such manifest|manifest unknown'; then
        IMAGE_FAIL_KIND="missing"         # only on a positive answer from the registry
    else
        IMAGE_FAIL_KIND="unreachable"
    fi
    return 1
}

# Which kind of image the RUNNING collector is: "ci <digest>" when its image came
# from the registry, "local-build" when it was built here (no registry digest).
# Read from the container, not from the path a script took: the old weekly
# refresh rebuilt under the CI tag on every box, so the path lies on day one.
# running_image_source [sha]: <sha> is the commit the container now runs (the
# update's target), which may not be current-sha yet; defaults to current-sha.
running_image_source() {
    local img digest
    img="$(_docker inspect --format '{{.Image}}' netmon-collector 2>/dev/null || true)"
    [[ -n "$img" ]] || { printf 'unknown'; return 0; }
    # A box that also pulled the :stable alias holds two digests for one image;
    # report the pinned one when it is among them, else the first.
    local all pin cur
    all="$(_docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$img" 2>/dev/null || true)"
    cur="${1:-}"
    [[ -n "$cur" ]] || cur="$(state_read "$CURRENT_SHA_STATE" 2>/dev/null || true)"
    digest="$(printf '%s' "$all" | awk '{print $1}')"
    if [[ -n "$cur" ]] && pin="$(pinned_digest_for "$cur")" && [[ " $all" == *"@${pin} "* ]]; then
        digest="x@${pin}"
    fi
    if [[ -n "$digest" ]]; then printf 'ci %s' "${digest##*@}"; else printf 'local-build'; fi
}
record_image_source() { state_write "$IMAGE_SOURCE_FILE" "$(running_image_source "${1:-}")" || true; }

# --- commits that failed here ----------------------------------------------

failed_shas_text() { cat "$FAILED_SHAS_FILE" 2>/dev/null || sudo -n cat "$FAILED_SHAS_FILE" 2>/dev/null || true; }
# Failed checks recorded for <sha> in the last FAILED_SHA_DAYS.
sha_strikes() {
    is_full_sha "$1" || { printf 0; return 0; }
    local since; since="$(date -u -d "-${FAILED_SHA_DAYS} days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo 0000)"
    failed_shas_text | awk -v s="$1" -v t="$since" '$1 == s && $2 >= t { n++ } END { print n + 0 }'
}
# Refuse <sha>? Only after FAILED_SHA_STRIKES recent failures.
sha_failed_here() { (( $(sha_strikes "$1") >= FAILED_SHA_STRIKES )); }
# mark_sha_failed <sha> <reason words…> — one line "<sha> <iso time> <reason>",
# newest last, bounded to the last FAILED_SHAS_KEEP.
mark_sha_failed() {
    local sha="$1"; shift
    is_full_sha "$sha" || return 0
    local line prior=""
    line="$sha $(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown) ${*//[$'\n\r']/ }"
    prior="$(failed_shas_text | tail -n $((FAILED_SHAS_KEEP - 1)))"
    local text
    if [[ -n "$prior" ]]; then text="$prior"$'\n'"$line"; else text="$line"; fi
    { printf '%s\n' "$text" >"$FAILED_SHAS_FILE"; } 2>/dev/null \
        || printf '%s\n' "$text" | sudo -n tee "$FAILED_SHAS_FILE" >/dev/null 2>&1 || true
}
# When <sha> was marked failed (for messages), or empty.
sha_failed_when() { failed_shas_text | awk -v s="$1" '$1 == s { w = $2 } END { print w }'; }

# --- how long the box has been refusing ------------------------------------
# A box that refuses night after night (registry blocked, a pin on a commit with
# no image) must not sit amber forever: callers escalate after a few days.
refused_since() {   # epoch seconds of the first refusal in this streak (recorded now if none)
    local was; was="$(state_read "$REFUSED_SINCE_FILE")"
    if [[ "$was" =~ ^[0-9]+$ ]]; then printf '%s' "$was"; return 0; fi
    was="$(date +%s)"; state_write "$REFUSED_SINCE_FILE" "$was" || true; printf '%s' "$was"
}
refused_clear() {
    [[ -e "$REFUSED_SINCE_FILE" ]] || return 0
    rm -f "$REFUSED_SINCE_FILE" 2>/dev/null || sudo -n rm -f "$REFUSED_SINCE_FILE" 2>/dev/null || true
}

# --- pruning ---------------------------------------------------------------

# prune_collector_images <keep-sha>... — remove local collector images (and the
# pre-REL-3 netmon/collector names) other than the given commits' and the one the
# running collector uses, then dangling layers. Kept by image ID, so another tag
# of a kept image survives. Never forces.
prune_collector_images() {
    local keep_ids=" " sha id ref removed=0
    for sha in "$@"; do
        [[ -n "$sha" ]] || continue
        id="$(_docker image inspect --format '{{.Id}}' "$(collector_image_ref "$sha")" 2>/dev/null || true)"
        [[ -n "$id" ]] && keep_ids+="$id "
    done
    id="$(_docker inspect --format '{{.Image}}' netmon-collector 2>/dev/null || true)"
    [[ -n "$id" ]] && keep_ids+="$id "
    while read -r ref id; do
        [[ -z "$ref" || "$ref" == *"<none>"* ]] && continue
        [[ "$keep_ids" == *" $id "* ]] && continue
        if _docker image rm "$ref" >/dev/null 2>&1; then
            removed=$((removed + 1))
        fi
    done < <(
        _docker image ls "$NETMON_COLLECTOR_IMAGE" --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null || true
        _docker image ls netmon/collector --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null || true
    )
    _docker image prune -f >/dev/null 2>&1 || true
    printf '%s' "$removed"
}
