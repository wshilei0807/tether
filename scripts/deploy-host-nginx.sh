#!/usr/bin/env bash
# Rebuild and redeploy the single-host control plane, then prove the new build is what is running.
#
# Why this exists: `docker compose up -d` compares the compose *configuration*, not the image's
# contents. Rebuilding `tether-server:latest` from new source leaves the compose service definition
# unchanged, so Compose happily keeps the old container running and the deployment silently stays
# on the previous build. That is not a hypothetical — it happened once here, and the only symptom
# was that a fix known to be in the repository was not live. This script compares the running
# container's image id with the freshly built one and recreates on any difference.
#
# It also undoes itself. Detecting a bad deploy and then walking away leaves the broken build
# serving traffic, which is worse than not deploying: the check exists to protect the line, so the
# failure path retags each service's previous image and recreates it. An operator should end up
# either on the new build or on the old one, never on a third state that needs hands at 3am.
#
# Usage: scripts/deploy-host-nginx.sh [--repo DIR]
#
# Environment:
#   COMPOSE_FILE   compose file (default: deploy/docker-compose.host-nginx.yml)
#   ENV_FILE       env file (default: deploy/.env)
#   SERVICES       services to redeploy (default: "server relay")
#   HEALTH_URL     public URL to check after the restart (default: https://tether.tokensrelay.cn)
#   SKIP_BUILD     set to 1 to only recreate (the image is then trusted as-is)
#   MIN_FREE_MB    free space required before building (default: 2048)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = "--repo" ] && ROOT=$(cd "$2" && pwd)
COMPOSE_FILE=${COMPOSE_FILE:-$ROOT/deploy/docker-compose.host-nginx.yml}
ENV_FILE=${ENV_FILE:-$ROOT/deploy/.env}
SERVICES=${SERVICES:-server relay}
HEALTH_URL=${HEALTH_URL:-https://tether.tokensrelay.cn}
IMAGE=${IMAGE:-tether-server:latest}
MIN_FREE_MB=${MIN_FREE_MB:-2048}

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

[ -f "$COMPOSE_FILE" ] || fail "no compose file at $COMPOSE_FILE"
[ -f "$ENV_FILE" ] || fail "no env file at $ENV_FILE (copy deploy/.env.example and fill it in)"

compose() { docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "$@"; }
service_cid() { compose ps -q "$1" 2>/dev/null || true; }
image_of() { docker inspect "$1" --format '{{.Image}}'; }

# The compose file names the image each service runs. If $IMAGE is not that name, this script would
# retag and recreate servers belonging to one project while checking the health of another — which
# is exactly the mistake this guard exists to make impossible, since it once happened while writing
# this script. Refuse rather than guess which one was meant.
for svc in $SERVICES; do
  want=$(compose config 2>/dev/null | awk -v s="$svc" '
    $0 ~ "^  "s":$" {in_svc=1; next}
    in_svc && /^  [a-z]/ {in_svc=0}
    in_svc && $1=="image:" {print $2; exit}')
  if [ -n "$want" ] && [ "$want" != "$IMAGE" ]; then
    fail "$COMPOSE_FILE runs $svc from '$want' but IMAGE=$IMAGE; set IMAGE=$want or point COMPOSE_FILE at the right project"
  fi
done

# Building a Docker image needs room for layers and the build cache. A full disk fails the build
# halfway, which on a shared box also takes out other services, so buy the space back first:
# the build cache is the only thing here that is safe to drop and is usually the largest.
FREE_MB=$(df -Pm "$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /)" | awk 'NR==2 {print $4}')
if [ "${SKIP_BUILD:-0}" != "1" ] && [ "${FREE_MB:-0}" -lt "$MIN_FREE_MB" ]; then
  warn "only ${FREE_MB}MB free, below MIN_FREE_MB=$MIN_FREE_MB; pruning the build cache"
  docker builder prune -f --keep-storage 1GB >/dev/null ||
    fail "could not prune the build cache and there is not enough space to build"
  FREE_MB=$(df -Pm "$(docker info --format '{{.DockerRootDir}}')" | awk 'NR==2 {print $4}')
  log "build cache pruned; ${FREE_MB}MB free"
  [ "$FREE_MB" -ge "$MIN_FREE_MB" ] ||
    fail "still only ${FREE_MB}MB free after pruning; free space outside Docker before deploying"
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  log "building $IMAGE from $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'working tree')"
  compose build server
fi

NEW_ID=$(docker image inspect "$IMAGE" --format '{{.Id}}')
log "image $NEW_ID"

# The image must be able to report its own version before it is allowed near the running service:
# an entrypoint that cannot even answer --version is a broken build, not a deploy problem.
VERSION_OUT=$(docker run --rm --entrypoint /usr/local/bin/tether-server "$IMAGE" --version 2>&1) ||
  fail "$IMAGE cannot answer --version: $VERSION_OUT"
log "image reports: $VERSION_OUT"

# What each service is running right now, remembered so a failed deploy can put it back.
declare -A PREV_IMAGE=()
stale=()
for svc in $SERVICES; do
  cid=$(service_cid "$svc")
  if [ -z "$cid" ]; then
    stale+=("$svc")
    continue
  fi
  PREV_IMAGE["$svc"]=$(image_of "$cid")
  live=$(docker inspect "$cid" --format '{{.State.Running}}')
  if [ "${PREV_IMAGE[$svc]}" != "$NEW_ID" ] || [ "$live" != "true" ]; then
    stale+=("$svc")
  fi
done

if [ ${#stale[@]} -eq 0 ]; then
  log "all services already run $NEW_ID; nothing to recreate"
else
  log "recreating: ${stale[*]}"
  # --force-recreate, not a bare `up -d`: the compose definition has not changed, so Compose would
  # otherwise decide there is nothing to do. Only the stale services are touched, so a live relay
  # is not bounced because the API happened to need redeploying.
  compose up -d --no-deps --force-recreate "${stale[@]}"
fi

wait_healthy() {
  for _ in $(seq 1 60); do
    local ok=1
    for svc in "$@"; do
      state=$(compose ps --format '{{.Service}} {{.Health}}' 2>/dev/null |
        awk -v s="$svc" '$1==s {print $2}')
      [ "$state" = "healthy" ] || ok=0
    done
    [ "$ok" = "1" ] && return 0
    sleep 2
  done
  return 1
}

# Roll a service back to the image it ran before this script touched it. The tag has to be moved
# rather than passed by id: Compose resolves the tag from the file, so pointing `latest` at the
# previous id is what makes `--force-recreate` pick it up again.
rollback_one() {
  local svc=$1 prev=${PREV_IMAGE[$1]:-}
  [ -n "$prev" ] || { warn "$svc had no previous container; nothing to roll back to"; return 1; }
  if ! docker image inspect "$prev" >/dev/null 2>&1; then
    warn "$svc previous image $prev is gone from this host; cannot roll back"
    return 1
  fi
  log "rolling $svc back to $prev"
  docker tag "$prev" "$IMAGE"
  compose up -d --no-deps --force-recreate "$svc"
  local cid
  cid=$(service_cid "$svc")
  [ -n "$cid" ] && [ "$(image_of "$cid")" = "$prev" ]
}

if [ ${#stale[@]} -gt 0 ]; then
  ok=1
  for svc in "${stale[@]}"; do
    wait_healthy "$svc" || ok=0
  done
  if [ "$ok" = "1" ]; then
    for svc in "${stale[@]}"; do
      cid=$(service_cid "$svc")
      [ -n "$cid" ] || { ok=0; continue; }
      [ "$(image_of "$cid")" = "$NEW_ID" ] || { warn "$svc did not come up on $NEW_ID"; ok=0; }
    done
  fi
  if [ "$ok" = "0" ]; then
    warn "the new build did not come up healthy; rolling back"
    rolled=()
    for svc in "${stale[@]}"; do rollback_one "$svc" && rolled+=("$svc"); done
    if [ ${#rolled[@]} -gt 0 ] && wait_healthy "${rolled[@]}"; then
      fail "deploy of $NEW_ID failed; ${rolled[*]} rolled back to the previous image and are healthy again"
    fi
    fail "deploy of $NEW_ID failed and the rollback did not restore health; manual attention needed"
  fi
  for svc in "${stale[@]}"; do
    log "$svc runs $NEW_ID and is healthy"
  done
fi

if [ -n "$HEALTH_URL" ]; then
  log "checking $HEALTH_URL/readyz"
  body=$(curl -fsS --max-time 15 "$HEALTH_URL/readyz") || fail "$HEALTH_URL/readyz is unreachable"
  printf '%s' "$body" | grep -q '"status":"ready"' || fail "/readyz is not ready: $body"
  # A ready control plane with no attached node is up but useless; say so rather than call it done.
  printf '%s' "$body" | grep -q '"database":true' || fail "/readyz reports the database down: $body"
  log "readyz: $body"
fi

log "deployed $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'working tree') as $NEW_ID"
