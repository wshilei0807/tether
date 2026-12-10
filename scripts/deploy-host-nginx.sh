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
# Usage: scripts/deploy-host-nginx.sh [--repo DIR]
#
# Environment:
#   COMPOSE_FILE   compose file (default: deploy/docker-compose.host-nginx.yml)
#   ENV_FILE       env file (default: deploy/.env)
#   SERVICES       services to redeploy (default: "server relay")
#   HEALTH_URL     public URL to check after the restart (default: https://tether.tokensrelay.cn)
#   SKIP_BUILD     set to 1 to only recreate (the image is then trusted as-is)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = "--repo" ] && ROOT=$(cd "$2" && pwd)
COMPOSE_FILE=${COMPOSE_FILE:-$ROOT/deploy/docker-compose.host-nginx.yml}
ENV_FILE=${ENV_FILE:-$ROOT/deploy/.env}
SERVICES=${SERVICES:-server relay}
HEALTH_URL=${HEALTH_URL:-https://tether.tokensrelay.cn}
IMAGE=${IMAGE:-tether-server:latest}

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

[ -f "$COMPOSE_FILE" ] || fail "no compose file at $COMPOSE_FILE"
[ -f "$ENV_FILE" ] || fail "no env file at $ENV_FILE (copy deploy/.env.example and fill it in)"

compose() { docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "$@"; }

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

# Compare what is actually running with what was just built. This is the check that catches the
# silent no-op `up -d` described at the top of the file.
stale=()
for svc in $SERVICES; do
  cid=$(compose ps -q "$svc" 2>/dev/null || true)
  if [ -z "$cid" ]; then
    stale+=("$svc")
    continue
  fi
  running=$(docker inspect "$cid" --format '{{.Image}}')
  live=$(docker inspect "$cid" --format '{{.State.Running}}')
  if [ "$running" != "$NEW_ID" ] || [ "$live" != "true" ]; then
    stale+=("$svc")
  fi
done

if [ ${#stale[@]} -gt 0 ]; then
  log "recreating: ${stale[*]}"
  # --force-recreate, not a bare `up -d`: the compose definition has not changed, so Compose would
  # otherwise decide there is nothing to do. Only the stale services are touched, so a live relay
  # is not bounced because the API happened to need redeploying.
  compose up -d --no-deps --force-recreate "${stale[@]}"
else
  log "all services already run $NEW_ID; nothing to recreate"
fi

log "waiting for health"
for _ in $(seq 1 60); do
  ok=1
  for svc in $SERVICES; do
    state=$(compose ps --format '{{.Service}} {{.Health}}' 2>/dev/null | awk -v s="$svc" '$1==s {print $2}')
    [ "$state" = "healthy" ] || ok=0
  done
  [ "$ok" = "1" ] && break
  sleep 2
done

for svc in $SERVICES; do
  cid=$(compose ps -q "$svc" 2>/dev/null || true)
  [ -n "$cid" ] || fail "$svc is not running"
  running=$(docker inspect "$cid" --format '{{.Image}}')
  [ "$running" = "$NEW_ID" ] || fail "$svc still runs $running, expected $NEW_ID"
  health=$(docker inspect "$cid" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}')
  [ "$health" = "healthy" ] || fail "$svc is $health, not healthy"
  log "$svc runs $NEW_ID and is healthy"
done

if [ -n "$HEALTH_URL" ]; then
  log "checking $HEALTH_URL/readyz"
  body=$(curl -fsS --max-time 15 "$HEALTH_URL/readyz") || fail "$HEALTH_URL/readyz is unreachable"
  printf '%s' "$body" | grep -q '"status":"ready"' || fail "/readyz is not ready: $body"
  # A ready control plane with no attached node is up but useless; say so rather than call it done.
  printf '%s' "$body" | grep -q '"database":true' || fail "/readyz reports the database down: $body"
  log "readyz: $body"
fi

log "deployed $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'working tree') as $NEW_ID"
