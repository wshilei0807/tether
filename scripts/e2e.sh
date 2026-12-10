#!/usr/bin/env bash
# End-to-end smoke test: control plane + sharing node + consumer client, no real provider.
#
# Spins up its own control plane, node and client on isolated ports, using scripts/fake_upstream.py
# as the provider. Exercises the real path: gateway -> session ticket -> QUIC -> node -> upstream,
# then asserts billing was recorded and the guard/monitor report a healthy line.
#
# Usage: scripts/e2e.sh [--keep]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
API_PORT=${API_PORT:-18910}
# Second control plane replica, used to prove cross-replica ticket delivery (LISTEN/NOTIFY).
API2_PORT=${API2_PORT:-18912}
RELAY_PORT=${RELAY_PORT:-14910}
NODE_PORT=${NODE_PORT:-15910}
GW_PORT=${GW_PORT:-18911}
# A second consumer gateway forced onto the relay, so the fallback data path is exercised too.
RELAY_GW_PORT=${RELAY_GW_PORT:-18913}
UPSTREAM_PORT=${UPSTREAM_PORT:-19910}
DB_URL=${DB_URL:-postgres://tether:tether@127.0.0.1:55432/tether}
KEEP=${1:-}

WORK=$(mktemp -d /tmp/tether-e2e.XXXXXX)
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$KEEP" != "--keep" ]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }

wait_http() {
  local url=$1 name=$2
  for _ in $(seq 1 100); do
    if curl -fsS -m 1 "$url" >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  fail "$name did not become ready ($url)"
}

cd "$ROOT"

# Every port below is fixed, so a leftover process from an earlier run would make this run test
# something other than the code under test. Refuse to start instead of silently reusing it: a stale
# fixture on the upstream port once let the whole script pass while its own fixture had crashed.
log "checking that the e2e ports are free"
for port in "$API_PORT" "$API2_PORT" "$RELAY_PORT" "$((RELAY_PORT + 1))" \
  "$NODE_PORT" "$GW_PORT" "$RELAY_GW_PORT" "$UPSTREAM_PORT"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    fail "port $port is already in use; stop the process that owns it (or set the *_PORT env vars) and rerun"
  fi
done

log "building binaries"
cargo build --quiet -p tether-server -p tether-node -p tether-client

log "starting fake upstream on :$UPSTREAM_PORT"
python3 scripts/fake_upstream.py "$UPSTREAM_PORT" >"$WORK/upstream.log" 2>&1 &
UPSTREAM_PID=$!
PIDS+=("$UPSTREAM_PID")
# The pid in the readiness reply must be the pid we started. Otherwise the fixture died (a port
# conflict, a syntax error) and something else is answering on its port.
upstream_pid=""
for _ in $(seq 1 50); do
  upstream_pid=$(curl -fsS -m 1 "http://127.0.0.1:$UPSTREAM_PORT/__ping" 2>/dev/null |
    python3 -c 'import sys,json;print(json.load(sys.stdin)["pid"])' 2>/dev/null || true)
  [ "$upstream_pid" = "$UPSTREAM_PID" ] && break
  kill -0 "$UPSTREAM_PID" 2>/dev/null || break
  sleep 0.2
done
if [ "$upstream_pid" != "$UPSTREAM_PID" ]; then
  echo "--- upstream.log ---" >&2; cat "$WORK/upstream.log" >&2
  fail "the fake upstream did not come up on :$UPSTREAM_PORT (expected pid $UPSTREAM_PID, got '${upstream_pid:-none}')"
fi

log "starting control plane on :$API_PORT"
TETHER_HTTP_ADDR="127.0.0.1:$API_PORT" \
TETHER_RELAY_ADDR="127.0.0.1:$RELAY_PORT" \
TETHER_RELAY_PUBLIC="127.0.0.1:$RELAY_PORT" \
TETHER_JWT_SECRET="e2e-secret-not-for-production" \
TETHER_DATABASE_URL="$DB_URL" \
TETHER_DB_POOL=4 \
TETHER_OPEN_REGISTRATION=true \
TETHER_TRUST_PROXY=true \
RUST_LOG=info \
  ./target/debug/tether-server >"$WORK/server.log" 2>&1 &
PIDS+=($!)
wait_http "http://127.0.0.1:$API_PORT/healthz" "control plane"

# A second replica on the same database. The node and the client attach to different replicas, so
# every ticket the consumer requests from replica B has to reach a node attached to replica A.
log "starting a second control plane replica on :$API2_PORT"
TETHER_HTTP_ADDR="127.0.0.1:$API2_PORT" \
TETHER_RELAY_ADDR="127.0.0.1:$((RELAY_PORT + 1))" \
TETHER_RELAY_PUBLIC="127.0.0.1:$RELAY_PORT" \
TETHER_JWT_SECRET="e2e-secret-not-for-production" \
TETHER_DATABASE_URL="$DB_URL" \
TETHER_DB_POOL=4 \
TETHER_OPEN_REGISTRATION=true \
TETHER_TRUST_PROXY=true \
RUST_LOG=info \
  ./target/debug/tether-server >"$WORK/server2.log" 2>&1 &
PIDS+=($!)
wait_http "http://127.0.0.1:$API2_PORT/healthz" "second control plane"

API="http://127.0.0.1:$API_PORT"
email="e2e$(date +%s%N)@example.com"
reg=$(curl -fsS -m 60 -X POST "$API/api/v1/auth/register" -H 'content-type: application/json' \
  -d "{\"email\":\"$email\",\"password\":\"hunter2hunter2\"}")
TOKEN=$(printf '%s' "$reg" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
ACCOUNT=$(printf '%s' "$reg" | python3 -c 'import sys,json;print(json.load(sys.stdin)["account"]["id"])')
log "registered $email"

# Login throttle: a wrong password must be rejected, and three of them must ban the source. The
# e2e server runs with TETHER_TRUST_PROXY=true so this block can present a distinct `X-Forwarded-For`
# and avoid banning loopback, which the rest of the script logs in from.
log "login throttle: three failures ban the source"
# A fresh source per run: the throttle table lives in Postgres and survives between runs, so a fixed
# address would arrive already banned on the second run.
BAD_IP="198.18.$((RANDOM % 200)).$((RANDOM % 250 + 2))"
OTHER_IP="198.19.$((RANDOM % 200)).$((RANDOM % 250 + 2))"
TYPO_IP="198.20.$((RANDOM % 200)).$((RANDOM % 250 + 2))"
for i in 1 2 3; do
  code=$(curl -sS -m 30 -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/login" \
    -H 'content-type: application/json' -H "x-forwarded-for: $BAD_IP" \
    -d "{\"email\":\"$email\",\"password\":\"wrong-password-$i\"}")
  [ "$code" = "401" ] || fail "failed login $i should be 401, got $code"
done
code=$(curl -sS -m 30 -o /dev/null -D "$WORK/banned.hdr" -w '%{http_code}' \
  -X POST "$API/api/v1/auth/login" -H 'content-type: application/json' \
  -H "x-forwarded-for: $BAD_IP" \
  -d "{\"email\":\"$email\",\"password\":\"hunter2hunter2\"}")
[ "$code" = "429" ] || fail "the correct password must still be refused while banned, got $code"
grep -qi '^retry-after:' "$WORK/banned.hdr" || fail "a 429 from the throttle must carry Retry-After"
# A different source is unaffected, which is what makes the ban per-source rather than global.
code=$(curl -sS -m 30 -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/login" \
  -H 'content-type: application/json' -H "x-forwarded-for: $OTHER_IP" \
  -d "{\"email\":\"$email\",\"password\":\"hunter2hunter2\"}")
[ "$code" = "200" ] || fail "another source should still be able to log in, got $code"
# A successful login clears the counter, so two typos then a success must not ban the source.
for i in 1 2; do
  curl -sS -m 30 -o /dev/null -X POST "$API/api/v1/auth/login" \
    -H 'content-type: application/json' -H "x-forwarded-for: $TYPO_IP" \
    -d "{\"email\":\"$email\",\"password\":\"typo-$i\"}"
done
code=$(curl -sS -m 30 -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/login" \
  -H 'content-type: application/json' -H "x-forwarded-for: $TYPO_IP" \
  -d "{\"email\":\"$email\",\"password\":\"hunter2hunter2\"}")
[ "$code" = "200" ] || fail "a success after two typos must be accepted, got $code"
code=$(curl -sS -m 30 -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/login" \
  -H 'content-type: application/json' -H "x-forwarded-for: $TYPO_IP" \
  -d "{\"email\":\"$email\",\"password\":\"typo-3\"}")
[ "$code" = "401" ] || fail "the counter must restart after a success, got $code"

node=$(curl -fsS -m 60 -X POST "$API/api/v1/nodes" -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"name":"e2e-node","markup_micro":0}')
NODE_ID=$(printf '%s' "$node" | python3 -c 'import sys,json;print(json.load(sys.stdin)["node"]["id"])')
NODE_TOKEN=$(printf '%s' "$node" | python3 -c 'import sys,json;print(json.load(sys.stdin)["node_token"])')
log "created node $NODE_ID"

cat >"$WORK/tetherd.toml" <<EOF
server = "$API"
node_id = "$NODE_ID"
token = "$NODE_TOKEN"
listen_port = $NODE_PORT
public_endpoints = ["127.0.0.1:$NODE_PORT"]
heartbeat_secs = 2

[[providers]]
id = "anthropic"
models = ["claude-sonnet-4-5"]
max_concurrency = 4
auth_header = "x-api-key"
[providers.upstream]
kind = "http"
base_url = "http://127.0.0.1:$UPSTREAM_PORT"
api_key = "fake-key"
header = "x-api-key"

[[providers]]
id = "openai"
models = ["gpt-5"]
max_concurrency = 4
auth_header = "authorization"
[providers.upstream]
kind = "http"
base_url = "http://127.0.0.1:$UPSTREAM_PORT"
api_key = "fake-key"
header = "authorization"
EOF

log "starting sharing node"
./target/debug/tetherd --config "$WORK/tetherd.toml" >"$WORK/node.log" 2>&1 &
PIDS+=($!)

log "waiting for the node to attach"
for _ in $(seq 1 100); do
  online=$(curl -fsS -m 30 "$API/api/v1/nodes" -H "authorization: Bearer $TOKEN" |
    python3 -c 'import sys,json;print(sum(1 for n in json.load(sys.stdin)["nodes"] if n["online"]))')
  [ "$online" -ge 1 ] && break
  sleep 0.2
done
[ "${online:-0}" -ge 1 ] || fail "node never came online"

# Point the consumer at replica B while the node is attached to replica A.
API2="http://127.0.0.1:$API2_PORT"
cat >"$WORK/client.toml" <<EOF
server = "$API2"
token = "$TOKEN"
account = "$ACCOUNT"
email = "$email"
port = $GW_PORT
EOF
chmod 600 "$WORK/client.toml"

log "starting consumer gateway on :$GW_PORT"
TETHER_CLIENT_STATE="$WORK/client.toml" \
TETHER_GUARD=off \
TETHER_HEALTH_INTERVAL_SECS=5 \
TETHER_DIRECT_TIMEOUT_MS=2000 \
RUST_LOG=info,tether=debug \
  ./target/debug/tether serve >"$WORK/client.log" 2>&1 &
PIDS+=($!)
wait_http "http://127.0.0.1:$GW_PORT/health" "gateway"

log "waiting for the first successful probe"
for _ in $(seq 1 100); do
  state=$(curl -fsS -m 30 "http://127.0.0.1:$GW_PORT/link" |
    python3 -c 'import sys,json;print(json.load(sys.stdin)["state"])')
  [ "$state" = "healthy" ] && break
  sleep 0.2
done
[ "$state" = "healthy" ] || fail "link never became healthy (see $WORK/client.log)"

# Regression: the probe used to skip the direct path whenever `fresh` was set, so every probe
# reported the relay and the cached link then pinned all traffic to the relay. The node advertises
# 127.0.0.1 here, so a correct ladder must land on `direct` (or `reverse`), never `relay`.
line=$(curl -fsS -m 30 "http://127.0.0.1:$GW_PORT/link" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["line"])')
[ "$line" = "primary" ] || fail "probe should report a direct line (primary), got $line"

log "anthropic non-streaming"
resp=$(curl -fsS -m 60 -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$resp" | grep -q "Hello from the shared node" || fail "unexpected body: $resp"

log "anthropic streaming"
stream=$(curl -fsS -m 60 -N -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$stream" | grep -q "text_delta" || fail "stream had no deltas"

log "openai chat completions"
resp=$(curl -fsS -m 60 -X POST "http://127.0.0.1:$GW_PORT/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d '{"model":"gpt-5","messages":[{"role":"user","content":"ping"}]}')
printf '%s' "$resp" | grep -q '"pong"' || fail "unexpected body: $resp"

log "requests reuse the direct path"
last_path=$(curl -fsS -m 30 "http://127.0.0.1:$GW_PORT/status" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["last_path"])')
[ "$last_path" = "direct" ] || fail "expected direct path for requests, got $last_path"

# The relay is the last-resort data path, and a fallback that has never been run is not a fallback.
# A second gateway on its own port is forced past direct and reverse so the real relay data path —
# including streaming — is carried end to end, and the line reports `degraded` rather than `primary`.
log "the relay fallback carries traffic when direct and reverse are unavailable"
cat >"$WORK/client-relay.toml" <<EOF
server = "$API2"
token = "$TOKEN"
account = "$ACCOUNT"
email = "$email"
port = $RELAY_GW_PORT
EOF
chmod 600 "$WORK/client-relay.toml"

TETHER_CLIENT_STATE="$WORK/client-relay.toml" \
TETHER_GUARD=off \
TETHER_FORCE_RELAY=1 \
TETHER_HEALTH_INTERVAL_SECS=5 \
RUST_LOG=info,tether=debug \
  ./target/debug/tether serve >"$WORK/client-relay.log" 2>&1 &
PIDS+=($!)
wait_http "http://127.0.0.1:$RELAY_GW_PORT/health" "relay gateway"

for _ in $(seq 1 100); do
  rstate=$(curl -fsS -m 30 "http://127.0.0.1:$RELAY_GW_PORT/link" |
    python3 -c 'import sys,json;print(json.load(sys.stdin)["state"])')
  [ "$rstate" = "healthy" ] && break
  sleep 0.2
done
[ "$rstate" = "healthy" ] || fail "relay link never became healthy (see $WORK/client-relay.log)"

rline=$(curl -fsS -m 30 "http://127.0.0.1:$RELAY_GW_PORT/link" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["line"])')
[ "$rline" = "degraded" ] || fail "a relayed line must report degraded, got $rline"

resp=$(curl -fsS -m 60 -X POST "http://127.0.0.1:$RELAY_GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$resp" | grep -q "Hello from the shared node" || fail "relay body: $resp"

rpath=$(curl -fsS -m 30 "http://127.0.0.1:$RELAY_GW_PORT/status" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["last_path"])')
[ "$rpath" = "relay" ] || fail "expected the request to travel over the relay, got $rpath"

stream=$(curl -fsS -m 60 -N -X POST "http://127.0.0.1:$RELAY_GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$stream" | grep -q "text_delta" || fail "relay stream had no deltas"

log "the consumer's ticket came from the other replica"
# Which replica holds the node's control socket, and which one the client talks to.
n1=$(curl -fsS -m 30 "http://127.0.0.1:$API_PORT/readyz" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["nodes_attached"])')
n2=$(curl -fsS -m 30 "http://127.0.0.1:$API2_PORT/readyz" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["nodes_attached"])')
[ "$n1" = "1" ] && [ "$n2" = "0" ] ||
  fail "expected the node on replica A only, got A=$n1 B=$n2"

# The client is configured against replica B, but the node's control channel is on replica A, so a
# successful request proves the ticket crossed replicas through LISTEN/NOTIFY.
if ! grep -q "ticket received" "$WORK/node.log"; then
  echo "--- node.log ---" >&2; cat "$WORK/node.log" >&2
  fail "node never received a ticket from the other replica"
fi
if ! grep -q "cross-replica notify listener ready" "$WORK/server2.log"; then
  echo "--- server2.log ---" >&2; cat "$WORK/server2.log" >&2
  fail "second replica never started its notify listener"
fi

log "billing recorded"
sleep 1
ledger=$(curl -fsS -m 30 "$API/api/v1/billing/history" -H "authorization: Bearer $TOKEN")
printf '%s' "$ledger" | python3 -c '
import sys, json
rows = json.load(sys.stdin).get("entries") or []
sys.exit(0 if len(rows) >= 3 else 1)
' || fail "expected at least 3 ledger rows, got: $ledger"

log "balance was debited"
balance=$(curl -fsS -m 30 "$API/api/v1/billing/summary" -H "authorization: Bearer $TOKEN" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["balance_micro"])')
[ "$balance" -lt 5000000 ] || fail "balance did not decrease: $balance"

log "switching the link off fails closed"
curl -fsS -m 60 -X POST "http://127.0.0.1:$GW_PORT/link" -H 'content-type: application/json' \
  -d '{"enabled":false}' >/dev/null
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
[ "$code" = "503" ] || fail "expected 503 with the link off, got $code"

log "switching the link back on recovers"
curl -fsS -m 60 -X POST "http://127.0.0.1:$GW_PORT/link" -H 'content-type: application/json' \
  -d '{"enabled":true}' >/dev/null
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
[ "$code" = "200" ] || fail "expected 200 after switching the link back on, got $code"

log "the consumer's network identity does not reach the provider"
# These are what a proxy or CDN in front of the consumer would add. If any of them survives the
# tunnel, the provider learns the consumer's real address and the line stops meaning anything.
# The legacy `x-hive-*` / `x-veil-*` names are included because a consumer can still run a client
# built before the rename; the stripping has to cover both generations.
resp=$(curl -fsS -m 60 -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -H 'x-forwarded-for: 203.0.113.9' \
  -H 'x-real-ip: 203.0.113.9' \
  -H 'forwarded: for=203.0.113.9' \
  -H 'true-client-ip: 203.0.113.9' \
  -H 'x-hive-gateway-token: leaked' \
  -H 'x-veil-model: leaked' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$resp" | python3 -c '
import sys, json
seen = json.load(sys.stdin).get("seen_headers") or {}
leaked = [h for h in ("x-forwarded-for", "x-real-ip", "forwarded", "true-client-ip",
                      "x-hive-gateway-token", "x-veil-model") if h in seen]
if leaked:
    print("leaked: " + ", ".join(leaked), file=sys.stderr)
    sys.exit(1)
# The API contract headers must still arrive, or stripping was too aggressive.
if "content-type" not in seen:
    print("content-type was stripped; header filtering is too broad", file=sys.stderr)
    sys.exit(1)
' || fail "consumer network identity leaked through the tunnel: $resp"

log "a client newer than the tested ceiling is held, not broken"
# 2.1.0 is above the default tested ceiling (2.0.14). The request must still succeed, and the
# gateway must record it so the user is told to hold the update rather than only logging it.
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -H 'user-agent: claude-cli/2.1.0 (external, cli)' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
[ "$code" = "200" ] || fail "a newer client must be allowed through, got $code"

held=$(curl -fsS -m 30 "http://127.0.0.1:$GW_PORT/status" |
  python3 -c 'import sys,json;s=json.load(sys.stdin);print(s["update_should_be_held"], (s.get("claude_held_versions") or [{}])[0].get("version"))')
[ "$held" = "True 2.1.0" ] || fail "expected the held version 2.1.0 to be recorded, got '$held'"

log "an explicitly blocked client version is refused with a reason, without a restart"
TETHER_CLIENT_STATE="$WORK/client.toml" ./target/debug/tether claude block 2.0.12 --reason "test: known breakage" >/dev/null
# The running gateway re-reads the policy from the state file, so the block must take effect on the
# next request. If this fails, a user who blocks a broken version keeps being served it.
body=$(curl -s -m 30 -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -H 'user-agent: claude-cli/2.0.12 (external, cli)' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
printf '%s' "$body" | grep -q "test: known breakage" ||
  fail "blocked version should be refused with its reason, got: $body"

log "the block can be removed again just as live"
TETHER_CLIENT_STATE="$WORK/client.toml" ./target/debug/tether claude unblock 2.0.12 >/dev/null
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$GW_PORT/v1/messages" \
  -H 'content-type: application/json' \
  -H 'user-agent: claude-cli/2.0.12 (external, cli)' \
  -d '{"model":"claude-sonnet-4-5","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}')
[ "$code" = "200" ] || fail "unblocked version should be served again, got $code"

# ---- operator-delivered guard hosts -----------------------------------------
# The list is additive: a host the operator pushes must end up in the effective block list, and the
# built-in provider hosts must still be there. A control plane that could shrink the list would be a
# single point of failure for the whole "no accidental direct egress" property.
log "the operator-delivered guard host list is additive and reaches the client"
# Promote this run's account to admin. The e2e server does not set TETHER_ADMIN_EMAIL, and the admin
# surface is exactly what this block is testing; the promotion mirrors what that variable does at
# registration. psql runs inside whichever local Postgres container is serving DB_URL, so the script
# does not depend on a client package or on one particular container name.
pg_container() {
  local port="${DB_URL##*:}"; port="${port%%/*}"
  local c
  for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
    if docker port "$c" 2>/dev/null | grep -q ":$port\b"; then echo "$c"; return 0; fi
  done
  return 1
}
PG_CONTAINER=$(pg_container) || \
  fail "cannot find a Postgres container publishing port ${DB_URL##*:} (set DB_URL or start one)"
docker exec "$PG_CONTAINER" psql -U tether -d tether -q -c \
  "UPDATE accounts SET role = 'admin' WHERE id = '$ACCOUNT'" >/dev/null 2>&1 || \
  fail "cannot promote the e2e account to admin (container $PG_CONTAINER)"
# The role is baked into the bearer token, so a new token is needed after the promotion.
TOKEN=$(curl -fsS -m 30 -X POST "$API/api/v1/auth/login" -H 'content-type: application/json' \
  -d "{\"email\":\"$email\",\"password\":\"hunter2hunter2\"}" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

# The revision is persistent, so the assertion is on the *increment*: an absolute value would only
# pass on a fresh database and would hide a write path that forgot to bump it.
before_rev=$(curl -fsS -m 30 "$API/api/v1/guard/hosts" -H "authorization: Bearer $TOKEN" |
  python3 -c 'import sys,json;print(json.load(sys.stdin)["revision"])')

code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X PUT "$API/api/v1/admin/guard/hosts" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"hosts":["pushed.example","API.Anthropic.com","*.wildcard.example","not a host"]}')
[ "$code" = "200" ] || fail "an admin must be able to push guard hosts, got $code"
pushed=$(curl -fsS -m 30 "$API/api/v1/guard/hosts" -H "authorization: Bearer $TOKEN" |
  python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["revision"], ",".join(sorted(d["hosts"])))')
[ "$pushed" = "$((before_rev + 1)) api.anthropic.com,pushed.example" ] ||
  fail "the delivered list should be normalised, sanitised and bump the revision from $before_rev, got '$pushed'"

# A non-admin must not be able to write it, or any user could widen the block for everyone. The node
# token is not an account token at all, so it must be refused outright.
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -X PUT "$API/api/v1/admin/guard/hosts" \
  -H "authorization: Bearer $NODE_TOKEN" -H 'content-type: application/json' \
  -d '{"hosts":["evil.example"]}')
[ "$code" = "401" ] || [ "$code" = "403" ] || fail "a non-admin must not push guard hosts, got $code"

# The client caches the list in its state file and unions it with the built-in one. The gateway is
# already running, so this exercises the CLI's own fetch + persist path, which is what `tether guard
# sync` is for; the running gateway picked the list up at start-up.
TETHER_CLIENT_STATE="$WORK/client.toml" ./target/debug/tether guard sync >/dev/null ||
  fail "tether guard sync failed"
effective=$(TETHER_CLIENT_STATE="$WORK/client.toml" ./target/debug/tether guard hosts)
printf '%s' "$effective" | grep -q "pushed.example" ||
  fail "the delivered host did not reach the effective list: $effective"
printf '%s' "$effective" | grep -q "api.anthropic.com" ||
  fail "the built-in hosts must survive a delivered list: $effective"

log "the availability history records probes and reports a window"
hist=$(curl -fsS -m 30 "http://127.0.0.1:$GW_PORT/line/history" |
  python3 -c '
import sys, json
h = json.load(sys.stdin)
recs = h.get("records") or []
wins = h.get("windows") or []
if not recs:
    print("no probe records", file=sys.stderr); sys.exit(1)
if not any(w["seconds"] == 3600 and w["probes"] > 0 for w in wins):
    print("no populated 1h window", file=sys.stderr); sys.exit(1)
day = next(w for w in wins if w["seconds"] == 86400)
print("records", len(recs), "day", day["availability"])
')
printf '%s' "$hist" | grep -q "^records" || fail "unexpected history payload: $hist"

log "the diagnostics endpoint answers in the same shape as tether doctor"
curl -fsS -m 60 "http://127.0.0.1:$GW_PORT/diagnostics" |
  python3 -c '
import sys, json
d = json.load(sys.stdin)
for key in ("egress", "dns", "interference"):
    if key not in d:
        print("missing " + key, file=sys.stderr); sys.exit(1)
print("ok")
' >/dev/null || fail "the diagnostics endpoint is missing a section"

log "PASS"
