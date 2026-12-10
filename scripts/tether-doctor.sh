#!/usr/bin/env bash
# tether-doctor.sh — read-only self-check for a Tether client install.
#
# Equivalent to `tether doctor` but usable before the binary is on PATH, from a support ticket, or
# on a machine where the user cannot log in. It never changes system state: no firewall edits, no
# DNS changes, no route changes. Every check prints PASS / WARN / FAIL and the script exits non-zero
# only when a check that should work is broken.
#
# Usage:
#   ./scripts/tether-doctor.sh                 # check the local install
#   TETHER_SERVER=https://tether.example.com ./scripts/tether-doctor.sh
#   TETHER_CLIENT_STATE=/etc/tether/client.toml ./scripts/tether-doctor.sh
#
# Environment:
#   TETHER_BIN            path to the tether binary (default: `tether` on PATH, else ./target/release/tether)
#   TETHER_SERVER         control plane URL to probe when the state file has none
#   TETHER_CLIENT_STATE   state file (default: $XDG_CONFIG_HOME/tether/client.toml)
#   TETHER_GUARD_HOSTS    comma separated provider hosts to resolve
#   TETHER_CURL_TIMEOUT   per-request timeout in seconds (default 5)

set -u

CURL_TIMEOUT="${TETHER_CURL_TIMEOUT:-5}"
fail=0

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
warn() { printf '  \033[33mWARN\033[0m  %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; fail=1; }
info() { printf '        %s\n' "$1"; }

section() { printf '\n%s\n' "$1"; }

# ---------------------------------------------------------------------------
# 1. Binary
# ---------------------------------------------------------------------------
section "binary"

if [ -n "${TETHER_BIN:-}" ] && [ -x "$TETHER_BIN" ]; then
  BIN="$TETHER_BIN"
elif [ -n "${TETHER_BIN:-}" ] && [ -x "$TETHER_BIN" ]; then
  BIN="$TETHER_BIN"
elif command -v tether >/dev/null 2>&1; then
  BIN="$(command -v tether)"
elif [ -x "./target/release/tether" ]; then
  BIN="./target/release/tether"
elif [ -x "./target/debug/tether" ]; then
  BIN="./target/debug/tether"
else
  BIN=""
fi

if [ -z "$BIN" ]; then
  bad "tether binary not found (set TETHER_BIN or install it)"
else
  pass "tether binary: $BIN"
  version="$("$BIN" --version 2>/dev/null | head -n1)"
  [ -n "$version" ] && info "$version"
fi

# ---------------------------------------------------------------------------
# 2. Configuration / state file
# ---------------------------------------------------------------------------
section "configuration"

STATE="${TETHER_CLIENT_STATE:-${TETHER_CLIENT_STATE:-${XDG_CONFIG_HOME:-$HOME/.config}/tether/client.toml}}"
if [ -f "$STATE" ]; then
  pass "state file: $STATE"
  perms="$(stat -c '%a' "$STATE" 2>/dev/null || stat -f '%Lp' "$STATE" 2>/dev/null || echo '?')"
  case "$perms" in
    600|400) info "permissions $perms (ok)" ;;
    *) warn "permissions $perms (should be 600; the file holds a token)" ;;
  esac
  # Read the server without sourcing the file (it is TOML, not shell).
  cfg_server="$(sed -n 's/^[[:space:]]*server[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' "$STATE" | head -n1)"
  [ -n "$cfg_server" ] && info "server: $cfg_server"
else
  warn "no state file at $STATE (run \`tether login --server <url>\`)"
  cfg_server=""
fi

SERVER="${TETHER_SERVER:-${cfg_server:-}}"
SERVER="${SERVER%/}"
case "$SERVER" in
  http://*|https://*) : ;;
  "") : ;;
  *) SERVER="https://$SERVER" ;;
esac

# ---------------------------------------------------------------------------
# 3. Control plane reachability
# ---------------------------------------------------------------------------
section "control plane"

if [ -z "$SERVER" ]; then
  warn "no server configured; skipping reachability check"
elif ! command -v curl >/dev/null 2>&1; then
  warn "curl not available; cannot probe $SERVER"
else
  # `curl -w '%{http_code}'` already prints 000 when it cannot connect but still exits non-zero,
  # so `|| echo 000` used to append a second 000 and report "HTTP 000000".
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time "$CURL_TIMEOUT" "$SERVER/healthz" 2>/dev/null || true)"
  code="${code:-000}"
  if [ "$code" = "200" ]; then
    pass "/healthz on $SERVER"
  elif [ "$code" = "000" ]; then
    bad "/healthz on $SERVER unreachable (network or DNS)"
  else
    warn "/healthz on $SERVER returned HTTP $code"
  fi

  # readyz reports database reachability; a 503 here is a server-side problem, not a client one.
  rcode="$(curl -s -o /dev/null -w '%{http_code}' --max-time "$CURL_TIMEOUT" "$SERVER/readyz" 2>/dev/null || true)"
  rcode="${rcode:-000}"
  case "$rcode" in
    200) pass "/readyz on $SERVER" ;;
    000) warn "/readyz not reachable" ;;
    *)   warn "/readyz returned HTTP $rcode (database?)" ;;
  esac
fi

# ---------------------------------------------------------------------------
# 4. Egress guard (nftables / pf / netsh)
# ---------------------------------------------------------------------------
section "egress guard"

if command -v nft >/dev/null 2>&1; then
  if nft list table inet tether_guard >/dev/null 2>&1; then
    pass "nftables table inet tether_guard is installed"
    nft list table inet tether_guard 2>/dev/null | sed -n 's/^[[:space:]]*/        /p' | head -n 12
  else
    info "nftables present; no tether_guard table (guard is released, which is normal)"
  fi
elif command -v pfctl >/dev/null 2>&1; then
  if pfctl -a tether -s rules >/dev/null 2>&1; then
    rules="$(pfctl -a tether -s rules 2>/dev/null)"
    if [ -n "$rules" ]; then
      pass "pf anchor 'tether' has rules"
      printf '%s\n' "$rules" | sed -n 's/^[[:space:]]*/        /p' | head -n 12
    else
      info "pf anchor 'tether' is empty (guard is released, which is normal)"
    fi
  else
    warn "pfctl needs root to read the anchor; re-run with sudo for full detail"
  fi
elif command -v netsh >/dev/null 2>&1; then
  if netsh advfirewall firewall show rule name=TetherGuard >/dev/null 2>&1; then
    pass "Windows firewall rule TetherGuard exists"
  else
    info "no TetherGuard firewall rule (guard is released, which is normal)"
  fi
else
  warn "no supported packet filter found (nft/pfctl/netsh); the guard will be advisory"
fi

# ---------------------------------------------------------------------------
# 5. Default route / third-party TUN
# ---------------------------------------------------------------------------
section "routing"

if [ -r /proc/net/route ]; then
  iface="$(awk 'NR>1 && $2=="00000000" {print $1; exit}' /proc/net/route)"
  if [ -n "$iface" ]; then
    info "default route interface: $iface"
    case "$iface" in
      tun*|tap*|wg*|utun*|tailscale*|zt*|ppp*)
        warn "default route is a tunnel ($iface); another VPN may be forwarding Tether traffic"
        ;;
      *)
        pass "default route is not a foreign tunnel ($iface)"
        ;;
    esac
  else
    warn "could not read the default route from /proc/net/route"
  fi
elif command -v route >/dev/null 2>&1; then
  iface="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
  if [ -n "$iface" ]; then
    info "default route interface: $iface"
    case "$iface" in
      tun*|tap*|utun*|wg*|tailscale*|zt*|ppp*) warn "default route is a tunnel ($iface)" ;;
      *) pass "default route is not a foreign tunnel ($iface)" ;;
    esac
  else
    warn "could not determine the default route"
  fi
elif command -v ip >/dev/null 2>&1; then
  iface="$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") print $(i+1); exit}')"
  if [ -n "$iface" ]; then
    info "default route interface: $iface"
    case "$iface" in
      tun*|tap*|wg*|utun*|tailscale*|zt*|ppp*) warn "default route is a tunnel ($iface)" ;;
      *) pass "default route is not a foreign tunnel ($iface)" ;;
    esac
  else
    warn "could not determine the default route"
  fi
else
  warn "no routing tool available (route/ip)"
fi

# System proxy: a proxy in the path can silently carry provider traffic.
proxy_vars=""
for v in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
  eval "val=\${$v:-}"
  [ -n "$val" ] && proxy_vars="$proxy_vars $v=$val"
done
if [ -n "$proxy_vars" ]; then
  warn "system proxy variables set:$proxy_vars"
else
  pass "no system proxy variables set"
fi

# ---------------------------------------------------------------------------
# 6. Provider DNS sanity (detection only)
# ---------------------------------------------------------------------------
section "dns"

HOSTS="${TETHER_GUARD_HOSTS:-api.anthropic.com,claude.ai,api.openai.com}"
IFS=','
for host in $HOSTS; do
  host="$(printf '%s' "$host" | tr -d '[:space:]')"
  [ -z "$host" ] && continue
  # getent works on Linux and macOS; fall back to python3 if it is missing.
  addrs=""
  if command -v getent >/dev/null 2>&1; then
    addrs="$(getent ahosts "$host" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')"
  elif command -v python3 >/dev/null 2>&1; then
    addrs="$(python3 -c 'import socket,sys
try:
    print(" ".join(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1], 443)})))
except Exception:
    pass' "$host" 2>/dev/null)"
  fi
  if [ -z "$addrs" ]; then
    warn "$host does not resolve (DNS blocked or offline)"
    continue
  fi
  case "$addrs" in
    *127.*|*10.*|*192.168.*|*"172.1"[6-9].*|*"172.2"[0-9].*|*"172.3"[01].*)
      warn "$host resolves to a private address ($addrs): possible DNS hijack"
      ;;
    *)
      pass "$host -> $addrs"
      ;;
  esac
done
unset IFS

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
section "summary"
if [ "$fail" -eq 0 ]; then
  printf '  no blocking problems found\n'
  exit 0
else
  printf '  at least one check failed; see the FAIL lines above\n'
  exit 1
fi
