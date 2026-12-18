#!/usr/bin/env bash
# Read-only prerequisite checks for the recommended NetBird deployment.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/netbird-doctor.sh [options]

Checks the local host before deploying NetBird.

Options:
  --role control-plane   Check Ubuntu Docker control-plane prerequisites (default)
  --role exit-node       Check Ubuntu Exit Node forwarding and NAT prerequisites
  --domain HOSTNAME      Resolve and probe the self-hosted HTTPS endpoint
  --help                 Show this help

The script is read-only. It never installs packages, changes firewall rules, enables forwarding,
or starts containers.
EOF
}

role=control-plane
domain=""
while (($#)); do
  case "$1" in
    --role)
      [[ $# -ge 2 ]] || { echo "--role requires control-plane or exit-node" >&2; exit 2; }
      role=$2; shift 2 ;;
    --domain)
      [[ $# -ge 2 ]] || { echo "--domain requires a hostname" >&2; exit 2; }
      domain=$2; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$role" in control-plane|exit-node) ;; *) echo "invalid role: $role" >&2; exit 2 ;; esac

pass=0
warn=0
fail=0
check() {
  local status=$1 label=$2 detail=${3:-}
  case "$status" in
    pass) printf 'PASS  %s' "$label"; ((pass+=1)) ;;
    warn) printf 'WARN  %s' "$label"; ((warn+=1)) ;;
    fail) printf 'FAIL  %s' "$label"; ((fail+=1)) ;;
  esac
  [[ -n "$detail" ]] && printf ': %s' "$detail"
  printf '\n'
}

if [[ "$(uname -s)" != Linux ]]; then
  check fail "Linux host" "NetBird server and Exit Node checks target Ubuntu/Linux"
else
  check pass "Linux host" "$(uname -sr)"
fi

if command -v systemd-detect-virt >/dev/null 2>&1; then
  virt=$(systemd-detect-virt 2>/dev/null || true)
  [[ -n "$virt" && "$virt" != none ]] && check warn "virtualization" "$virt" || check pass "virtualization" "bare metal or unknown"
fi

if [[ "$role" == control-plane ]]; then
  if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      check pass "Docker daemon" "available"
    else
      check fail "Docker daemon" "docker is installed but the daemon is unavailable"
    fi
  else
    check fail "Docker daemon" "docker is not installed"
  fi

  if docker compose version >/dev/null 2>&1; then
    check pass "Docker Compose" "$(docker compose version --short 2>/dev/null || docker compose version | head -1)"
  else
    check fail "Docker Compose" "docker compose plugin is unavailable"
  fi

  if command -v free >/dev/null 2>&1; then
    mem_mb=$(free -m | awk '/^Mem:/{print $2}')
    if [[ "$mem_mb" =~ ^[0-9]+$ && "$mem_mb" -ge 1800 ]]; then
      check pass "memory" "${mem_mb} MiB"
    else
      check warn "memory" "${mem_mb:-unknown} MiB; NetBird quickstart recommends at least 2 GiB"
    fi
  fi

  for port_proto in "80/tcp" "443/tcp" "3478/udp"; do
    port=${port_proto%/*}; proto=${port_proto#*/}
    if command -v ss >/dev/null 2>&1 && ss -H -ltnu "sport = :$port" 2>/dev/null | grep -q .; then
      check warn "port $port/$proto" "already has a listener; verify it will not conflict with the generated stack"
    else
      check pass "port $port/$proto" "no local listener detected"
    fi
  done
else
  for setting in net.ipv4.ip_forward net.ipv6.conf.all.forwarding; do
    value=$(sysctl -n "$setting" 2>/dev/null || echo unavailable)
    if [[ "$setting" == net.ipv4.ip_forward && "$value" == 1 ]]; then
      check pass "$setting" "$value"
    elif [[ "$setting" == net.ipv6.conf.all.forwarding && "$value" == 1 ]]; then
      check pass "$setting" "$value"
    else
      check warn "$setting" "$value; enable only after the IPv4/IPv6 rollout decision"
    fi
  done

  if command -v nft >/dev/null 2>&1; then
    check pass "nftables" "installed; inspect the effective forwarding/NAT policy"
  elif command -v iptables >/dev/null 2>&1; then
    check pass "iptables" "installed; inspect the effective forwarding/NAT policy"
  else
    check fail "NAT tooling" "neither nft nor iptables is available"
  fi

  if command -v ip >/dev/null 2>&1; then
    default_route=$(ip route show default | head -1 || true)
    [[ -n "$default_route" ]] && check pass "IPv4 default route" "$default_route" || check fail "IPv4 default route" "none"
    ipv6_route=$(ip -6 route show default | head -1 || true)
    [[ -n "$ipv6_route" ]] && check pass "IPv6 default route" "$ipv6_route" || check warn "IPv6 default route" "none; keep ::/0 disabled"
  fi
fi

if [[ -n "$domain" ]]; then
  if [[ "$domain" == *:* || "$domain" == */* ]]; then
    check fail "domain syntax" "use a hostname without scheme, path, or port"
  elif getent ahosts "$domain" >/dev/null 2>&1; then
    check pass "DNS $domain" "resolves"
    if command -v curl >/dev/null 2>&1; then
      if curl --silent --show-error --head --connect-timeout 5 --max-time 10 "https://$domain/" >/dev/null; then
        check pass "HTTPS $domain" "endpoint responded"
      else
        check warn "HTTPS $domain" "no successful response; confirm DNS, TLS, and reverse proxy"
      fi
    fi
  else
    check fail "DNS $domain" "does not resolve from this host"
  fi
fi

printf '\nSummary: %d passed, %d warnings, %d failures\n' "$pass" "$warn" "$fail"
if ((fail > 0)); then
  exit 1
fi
exit 0
