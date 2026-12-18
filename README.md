# Tether — NetBird-based shared Claude/GPT access

The recommended production architecture uses the official NetBird network stack: Windows and macOS
run the official NetBird Desktop Client, the NetBird control plane runs in Ubuntu Docker, and a
separate Ubuntu host provides the Exit Node. This keeps the desktop client, control plane, and
internet egress responsibilities separate.

See [docs/NETBIRD_DEPLOYMENT.md](docs/NETBIRD_DEPLOYMENT.md) for the production deployment
runbook. The older Rust `tether` client/server implementation remains in this repository for legacy
deployments, development, and regression tests; it is not the recommended replacement for the
official NetBird desktop client.

## Recommended topology

```text
Ubuntu Docker: NetBird Management, Dashboard, Signal, Relay, STUN/TURN
Separate Ubuntu: NetBird routing peer, NAT, forwarding, Block LAN Access
Windows/macOS: official NetBird Desktop Client, Exit Node default route
```

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/proto` | Wire format, QUIC setup, session keys, E2E sealing, STUN, usage parsing |
| `crates/server` | Control plane: REST API, WebSocket control channels, relay, billing |
| `crates/node` | Sharing agent `tetherd` |
| `crates/client` | Consumer client `tether` (always-on gateway + version policy) |
| `deploy` | Dockerfiles, Compose topology, nginx, systemd unit |
| `docs` | [Deployment guide](docs/DEPLOY.md) |

## Quick start

```bash
# control plane
cd deploy && cp .env.example .env && $EDITOR .env && docker compose up -d --build

# sharing machine
tetherd --config /etc/tether/node.toml

# consuming machine
tether login --server https://tether.example.com
tether                                   # starts the client and installs autostart
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
```

## The consuming client: always on, and hard to leave by accident

`tether` is designed to be resident. Three behaviours follow from that, and each is a deliberate
choice rather than a default that happened:

* **Autostart on first start.** `tether` (or `tether daemon start`) installs the per-user autostart
  entry — a systemd *user* unit, a LaunchAgent, or an `HKCU\...\Run` value — so the client comes
  back after a reboot. It needs no root. `tether daemon install`/`uninstall` manage it explicitly.
* **A supervised gateway.** `tether daemon run` owns the gateway process and restarts it with a growing backoff
  if it dies, so a crash or an OOM kill does not quietly end the line.
* **Quitting is confirmed, and it sticks.** `tether daemon stop` and Ctrl-C on the supervisor print the
  disclaimer and require the word `quit`. A confirmed quit also *disables* autostart and asks the
  service manager to stop the unit; otherwise `Restart=always` would bring the client straight back
  and "quit" would be a lie. `tether` turns the line back on.

  The gate is a pure function, so its rules are tested rather than inferred: an interactive stop
  always prompts; a service-manager SIGTERM (no terminal, nobody to answer) is accepted; a scripted
  `tether daemon stop` is refused unless it passes `--force`, because `echo quit | tether daemon stop`
  is not consent.

The disclaimer says plainly that quitting and then losing Claude/GPT access is the user's decision
and risk.

## Client version control

The gateway refuses to be silently broken by a client auto-update. The policy lives in the client
state file and takes effect on the next request — no restart:

```bash
tether claude status                 # policy, the installed CLI version, and what to do
tether claude hold 2.1.3             # mark a version as tested
tether claude block 2.0.12 --reason "dropped the `system` field"
tether claude unblock 2.0.12
tether claude pin 2023-06-01         # rewrite anthropic-version for an old client
tether claude off | on
```

A client **newer** than the tested ceiling is allowed through but recorded, and the warning is shown
in `tether claude status`, `tether status` and the dashboard — the user is told to hold the update rather
than finding out from a log. A client **older** than the minimum, or explicitly blocked, gets a 400
with the reason. A bare `curl` or SDK is never policed, because only a positive `claude-cli/`
identification counts.

## What the line hides, and what it does not

The gateway strips the consumer's network identity before a request enters the tunnel: `forwarded`,
`x-forwarded-for`, `x-real-ip`, `true-client-ip`, the Cloudflare/Fastly/Azure variants and the rest.
The node strips them again on the way out, because the tunnel is reachable by any client holding a
ticket and the node cannot trust the far end. Internal gateway headers are dropped too — the current
`x-tether-*` names and the `x-hive-*` / `x-veil-*` ones from before the rename, because the two ends
of a line are upgraded independently. The result is that the provider sees the sharing node's egress
and the consumer's own address never leaves the machine — the e2e test asserts this with a real
request.

A closed lid is treated as a risk, not a pause. Every monitor tick compares the wall clock against
the monotonic clock; the monotonic clock stops during a suspend while the wall clock does not, so a
gap much larger than the tick interval means the machine slept. When that happens the guard engages
*before* the first post-wake probe, then holds the block until the tunnel is back or the hold cap
expires. A laptop that wakes on a hotel network therefore cannot leak in the seconds before the line
reconnects. This needs no D-Bus, no IOKit and no window handle, which matters because the client also
runs in containers and over SSH; `TETHER_SUSPEND_SLACK_SECS` tunes the threshold and the
`/link/sleep` / `/link/wake` endpoints remain for a desktop shell that does have real power events.

This is the honest limit of the design: it is a shared line with a fail-closed guard, not a tool for
making one credential look like many different clients. Deliberately disguising a shared account to
defeat provider abuse detection is out of scope, and `docs/ffsb-to-tether-gaps.md` rules it out for
the same reason it rules out TLS interception.

See [docs/DEPLOY.md](docs/DEPLOY.md) for the full walkthrough, HA layout and billing details.

The deployment boundary is fixed: the control plane runs in Docker on Ubuntu, while Windows and macOS machines install only the consumer client. Do not run `tether-server` on a desktop machine. The optional `tetherd` sharing agent may run in the Ubuntu Docker environment when the provider credential is hosted there, or on another credential-owning machine:

```text
Windows x86_64       tether-<version>-x86_64-pc-windows-gnu.zip
macOS Intel          tether-<version>-x86_64-apple-darwin.tar.gz
macOS Apple Silicon  tether-<version>-aarch64-apple-darwin.tar.gz
Ubuntu server        tether-<version>-x86_64-unknown-linux-gnu.tar.gz
```

On Windows, run `tether` from PowerShell. The egress guard uses Windows Filtering Platform when
available and requires an elevated installation for packet-filter changes. On macOS, the client uses
its LaunchAgent for autostart and the `pf` guard requires administrator authorization. If the guard
cannot be installed, Tether reports `unprotected` instead of claiming that traffic is blocked.



Tether also provides a Local-AI-Route-like **process-scoped launcher**. It does not change the system proxy or default route. Instead, it starts the supervisor, waits for the local gateway, and injects compatible endpoint variables into only the child process:

```bash
tether app list
tether app run claude -- claude
# OpenAI-compatible CLI
tether app run codex -- codex
# Custom executable using both endpoint families
tether app run generic --command /path/to/agent -- --workspace ~/project
```

Built-in profiles are `claude`, `codex`, `cursor`, `gemini`, and `generic`. The local gateway is still the enforcement point: it refuses requests when the line is down, and the egress guard blocks known provider addresses during outages. Applications that ignore standard base-URL settings cannot be transparently captured by this launcher; full process interception requires an OS-specific proxy/TUN backend and is intentionally a separate phase.

The launcher is suitable for Claude Code, Codex and other clients that honor `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`. It does not download or redistribute third-party applications, and it does not bypass provider security controls.

## Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
./scripts/e2e.sh          # needs Postgres; see below
./scripts/netbird-doctor.sh --role control-plane  # read-only Ubuntu Docker prerequisite check
./scripts/netbird-doctor.sh --role exit-node       # read-only forwarding/NAT prerequisite check
./scripts/deploy-host-nginx.sh  # rebuild + redeploy the single-host deployment; see docs/DEPLOY.md
./scripts/auto-deploy.sh        # CI-gated deploy of main; see docs/DEPLOY.md
./scripts/publish-site.sh --webroot /var/www/tether --check  # is the download page still right?
```

`scripts/e2e.sh` is the real check: it starts two control plane replicas, a sharing node and a
consumer gateway on isolated ports, with `scripts/fake_upstream.py` standing in for the provider. It
exercises gateway → session ticket → QUIC → node → upstream, asserts billing was recorded, and
asserts the gateway fails closed when the line is switched off. It also asserts that the consumer's
network identity does not reach the upstream, that a newer client version is held rather than
broken, and that a `tether claude block` takes effect without a gateway restart. A second gateway is
forced onto the relay (`TETHER_FORCE_RELAY=1`) and must carry both a normal and a streaming request,
so the fallback data path is covered rather than assumed. The node attaches to one replica while the
consumer talks to the other, so the Postgres `LISTEN`/`NOTIFY` ticket path is covered too.

It expects a Postgres at `postgres://tether:tether@127.0.0.1:55432/tether`; override with `DB_URL`. A
one-liner that satisfies it:

```bash
docker run -d --rm --name tether-pg -p 55432:5432 \
  -e POSTGRES_USER=tether -e POSTGRES_PASSWORD=tether -e POSTGRES_DB=tether postgres:16-alpine
```

The script refuses to start when one of its fixed ports is already in use, and it checks that the
fixture answering on the upstream port is the process it started. Both guards exist because a stale
fixture on that port once let the whole run pass while its own fixture had crashed on bind — a green
run that tested nothing. The `*_PORT` environment variables move the ports if a conflict is
legitimate.

CI runs all four checks on every push (`.github/workflows/ci.yml`).
