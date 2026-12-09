# Hive — shared Claude/GPT platform

A platform for sharing Claude and GPT access between machines. The client a user installs is
**Veil** (`veil`): a private line over the shared node. Hive serves, Veil hides.

* **Control plane** (`hive-server`) — accounts, billing, node registry, session minting, QUIC relay.
  Stateless; scales horizontally behind any load balancer. Deploys with Docker Compose.
* **Sharing agent** (`hived`) — install on the machine that owns the Claude/GPT credential. Turns it
  into a node that peers can consume.
* **Client** (`veil`) — install on the consuming machine. Always on: a supervisor (`veild`) keeps a
  local Anthropic/OpenAI-compatible gateway running, so existing tools work by pointing at
  `http://127.0.0.1:8787`.

Peers connect **directly over QUIC** (P2P) where possible, with a reverse-punch and relay fallback.
Payloads are sealed end to end, so the relay only ever sees ciphertext.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/proto` | Wire format, QUIC setup, session keys, E2E sealing, STUN, usage parsing |
| `crates/server` | Control plane: REST API, WebSocket control channels, relay, billing |
| `crates/node` | Sharing agent `hived` |
| `crates/client` | Consumer client `veil` (always-on gateway + version policy) |
| `deploy` | Dockerfiles, Compose topology, nginx, systemd unit |
| `docs` | [Deployment guide](docs/DEPLOY.md) |

## Quick start

```bash
# control plane
cd deploy && cp .env.example .env && $EDITOR .env && docker compose up -d --build

# sharing machine
hived --config /etc/hive/node.toml

# consuming machine
veil login --server https://hive.example.com
veil                                   # starts the client and installs autostart
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
```

## The consuming client: always on, and hard to leave by accident

`veil` is designed to be resident. Three behaviours follow from that, and each is a deliberate
choice rather than a default that happened:

* **Autostart on first start.** `veil` (or `veil daemon start`) installs the per-user autostart
  entry — a systemd *user* unit, a LaunchAgent, or an `HKCU\...\Run` value — so the client comes
  back after a reboot. It needs no root. `veil daemon install`/`uninstall` manage it explicitly.
* **A supervised gateway.** `veild` owns the gateway process and restarts it with a growing backoff
  if it dies, so a crash or an OOM kill does not quietly end the line.
* **Quitting is confirmed, and it sticks.** `veil daemon stop` and Ctrl-C on the supervisor print the
  disclaimer and require the word `quit`. A confirmed quit also *disables* autostart and asks the
  service manager to stop the unit; otherwise `Restart=always` would bring the client straight back
  and "quit" would be a lie. `veil` turns the line back on.

  The gate is a pure function, so its rules are tested rather than inferred: an interactive stop
  always prompts; a service-manager SIGTERM (no terminal, nobody to answer) is accepted; a scripted
  `veil daemon stop` is refused unless it passes `--force`, because `echo quit | veil daemon stop`
  is not consent.

The disclaimer says plainly that quitting and then losing Claude/GPT access is the user's decision
and risk.

## Client version control

The gateway refuses to be silently broken by a client auto-update. The policy lives in the client
state file and takes effect on the next request — no restart:

```bash
veil claude status                 # policy, the installed CLI version, and what to do
veil claude hold 2.1.3             # mark a version as tested
veil claude block 2.0.12 --reason "dropped the `system` field"
veil claude unblock 2.0.12
veil claude pin 2023-06-01         # rewrite anthropic-version for an old client
veil claude off | on
```

A client **newer** than the tested ceiling is allowed through but recorded, and the warning is shown
in `veil claude status`, `veil status` and the dashboard — the user is told to hold the update rather
than finding out from a log. A client **older** than the minimum, or explicitly blocked, gets a 400
with the reason. A bare `curl` or SDK is never policed, because only a positive `claude-cli/`
identification counts.

## What the line hides, and what it does not

The gateway strips the consumer's network identity before a request enters the tunnel: `forwarded`,
`x-forwarded-for`, `x-real-ip`, `true-client-ip`, the Cloudflare/Fastly/Azure variants and the rest.
The node strips them again on the way out, because the tunnel is reachable by any client holding a
ticket and the node cannot trust the far end. Internal `x-veil-*` / `x-hive-*` headers are dropped
too. The result is that the provider sees the sharing node's egress and the consumer's own address
never leaves the machine — the e2e test asserts this with a real request.

This is the honest limit of the design: it is a shared line with a fail-closed guard, not a tool for
making one credential look like many different clients. Deliberately disguising a shared account to
defeat provider abuse detection is out of scope, and `docs/ffsb-to-hive-gaps.md` rules it out for
the same reason it rules out TLS interception.

See [docs/DEPLOY.md](docs/DEPLOY.md) for the full walkthrough, HA layout and billing details.

## Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
./scripts/e2e.sh          # needs Postgres; see below
```

`scripts/e2e.sh` is the real check: it starts two control plane replicas, a sharing node and a
consumer gateway on isolated ports, with `scripts/fake_upstream.py` standing in for the provider. It
exercises gateway → session ticket → QUIC → node → upstream, asserts billing was recorded, and
asserts the gateway fails closed when the line is switched off. It also asserts that the consumer's
network identity does not reach the upstream, that a newer client version is held rather than
broken, and that a `veil claude block` takes effect without a gateway restart. A second gateway is
forced onto the relay (`HIVE_FORCE_RELAY=1`) and must carry both a normal and a streaming request,
so the fallback data path is covered rather than assumed. The node attaches to one replica while the
consumer talks to the other, so the Postgres `LISTEN`/`NOTIFY` ticket path is covered too.

It expects a Postgres at `postgres://hive:hive@127.0.0.1:55432/hive`; override with `DB_URL`. A
one-liner that satisfies it:

```bash
docker run -d --rm --name hive-pg -p 55432:5432 \
  -e POSTGRES_USER=hive -e POSTGRES_PASSWORD=hive -e POSTGRES_DB=hive postgres:16-alpine
```

CI runs all four checks on every push (`.github/workflows/ci.yml`).
