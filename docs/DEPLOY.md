# Deploying Tether

For new production installations, use the official NetBird architecture described in
[NETBIRD_DEPLOYMENT.md](NETBIRD_DEPLOYMENT.md): Ubuntu Docker hosts the NetBird control plane,
Windows/macOS use the official desktop clients, and a separate Ubuntu host provides the Exit Node.
This document describes the legacy Rust `tether-server`/`tetherd` deployment for existing users and
regression testing.

Three moving parts, each independently scalable:

| Component | Binary | Role |
| --- | --- | --- |
| Control plane | `tether-server` | Accounts, billing, node registry, session minting, QUIC relay |
| Sharing agent | `tetherd` | Runs on the machine that owns a Claude/GPT credential |
| Consumer client | `tether` | Always-on local Anthropic/OpenAI-compatible gateway on the user's machine |

The control plane is **stateless**. Everything that matters lives in Postgres, so replicas are
interchangeable and can be added or removed at any time.

The control plane deployment target is Ubuntu running Docker Compose. Windows and macOS are client-only platforms: install `tether` there and do not install `tether-server` or the Docker stack. The optional `tetherd` sharing agent can run in the Ubuntu Docker environment when the provider credential is hosted there, or on another credential-owning machine.

```bash
cd deploy
cp .env.example .env        # then edit the two required values
docker compose up -d --build
docker compose up -d --scale server=3   # optional: more API replicas
```

Required environment:

| Variable | Meaning |
| --- | --- |
| `TETHER_JWT_SECRET` | HMAC key for bearer tokens. **Identical on every replica.** Generate with `openssl rand -hex 32`. |
| `POSTGRES_PASSWORD` | Database password. |

Useful optional ones:

| Variable | Default | Meaning |
| --- | --- | --- |
| `TETHER_ADMIN_EMAIL` | – | The account registered with this email becomes `admin`. This is how you bootstrap the first operator; no SQL needed. |
| `TETHER_OPEN_REGISTRATION` | `true` | Set `false` for an invite-only deployment. |
| `TETHER_SIGNUP_CREDIT_MICRO` | `5000000` | Welcome credit, in micro-credits (5 credits). |
| `TETHER_RELAY_PUBLIC` | `relay.example.com:4433` | Public `host:port` of the QUIC relay, handed to peers. |
| `TETHER_RELAY_ENABLED` | `true` | Set `false` to forbid the relay path entirely (direct-only). |
| `TETHER_CORS_ORIGINS` | empty | Comma separated origins, for a browser dashboard. Empty allows any origin. |
| `TETHER_PAYMENT_SECRET` | unset | Secret a payment provider presents as `x-tether-payment-secret` on `POST /api/v1/billing/topup`. When unset, that path is closed and only administrators can credit an account. |
| `TETHER_TRUST_PROXY` | `false` | Believe `X-Forwarded-For` / `X-Real-IP` when deciding a request's source address. Set it to `true` when every request passes through the bundled nginx (or any proxy that appends the address); leave it off when the API is directly reachable, otherwise a client can forge its address. |
| `TETHER_LOGIN_MAX_FAILURES` | `3` | Failed sign-ins from one source inside the window before that source is banned. |
| `TETHER_LOGIN_WINDOW_SECONDS` | `900` | How long a failure keeps counting. An occasional typo days apart never accumulates into a ban. |
| `TETHER_LOGIN_BAN_SECONDS` | `86400` | Ban length, counted from the failure that tripped it. |
| `TETHER_DB_POOL` | `16` | Postgres connections per replica. Keep `replicas × TETHER_DB_POOL` below `max_connections`. |
| `TETHER_JWT_TTL` | `604800` | Access-token lifetime in seconds. |
| `TETHER_JWT_ISSUER` | `tether-control-plane` | Required JWT issuer claim; identical across replicas. |
| `TETHER_JWT_AUDIENCE` | `tether-client` | Required JWT audience claim; clients must match it. |
| `TETHER_SESSION_TTL` | `900` | Default session lifetime in seconds, used when a node does not override it. |

Health probes:

* `GET /healthz` – process is up. Never touches the database.
* `GET /posture` – authenticated client posture checks, including client version, platform and control-plane clock skew.

### Sign-in throttling

Failed logins are counted per source address in Postgres (`login_throttle`), so the limit is shared
by every replica and survives a restart. After `TETHER_LOGIN_MAX_FAILURES` failures inside
`TETHER_LOGIN_WINDOW_SECONDS` the source is banned for `TETHER_LOGIN_BAN_SECONDS`; the endpoint then
answers `429` with a `Retry-After` header, checked *before* the password is verified so a banned
source cannot keep using it as an oracle. A successful sign-in clears the counter, and a correct
password for a suspended account still counts as a success.

IPv6 sources are grouped by /64, so rotating through one allocation does not buy a fresh counter.
Expired rows are swept every 30 seconds.

To lift a ban by hand (the documented escape hatch when an operator locks themselves out):

```bash
docker compose exec postgres psql -U tether -d tether -c "DELETE FROM login_throttle WHERE ip = '203.0.113.9'"
```

Set `TETHER_TRUST_PROXY=true` only when a proxy that appends the address sits in front of every
request (the bundled nginx does). With it off, the socket peer is used and a forged header is
ignored.

## 2. High availability

The compose file runs two API replicas behind nginx, plus a dedicated relay replica.

* **API replicas** share nothing in memory. Sessions, balances and node state are in Postgres.
* **Session tickets** are minted by whichever replica handles the request and delivered to the
  node even if the node's WebSocket is on a *different* replica, via Postgres `LISTEN`/`NOTIFY`
  on the `tether_events` channel. `scripts/e2e.sh` exercises exactly this: the node attaches to
  replica A, the consumer is pointed at replica B, and a full request must still succeed.
* **WebSockets** are long lived and pinned by the load balancer. If a replica dies, its nodes and
  clients reconnect to a healthy one; nothing but the in-flight socket is lost.
* **Postgres** is the single point of failure. For a real deployment use a managed instance or a
  streaming replica with automated failover; `TETHER_DATABASE_URL` can point at a failover endpoint.

Scale the API tier with `docker compose up -d --scale server=N`. Keep exactly one relay replica per
public UDP address, or put an L4 UDP load balancer in front of several.

The compose file's `deploy.replicas` is honoured by Docker Compose (verified with Compose v5), so
`docker compose up -d` starts two API replicas without extra flags. `--scale` still overrides it.

### Tuning

`TETHER_DB_POOL` (default 16) is the per-replica connection ceiling. Keep
`replicas × TETHER_DB_POOL` below Postgres `max_connections` (200 in the shipped config), leaving
headroom for migrations and operators.

### Client-side timeouts

The consumer never waits on a peer without a deadline, so a wedged tunnel becomes a retry or a
clear error rather than a hung request. All three are environment variables on the client:

| Variable | Default | Meaning |
| --- | --- | --- |
| `TETHER_DIRECT_TIMEOUT_MS` | `2500` | How long a direct QUIC connect may take before the next path in the ladder is tried. |
| `TETHER_HANDSHAKE_TIMEOUT_SECS` | `10` | Deadline for the session greeting on any path. A timeout falls through to the next path. |
| `TETHER_RESPONSE_HEAD_TIMEOUT_SECS` | `300` | Ceiling on waiting for the response head; generous because a non-streaming completion can legitimately be slow. |

## 3. Register a sharing node

The owner logs in, then creates a node. The token is shown once.

```bash
tether login --server https://tether.example.com --email owner@example.com --password '...'
# create the node record (dashboard or API)
curl -X POST https://tether.example.com/api/v1/nodes \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"office-mac","share_mode":"open","markup_micro":0}'
```

Then on the machine that owns the credential, write `/etc/tether/node.toml`:

```toml
server = "https://tether.example.com"
node_id = "nd_xxxxxxxxxxxx"
token   = "<node_token from the create response>"
listen_port = 4433
public_endpoints = ["203.0.113.7:4433"]   # optional; discovered via STUN otherwise
heartbeat_secs = 10

# Share an official API key.
[[providers]]
id = "anthropic"
models = ["claude-sonnet-4-5", "claude-opus-4-1"]
auth_header = "x-api-key"
[providers.upstream]
kind = "http"
base_url = "https://api.anthropic.com"
api_key = "sk-ant-..."

# Share a *subscription* by driving the official CLI, which owns the OAuth token.
[[providers]]
id = "anthropic"
models = ["claude-sonnet-4-5"]
[providers.upstream]
kind = "cli"
command = "claude"
args = ["-p", "--model", "{model}"]
```

Run it:

```bash
tetherd --config /etc/tether/node.toml        # systemd unit in deploy/tetherd.service
```

The node advertises its public UDP endpoints on every heartbeat. Consumers reach it directly when
possible; otherwise the reverse punch or the relay is used.

## 4. Consume a shared model

The client product is **Tether** (`tether`), and it is always on: `tether daemon run` supervises the gateway, restarts
it after a crash, and reinstalls the egress guard. You do not start it per session.

```bash
tether login --server https://tether.example.com
tether nodes                 # see who is online
tether use nd_xxxxxxxxxxxx   # optional pin
tether daemon install        # autostart + start now (systemd --user / LaunchAgent / HKCU Run)
tether daemon status
tether daemon logs           # tail the supervisor log
```

Point any tool at it:

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 claude
OPENAI_BASE_URL=http://127.0.0.1:8787/v1 codex
```

`tether probe` prints which path a request would take (direct, reverse or relay) without sending one.

### Leaving the line

The client is designed not to be left by accident. `tether daemon stop` and `Ctrl-C` on the
supervisor both print the risk and require the word `quit` typed out; the acknowledgement is
recorded in the state directory. `--force` (or a service-manager SIGTERM with no terminal) skips the
prompt for scripts. If you quit and a provider account is restricted afterwards, that is the
consequence of leaving the line, not something Tether can undo.

### Claude Code versions

Provider client binaries change their request shape between releases, so the gateway carries an
explicit policy rather than breaking silently on an auto-update:

```bash
tether claude status                 # what is accepted, held, blocked
tether claude hold 2.1.3             # mark 2.1.3 as tested (stops the "hold the update" warning)
tether claude block 2.0.12 --reason "dropped the system field"
tether claude unblock 2.0.12
tether claude pin 2023-06-01         # rewrite anthropic-version for old clients
tether claude off                    # pass every version through (debugging only)
```

Versions above the tested ceiling are allowed but reported as *held*: the log tells you to hold the
update until Tether catches up. Versions below the minimum or explicitly blocked are refused with an
explanation, which is clearer than a tunnel error. The policy lives in the client state file, so it
survives upgrades.


## 5. Billing

* Prices live in the `prices` table (micro-credits per million tokens) with per-provider fallbacks
  in `price_defaults`. Edit rows to change pricing; no redeploy needed.
* Every request produces exactly one `ledger` row keyed by `request_id`, so a node may retry a
  usage report without double billing.
* `accounts.balance_micro` is the denormalised balance and is updated in the same statement pair as
  the ledger insert. The ledger is the source of truth for auditing.
* A node owner can set `markup_micro` (credits per million tokens). The markup is charged to the
  consumer and credited to the owner as a `share_income` ledger entry.
* Top-ups: `POST /api/v1/billing/topup` with `{"amount": 10, "reference": "invoice-123"}`. Only an
  administrator, or a payment webhook presenting the configured `TETHER_PAYMENT_SECRET`, may credit an
  account; an ordinary user cannot mint credit. The `reference` is the provider's idempotency key,
  scoped per account, so a retried webhook credits once.

## 6. Operational notes

* Logs are JSON on stdout (`RUST_LOG` controls verbosity). Ship them with your usual collector.
* `sessions` rows are deleted by a background task on every replica once they expired more than a
  day ago (the extra day keeps recent history queryable). The delete is idempotent, so running it on
  N replicas is safe.
* Node tokens and API keys are stored as SHA-256 digests. Each node has its own token, minted when
  the node is created; there is no global node secret. Rotate a node token with
  `POST /api/v1/nodes/{id}/rotate`; the old one stops working immediately and the live agent is
  kicked so it has to reconnect with the new one.
* `POST /api/v1/admin/accounts/{id}/suspend` revokes all of that account's live sessions and blocks
  new ones.

## 7. Behind an existing host nginx, with a download page

`docker-compose.host-nginx.yml` is the single-host shape for a machine whose 80/443 already belong
to another site. The API publishes only a loopback port and the host nginx terminates TLS. Change
`API_PORT` in `.env` and point the vhost's `proxy_pass` at `127.0.0.1:$API_PORT`.

Two things about that shape are easy to get wrong, and both were observed in practice:

* **Exactly one trusted proxy.** With the bundled nginx *and* the host nginx in front, two hops
  append `X-Forwarded-For` and the throttle key becomes the inner proxy's address for every client.
  The host-nginx compose file therefore publishes loopback only and sets `TETHER_TRUST_PROXY=true`
  for that single hop.
* **The release archives are served by the web server, not the API.** They live in a plain directory
  (`/var/www/tether/download/` in the reference deployment) with a `/download/` location in front of
  them. The API never sees those requests, so a large download cannot occupy an API worker.

The download page is generated, not hand-edited. `deploy/www/index.html.tmpl` lives in the repository
and `scripts/publish-site.sh` fills in the version from `Cargo.toml`, the file sizes from the actual
by the public origin. It installs the two archives and `SHA256SUMS` beside the page, removes the
previous version's archives, and then proves the result: no leftover placeholders, both archives
linked, and each archive's digest agreeing with `SHA256SUMS`.

```bash
scripts/publish-site.sh --webroot /var/www/tether           # fetch the latest release and publish
scripts/publish-site.sh --webroot /var/www/tether --check   # is the live page still correct?
```

By default the archives come from the GitHub Release, not from a local `dist/`. That distinction is
not pedantry: a local rebuild has a different zip timestamp and therefore a different digest, so
publishing it would make the site and the Release hand out two different files under one version.
`--from dist` exists for testing and refuses archives that are not byte-identical to the release.

A version bump is therefore: edit `version` in `Cargo.toml`, push, tag `v<version>`, let the Release
workflow attach the archives, then run `scripts/publish-site.sh`.

### Redeploying the host-nginx shape

Use `scripts/deploy-host-nginx.sh`, not a bare `docker compose up -d`. Compose compares the compose
*configuration* rather than the image contents, so after rebuilding `tether-server:latest` from new
source it decides there is nothing to do and the old container keeps running. The deployment then
looks healthy while serving the previous build. The script rebuilds, refuses the image if it cannot
answer `--version`, recreates only the services whose running image id differs from the new one, and
then asserts each recreated service is healthy and `/readyz` reports `"status":"ready"`:

```bash
cd deploy
cp .env.example .env       # once; set TETHER_JWT_SECRET and POSTGRES_PASSWORD
../scripts/deploy-host-nginx.sh
# SKIP_BUILD=1 ../scripts/deploy-host-nginx.sh   # recreate against the current image only
```

The script also undoes itself. If the new build does not become healthy, or a service comes up on an
image id other than the one just built, it retags each affected service's previous image and
recreates it, then exits non-zero saying which services were rolled back. Detect-and-walk-away would
leave the broken build serving traffic, which is worse than not deploying at all. Two further guards
exist because the failure modes were real: the script refuses to run when the compose file's `image:`
for a service is not the `IMAGE` it was told to build (otherwise it would recreate one project's
containers while checking another's health), and it prunes the Docker build cache when free space is
below `MIN_FREE_MB` (default 2048) rather than failing a build halfway and leaving the disk full.

### Deploying automatically

`scripts/auto-deploy.sh` follows `main` and deploys a commit **only after CI is green for that exact
commit**. Pushing is not permission to deploy: the script asks the Actions API for the runs of the
specific commit and refuses anything that is not a completed success from the `CI` workflow, so a red
test or a build still in progress just waits for the next tick.

```bash
sudo cp deploy/tether-autodeploy.service deploy/tether-autodeploy.timer /etc/systemd/system/
sudo mkdir -p /var/lib/tether
sudo systemctl daemon-reload
sudo systemctl enable --now tether-autodeploy.timer
systemctl list-timers tether-autodeploy.timer
journalctl -u tether-autodeploy.service -n 50
```

It is a timer on this host rather than a self-hosted Actions runner or an inbound SSH deploy, because
this box has two cores and under a gigabyte of RAM: a runner would compete with the control plane it
is deploying, and both alternatives add a credential or an open port for no better result. The poll is
one `git fetch` per five minutes and reuses the token already in `.git/config`.

State lives in `$STATE_DIR` (default `/var/lib/tether`):

| File | Meaning |
| --- | --- |
| `deployed-rev` | The commit currently live. A tick that finds `origin/main` equal to this exits immediately. |
| `deploy-failures` | Consecutive deploy failures. Reset to zero by a success. |
| `auto-deploy.hold` | Written after `MAX_FAILURES` (default 3) consecutive failures. While it exists every tick exits quietly. |
| `ci-rejected` | The commit whose CI already failed, so the rejection is logged once instead of every tick. |
| `page-stale-reported` | The version whose download page is known to be behind, so that warning is logged once per version instead of every tick. |
| `dirty-reported` | The commit whose checkout was found modified, so that warning is logged once per commit instead of every tick. |

To stop deploying, create the hold file by hand — `sudo touch /var/lib/tether/auto-deploy.hold` — and
remove it to resume. The script also refuses to move a checkout that has uncommitted tracked changes,
and refuses to build a commit it could not fast-forward to exactly: `git merge --ff-only` succeeds as
a no-op when the checkout is *ahead* of the remote, so the script re-reads `HEAD` afterwards and stops
if it is not the commit CI approved.

The dirty-tree check runs **before** the "already deployed" shortcut, deliberately. A checkout that no
longer matches its commit is not harmless just because the deployed revision is current — it is the
checkout the next deploy will build from, and a stale copy restored over it looks exactly like this.
Checked after the shortcut, the corruption stays invisible until something is finally due to deploy.

### The page check, and why it is not part of the deploy

With `SITE_WEBROOT` set (the shipped unit sets it to `/var/www/tether`), every tick also runs
`publish-site.sh --check` and warns when the published page and archives do not match the workspace
version. This is a warning, not a failure, and it does not gate the deploy: the control plane being up
is what the timer is for, and a stale download page does not justify rolling back a good build.

It exists because that is precisely how an old build stayed downloadable. Bumping `Cargo.toml` without
pushing the matching tag — or tagging before a fix landed — leaves the site linking an older release
while the API serves the newer one. Nothing else notices: CI tests the source, the deploy checks the
container image, and the archives are static files served by nginx. The warning names the version, the
tag to push, and the command to publish, once per version, so it does not become five-minute noise.

```bash
journalctl -u tether-autodeploy.service -n 20 | grep -i 'download page'
```

Publishing also **removes the superseded archives** from the web root. The page only links the current
version, but those files stay downloadable by anyone who kept the URL, and they are exactly the builds
a fix was published to replace. Only `tether-<version>-<target>` files are matched, so unrelated
content in the same directory is left alone.
