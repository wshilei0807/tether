-- Tether control plane schema (PostgreSQL 13+).
--
-- The server keeps *no* in-memory state that matters: everything a replica needs is here, so any
-- number of replicas can sit behind a load balancer and a node or client may reconnect to a
-- different replica at any time.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- accounts

CREATE TABLE IF NOT EXISTS accounts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL,
    email_lower   TEXT GENERATED ALWAYS AS (lower(email)) STORED,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL DEFAULT '',
    -- 'admin' | 'user'
    role          TEXT NOT NULL DEFAULT 'user',
    -- Balance in micro-credits (1 credit = 1_000_000 micro). Never a float.
    balance_micro BIGINT NOT NULL DEFAULT 0,
    -- Credit limit: the balance may go negative down to -credit_limit_micro.
    credit_limit_micro BIGINT NOT NULL DEFAULT 0,
    -- 'active' | 'suspended'
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS accounts_email_lower_idx ON accounts (email_lower);

CREATE TABLE IF NOT EXISTS api_keys (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name        TEXT NOT NULL DEFAULT 'default',
    -- SHA-256 of the presented key; the key itself is shown once at creation time.
    key_hash    BYTEA NOT NULL,
    prefix      TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS api_keys_hash_idx ON api_keys (key_hash);
CREATE INDEX IF NOT EXISTS api_keys_account_idx ON api_keys (account_id);

-- ---------------------------------------------------------------- billing

-- Append-only ledger. A request produces exactly one 'usage' entry, identified by request_id, which
-- makes the reporting path idempotent: a node may retry a report without double billing.
CREATE TABLE IF NOT EXISTS ledger (
    id           BIGSERIAL PRIMARY KEY,
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    request_id   TEXT NOT NULL,
    kind         TEXT NOT NULL,
    amount_micro BIGINT NOT NULL,
    model        TEXT NOT NULL DEFAULT '',
    provider     TEXT NOT NULL DEFAULT '',
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    cache_read_tokens BIGINT NOT NULL DEFAULT 0,
    cache_write_tokens BIGINT NOT NULL DEFAULT 0,
    node_id      TEXT NOT NULL DEFAULT '',
    meta         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS ledger_request_idx ON ledger (request_id);
CREATE INDEX IF NOT EXISTS ledger_account_time_idx ON ledger (account_id, created_at DESC);

-- Per-model prices in micro-credits per million tokens.
CREATE TABLE IF NOT EXISTS prices (
    provider       TEXT NOT NULL,
    model          TEXT NOT NULL,
    input_micro    BIGINT NOT NULL,
    output_micro   BIGINT NOT NULL,
    cache_read_micro  BIGINT NOT NULL DEFAULT 0,
    cache_write_micro BIGINT NOT NULL DEFAULT 0,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, model)
);

INSERT INTO prices (provider, model, input_micro, output_micro, cache_read_micro, cache_write_micro)
VALUES
    ('anthropic', 'claude-sonnet-4-5', 3_000_000, 15_000_000, 300_000, 3_750_000),
    ('anthropic', 'claude-opus-4-1', 15_000_000, 75_000_000, 1_500_000, 18_750_000),
    ('anthropic', 'claude-haiku-4-5', 1_000_000, 5_000_000, 100_000, 1_250_000),
    ('openai', 'gpt-5', 1_250_000, 10_000_000, 125_000, 0),
    ('openai', 'gpt-5-mini', 250_000, 2_000_000, 25_000, 0)
ON CONFLICT (provider, model) DO NOTHING;

-- Fallback used when a model is not listed above.
CREATE TABLE IF NOT EXISTS price_defaults (
    provider          TEXT PRIMARY KEY,
    input_micro       BIGINT NOT NULL,
    output_micro      BIGINT NOT NULL,
    cache_read_micro  BIGINT NOT NULL DEFAULT 0,
    cache_write_micro BIGINT NOT NULL DEFAULT 0
);

INSERT INTO price_defaults (provider, input_micro, output_micro, cache_read_micro, cache_write_micro)
VALUES ('anthropic', 3_000_000, 15_000_000, 300_000, 3_750_000),
       ('openai', 1_250_000, 10_000_000, 125_000, 0)
ON CONFLICT (provider) DO NOTHING;

-- ---------------------------------------------------------------- nodes

CREATE TABLE IF NOT EXISTS nodes (
    id            TEXT PRIMARY KEY,
    owner_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name          TEXT NOT NULL DEFAULT '',
    -- SHA-256 of the agent's control-channel token.
    node_token_hash BYTEA,
    -- Upstreams this node can serve, e.g. {"anthropic":true,"openai":true}
    providers     JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Model names advertised by the node.
    models        JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Public UDP endpoints, best first, refreshed on every heartbeat.
    endpoints     JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Share policy: 'open' (anyone with credit), 'allowlist', 'closed'
    share_mode    TEXT NOT NULL DEFAULT 'open',
    -- Allowlisted consumer account ids when share_mode = 'allowlist'.
    allowlist     JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- Micro-credits the owner charges per million tokens, on top of provider cost.
    markup_micro  BIGINT NOT NULL DEFAULT 0,
    -- Share cap: max concurrent requests.
    max_concurrency INTEGER NOT NULL DEFAULT 8,
    -- Whether the control-plane relay may be used.
    relay_enabled BOOLEAN NOT NULL DEFAULT true,
    -- Per-session ticket lifetime in seconds.
    session_ttl   INTEGER NOT NULL DEFAULT 900,
    online        BOOLEAN NOT NULL DEFAULT false,
    last_seen     TIMESTAMPTZ,
    version       TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS nodes_owner_idx ON nodes (owner_id);
CREATE INDEX IF NOT EXISTS nodes_online_idx ON nodes (online) WHERE online;

-- Consuming accounts may pin a preferred node.
CREATE TABLE IF NOT EXISTS node_preferences (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    node_id    TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Sessions minted by the control plane. Kept so that any replica can validate a ticket handed to a
-- node that reconnects to a different replica.
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    node_id     TEXT NOT NULL,
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider    TEXT NOT NULL DEFAULT '',
    key_hex     TEXT NOT NULL,
    policy      JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions (expires_at);
