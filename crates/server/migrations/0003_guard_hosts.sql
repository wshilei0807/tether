-- Operator-delivered guard host list.
--
-- One row per host. The client unions this list with its built-in provider list, so a row can only
-- ever widen the block. A separate revision counter lets a client skip work when nothing changed,
-- and the admin endpoints rewrite the whole set inside a transaction so a client never observes a
-- half-updated list.
--
-- `host` is stored normalised (lowercase, no trailing dot) by the server before insert; the unique
-- index makes a duplicate an idempotent no-op rather than an error.

CREATE TABLE IF NOT EXISTS guard_hosts (
    host       TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bumped by the admin write path on every change; the client compares it to decide whether to
-- re-apply. A single-row table keeps the read cheap and the transaction short.
CREATE TABLE IF NOT EXISTS guard_hosts_revision (
    id         SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    revision   BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO guard_hosts_revision (id, revision) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
