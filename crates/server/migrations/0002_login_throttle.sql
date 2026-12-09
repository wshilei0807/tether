-- Login throttle: per-source-address failure counting and temporary bans.
--
-- The table is shared by every replica, so a password spray spread across replicas still adds up.
-- `first_failure` anchors the counting window: once it is older than the configured window the
-- counter restarts at 1, which keeps an occasional typo from accumulating into a ban over weeks.
--
-- `banned_until` is an absolute time rather than a boolean plus a duration, so a ban is enforced
-- identically by a replica that just started and by one that has been up for a week.

CREATE TABLE IF NOT EXISTS login_throttle (
    -- The source address as text: an IPv4/IPv6 literal, or `unknown` when the peer is unavailable.
    ip            TEXT PRIMARY KEY,
    failures      INTEGER NOT NULL DEFAULT 0,
    first_failure TIMESTAMPTZ NOT NULL DEFAULT now(),
    banned_until  TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Sweeping expired rows uses this index; the primary key already covers the hot lookup path.
CREATE INDEX IF NOT EXISTS login_throttle_banned_idx ON login_throttle (banned_until);
