-- Phase 1: Decoy Shield private server-side tables (SQLite)
-- The SQLite database file lives outside any static folder and is never publicly served or committed to git.
-- Designed to match the future Postgres/Supabase adapter behind the storage interface.

-- 1. Private decoy marker table (never exposed in any API response)
CREATE TABLE IF NOT EXISTS shield_decoys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  decoy_type TEXT NOT NULL CHECK (decoy_type IN ('user_record', 'api_key', 'route')),
  target_table TEXT,
  record_id TEXT,
  email_hash TEXT,
  key_hash TEXT,
  key_prefix TEXT,
  route_pattern TEXT,
  label TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_record
  ON shield_decoys (target_table, record_id)
  WHERE active = 1 AND record_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_email
  ON shield_decoys (email_hash)
  WHERE active = 1 AND email_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_key
  ON shield_decoys (key_hash)
  WHERE active = 1 AND key_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_route
  ON shield_decoys (route_pattern)
  WHERE active = 1 AND route_pattern IS NOT NULL;

-- 2. Local audit log of decoy hits (zero passwords, tokens, raw IPs, or customer data)
CREATE TABLE IF NOT EXISTS shield_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_event_id TEXT NOT NULL UNIQUE,
  event_type TEXT NOT NULL CHECK (
    event_type IN ('decoy_record_id', 'decoy_record_email', 'decoy_login', 'decoy_api_key', 'decoy_route')
  ),
  block_scope TEXT NOT NULL CHECK (
    block_scope IN ('session+user', 'session', 'api_key+ip', 'api_key', 'ip', 'none')
  ),
  target_hash TEXT NOT NULL,
  ip_hash TEXT,
  field_names TEXT NOT NULL DEFAULT '[]',
  field_types TEXT NOT NULL DEFAULT '{}',
  route_pattern TEXT NOT NULL,
  http_method TEXT NOT NULL,
  occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_shield_events_occurred_at
  ON shield_events (occurred_at DESC);

-- 3. Active blocklist checked on every protected request
-- Note: expires_at IS NULL for session/user/api_key blocks (manual unblock only).
--       expires_at is set (+15 min default) for IP blocks.
CREATE TABLE IF NOT EXISTS shield_blocklist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL CHECK (scope IN ('session', 'user', 'api_key', 'ip')),
  identifier_hash TEXT NOT NULL,
  reason TEXT NOT NULL,
  trigger_event_id INTEGER REFERENCES shield_events(id) ON DELETE SET NULL,
  expires_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_shield_blocklist_active_lookup
  ON shield_blocklist (scope, identifier_hash)
  WHERE revoked_at IS NULL;

-- 4. Durable outbox queue for alert delivery (never blocks the user request)
CREATE TABLE IF NOT EXISTS shield_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id INTEGER NOT NULL REFERENCES shield_events(id) ON DELETE CASCADE,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_retry_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_error TEXT,
  sent_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_shield_outbox_pending
  ON shield_outbox (next_retry_at)
  WHERE status = 'pending';
