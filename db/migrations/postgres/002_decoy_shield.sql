-- Decoy Shield v0.2 Postgres / Supabase schema
-- Follows Supabase best practices:
-- - bigint generated always as identity primary keys
-- - Row Level Security (RLS) enabled on ALL shield_* tables (no permissive policies for anon/authenticated)
-- - Privileges revoked from PUBLIC, anon, and authenticated; granted only to service_role (backend only)
-- Never expose SUPABASE_SERVICE_ROLE_KEY or DATABASE_URL to frontend clients.

CREATE TABLE IF NOT EXISTS public.shield_decoys (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  decoy_type text NOT NULL CHECK (decoy_type IN ('user_record', 'api_key', 'route')),
  target_table text,
  record_id text,
  email_hash text,
  key_hash text,
  key_prefix text,
  route_pattern text,
  label text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_record
  ON public.shield_decoys (target_table, record_id)
  WHERE active = true AND record_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_email
  ON public.shield_decoys (email_hash)
  WHERE active = true AND email_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_key
  ON public.shield_decoys (key_hash)
  WHERE active = true AND key_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_route
  ON public.shield_decoys (route_pattern)
  WHERE active = true AND route_pattern IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.shield_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  client_event_id uuid NOT NULL UNIQUE,
  event_type text NOT NULL CHECK (
    event_type IN ('decoy_record_id', 'decoy_record_email', 'decoy_login', 'decoy_api_key', 'decoy_route')
  ),
  block_scope text NOT NULL CHECK (
    block_scope IN ('session+user', 'session', 'api_key+ip', 'api_key', 'ip', 'none')
  ),
  target_hash text NOT NULL,
  ip_hash text,
  field_names jsonb NOT NULL DEFAULT '[]'::jsonb,
  field_types jsonb NOT NULL DEFAULT '{}'::jsonb,
  route_pattern text NOT NULL,
  http_method text NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_shield_events_occurred_at
  ON public.shield_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS public.shield_blocklist (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  scope text NOT NULL CHECK (scope IN ('session', 'user', 'api_key', 'ip')),
  identifier_hash text NOT NULL,
  reason text NOT NULL,
  trigger_event_id bigint REFERENCES public.shield_events(id) ON DELETE SET NULL,
  expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_shield_blocklist_active_lookup
  ON public.shield_blocklist (scope, identifier_hash)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS public.shield_outbox (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id bigint NOT NULL REFERENCES public.shield_events(id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts integer NOT NULL DEFAULT 0,
  next_retry_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  sent_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_shield_outbox_pending
  ON public.shield_outbox (next_retry_at)
  WHERE status = 'pending';

-- Enable Row Level Security on ALL shield_* tables (default-deny for anon and authenticated)
ALTER TABLE public.shield_decoys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_blocklist ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_outbox ENABLE ROW LEVEL SECURITY;

-- Layer 1: revoke all direct access from PUBLIC, anon, and authenticated
REVOKE ALL ON TABLE public.shield_decoys FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_events FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_blocklist FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_outbox FROM PUBLIC, anon, authenticated;

REVOKE ALL ON SEQUENCE public.shield_decoys_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_events_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_blocklist_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_outbox_id_seq FROM PUBLIC, anon, authenticated;

-- Grant CRUD exclusively to Supabase service_role (backend only)
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_decoys TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_events TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_blocklist TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_outbox TO service_role;

GRANT USAGE, SELECT ON SEQUENCE public.shield_decoys_id_seq TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.shield_events_id_seq TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.shield_blocklist_id_seq TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.shield_outbox_id_seq TO service_role;
