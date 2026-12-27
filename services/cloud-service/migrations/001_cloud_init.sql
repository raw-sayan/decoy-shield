-- Phase 6: Private cloud service tables (Postgres via SQLx)
-- Stores project API key hashes (never raw keys) and privacy-safe alert metadata (never customer records).

CREATE TABLE IF NOT EXISTS cloud_projects (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  alert_email text NOT NULL,
  api_key_hash text NOT NULL UNIQUE,
  api_key_prefix text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cloud_alert_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES cloud_projects(id) ON DELETE CASCADE,
  client_event_id uuid NOT NULL,
  event_type text NOT NULL CHECK (
    event_type IN ('decoy_record_id', 'decoy_record_email', 'decoy_login', 'decoy_api_key', 'decoy_route')
  ),
  block_scope text NOT NULL CHECK (
    block_scope IN ('session+user', 'session', 'api_key+ip', 'api_key', 'ip', 'none')
  ),
  route_pattern text NOT NULL,
  http_method text NOT NULL,
  field_names jsonb NOT NULL DEFAULT '[]'::jsonb,
  field_types jsonb NOT NULL DEFAULT '{}'::jsonb,
  ip_hash text,
  occurred_at timestamptz NOT NULL,
  email_sent boolean NOT NULL DEFAULT false,
  received_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, client_event_id)
);

CREATE INDEX IF NOT EXISTS idx_cloud_alert_events_project_time
  ON cloud_alert_events (project_id, occurred_at DESC);
