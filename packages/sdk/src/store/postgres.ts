import type {
  BlockEntry,
  BlockScope,
  BlockTargetScope,
  DecoyEventType,
  DecoyRecord,
  DecoyType,
  OutboxRecord,
  RetentionConfig,
  RetentionResult,
  ShieldEventRecord,
} from '../types.js';
import type {
  CreateApiKeyDecoyInput,
  CreateUserDecoyInput,
  ExistingUserStats,
  NewSyntheticUserRow,
  RecordEventAndBlocksInput,
  ShieldStore,
} from './interface.js';

export interface PgQueryResult<Row = Record<string, unknown>> {
  rows: Row[];
  rowCount: number | null;
}

export interface PgClientLike {
  query<Row = Record<string, unknown>>(text: string, values?: unknown[]): Promise<PgQueryResult<Row>>;
  release(): void;
}

export interface PgPoolLike {
  query<Row = Record<string, unknown>>(text: string, values?: unknown[]): Promise<PgQueryResult<Row>>;
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

/**
 * Full Postgres / Supabase schema SQL with RLS enabled, anon/authenticated revoked,
 * and CRUD granted only to `service_role`.
 */
export const POSTGRES_SHIELD_SCHEMA_SQL = `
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

ALTER TABLE public.shield_decoys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_blocklist ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shield_outbox ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.shield_decoys FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_events FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_blocklist FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.shield_outbox FROM PUBLIC, anon, authenticated;

REVOKE ALL ON SEQUENCE public.shield_decoys_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_events_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_blocklist_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.shield_outbox_id_seq FROM PUBLIC, anon, authenticated;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_decoys TO service_role;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_events TO service_role;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_blocklist TO service_role;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.shield_outbox TO service_role;
    GRANT USAGE, SELECT ON SEQUENCE public.shield_decoys_id_seq TO service_role;
    GRANT USAGE, SELECT ON SEQUENCE public.shield_events_id_seq TO service_role;
    GRANT USAGE, SELECT ON SEQUENCE public.shield_blocklist_id_seq TO service_role;
    GRANT USAGE, SELECT ON SEQUENCE public.shield_outbox_id_seq TO service_role;
  END IF;
END
$$;
`;

interface PgDecoyRow {
  id: string | number;
  decoy_type: DecoyType;
  target_table: string | null;
  record_id: string | null;
  email_hash: string | null;
  key_hash: string | null;
  key_prefix: string | null;
  route_pattern: string | null;
  label: string;
  active: boolean;
  created_at: Date | string;
}

interface PgBlockRow {
  id: string | number;
  scope: BlockTargetScope;
  identifier_hash: string;
  reason: string;
  trigger_event_id: string | number | null;
  expires_at: Date | string | null;
  revoked_at: Date | string | null;
  created_at: Date | string;
}

interface PgEventRow {
  id: string | number;
  client_event_id: string;
  event_type: DecoyEventType;
  block_scope: BlockScope;
  target_hash: string;
  ip_hash: string | null;
  field_names: string[] | string;
  field_types: Record<string, string> | string;
  route_pattern: string;
  http_method: string;
  occurred_at: Date | string;
}

interface PgOutboxRow {
  id: string | number;
  event_id: string | number;
  payload: unknown;
  status: 'pending' | 'sent' | 'failed';
  attempts: number;
  next_retry_at: Date | string;
  last_error: string | null;
  sent_at: Date | string | null;
  created_at: Date | string;
}

function toIso(value: Date | string | null): string | null {
  if (value === null) return null;
  return value instanceof Date ? value.toISOString() : value;
}

function mapDecoy(row: PgDecoyRow): DecoyRecord {
  return {
    id: Number(row.id),
    decoyType: row.decoy_type,
    targetTable: row.target_table,
    recordId: row.record_id,
    emailHash: row.email_hash,
    keyHash: row.key_hash,
    keyPrefix: row.key_prefix,
    routePattern: row.route_pattern,
    label: row.label,
    active: Boolean(row.active),
    createdAt: toIso(row.created_at) ?? '',
  };
}

function mapBlock(row: PgBlockRow): BlockEntry {
  return {
    id: Number(row.id),
    scope: row.scope,
    identifierHash: row.identifier_hash,
    reason: row.reason,
    triggerEventId: row.trigger_event_id === null ? null : Number(row.trigger_event_id),
    expiresAt: toIso(row.expires_at),
    revokedAt: toIso(row.revoked_at),
    createdAt: toIso(row.created_at) ?? '',
  };
}

function mapEvent(row: PgEventRow): ShieldEventRecord {
  return {
    id: Number(row.id),
    clientEventId: row.client_event_id,
    eventType: row.event_type,
    blockScope: row.block_scope,
    targetHash: row.target_hash,
    ipHash: row.ip_hash,
    fieldNames:
      typeof row.field_names === 'string'
        ? (JSON.parse(row.field_names) as string[])
        : row.field_names,
    fieldTypes:
      typeof row.field_types === 'string'
        ? (JSON.parse(row.field_types) as Record<string, string>)
        : row.field_types,
    routePattern: row.route_pattern,
    httpMethod: row.http_method,
    occurredAt: toIso(row.occurred_at) ?? '',
  };
}

function mapOutbox(row: PgOutboxRow): OutboxRecord {
  return {
    id: Number(row.id),
    eventId: Number(row.event_id),
    payload: typeof row.payload === 'string' ? row.payload : JSON.stringify(row.payload),
    status: row.status,
    attempts: Number(row.attempts),
    nextRetryAt: toIso(row.next_retry_at) ?? '',
    lastError: row.last_error,
    sentAt: toIso(row.sent_at),
    createdAt: toIso(row.created_at) ?? '',
  };
}

function assertSafeTableName(name: string): string {
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name)) {
    throw new Error(`Invalid SQL table name: ${name}`);
  }
  return name;
}

/**
 * Postgres / Supabase implementation of `ShieldStore`.
 * Pass an existing `pg.Pool` (recommended) so SQLite-only users do not need `pg` installed.
 * All queries are parameterized ($1, $2, ...), and `ensureSchema()` enables RLS.
 */
export class PostgresShieldStore implements ShieldStore {
  private readonly pool: PgPoolLike;
  private readonly ownsPool: boolean;

  constructor(pool: PgPoolLike, options?: { ownsPool?: boolean }) {
    this.pool = pool;
    this.ownsPool = options?.ownsPool ?? false;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(POSTGRES_SHIELD_SCHEMA_SQL);
  }

  async listActiveDecoys(): Promise<DecoyRecord[]> {
    const res = await this.pool.query<PgDecoyRow>(
      `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
       FROM public.shield_decoys
       WHERE active = true
       ORDER BY id ASC`
    );
    return res.rows.map(mapDecoy);
  }

  async findActiveDecoyByRecordId(targetTable: string, recordId: string): Promise<DecoyRecord | null> {
    const res = await this.pool.query<PgDecoyRow>(
      `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
       FROM public.shield_decoys
       WHERE active = true AND decoy_type = 'user_record' AND target_table = $1 AND record_id = $2
       LIMIT 1`,
      [targetTable, recordId]
    );
    return res.rows[0] ? mapDecoy(res.rows[0]) : null;
  }

  async findActiveDecoyByEmailHash(emailHash: string): Promise<DecoyRecord | null> {
    const res = await this.pool.query<PgDecoyRow>(
      `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
       FROM public.shield_decoys
       WHERE active = true AND decoy_type = 'user_record' AND email_hash = $1
       LIMIT 1`,
      [emailHash]
    );
    return res.rows[0] ? mapDecoy(res.rows[0]) : null;
  }

  async findActiveDecoyByKeyHash(keyHash: string): Promise<DecoyRecord | null> {
    const res = await this.pool.query<PgDecoyRow>(
      `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
       FROM public.shield_decoys
       WHERE active = true AND decoy_type = 'api_key' AND key_hash = $1
       LIMIT 1`,
      [keyHash]
    );
    return res.rows[0] ? mapDecoy(res.rows[0]) : null;
  }

  async countActiveDecoysByType(type: 'user_record' | 'api_key' | 'route'): Promise<number> {
    const res = await this.pool.query<{ count: string | number }>(
      `SELECT count(*) AS count FROM public.shield_decoys WHERE active = true AND decoy_type = $1`,
      [type]
    );
    return Number(res.rows[0]?.count ?? 0);
  }

  async insertUserDecoy(input: CreateUserDecoyInput): Promise<DecoyRecord> {
    const res = await this.pool.query<PgDecoyRow>(
      `INSERT INTO public.shield_decoys (decoy_type, target_table, record_id, email_hash, label, active)
       VALUES ('user_record', $1, $2, $3, $4, true)
       RETURNING id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at`,
      [input.targetTable, input.recordId, input.emailHash, input.label]
    );
    const row = res.rows[0];
    if (!row) throw new Error('Failed to insert user decoy record.');
    return mapDecoy(row);
  }

  async insertApiKeyDecoy(input: CreateApiKeyDecoyInput): Promise<DecoyRecord> {
    const res = await this.pool.query<PgDecoyRow>(
      `INSERT INTO public.shield_decoys (decoy_type, key_hash, key_prefix, label, active)
       VALUES ('api_key', $1, $2, $3, true)
       RETURNING id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at`,
      [input.keyHash, input.keyPrefix, input.label]
    );
    const row = res.rows[0];
    if (!row) throw new Error('Failed to insert API key decoy record.');
    return mapDecoy(row);
  }

  async getExistingUserStats(targetTable: string): Promise<ExistingUserStats> {
    const safeTable = assertSafeTableName(targetTable);
    const tableCheck = await this.pool.query<{ exists: boolean }>(
      `SELECT EXISTS (
         SELECT 1 FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = $1
       ) AS exists`,
      [safeTable]
    );
    if (!tableCheck.rows[0]?.exists) {
      throw new Error(
        `Table "public.${safeTable}" does not exist. ` +
          `Create it first (with columns: id, email, full_name, role, password_hash, created_at), ` +
          `or run "decoy-shield init --lite" for Lite mode (decoy API key + decoy routes only, no users table needed).`
      );
    }

    const colRes = await this.pool.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = $1`,
      [safeTable]
    );
    const columns = colRes.rows.map((r) => r.column_name);
    const required = ['id', 'email', 'full_name', 'role', 'password_hash', 'created_at'];
    const missing = required.filter((col) => !columns.includes(col));
    if (missing.length > 0) {
      throw new Error(
        `Table "public.${safeTable}" is missing required column(s): ${missing.join(', ')}. ` +
          `Full mode expects columns: ${required.join(', ')}. ` +
          `Or run "decoy-shield init --lite" for Lite mode.`
      );
    }

    const rowsRes = await this.pool.query<{ id: string | number; email: string; created_at: Date | string }>(
      `SELECT id, email, created_at FROM public.${safeTable} ORDER BY id ASC`
    );

    const usedIds = new Set<number>();
    const usedEmails = new Set<string>();
    let minId: number | null = null;
    let maxId: number | null = null;
    let minCreatedAtMs: number | null = null;
    let maxCreatedAtMs: number | null = null;
    let sampleDomain: string | null = null;
    let userNumberMatches = 0;

    for (const row of rowsRes.rows) {
      const idNum = Number(row.id);
      if (Number.isFinite(idNum)) {
        usedIds.add(idNum);
        if (minId === null || idNum < minId) minId = idNum;
        if (maxId === null || idNum > maxId) maxId = idNum;
      }
      const lowerEmail = row.email.trim().toLowerCase();
      usedEmails.add(lowerEmail);

      const ms = row.created_at instanceof Date ? row.created_at.getTime() : Date.parse(row.created_at);
      if (!Number.isNaN(ms)) {
        if (minCreatedAtMs === null || ms < minCreatedAtMs) minCreatedAtMs = ms;
        if (maxCreatedAtMs === null || ms > maxCreatedAtMs) maxCreatedAtMs = ms;
      }
      if (!sampleDomain) {
        const at = lowerEmail.indexOf('@');
        if (at !== -1) sampleDomain = lowerEmail.slice(at + 1);
      }
      if (/^user\d+@/.test(lowerEmail)) userNumberMatches += 1;
    }

    return {
      count: rowsRes.rows.length,
      minId,
      maxId,
      minCreatedAtMs,
      maxCreatedAtMs,
      usedIds,
      usedEmails,
      sampleDomain,
      usesUserNumberPattern: rowsRes.rows.length > 0 && userNumberMatches / rowsRes.rows.length >= 0.5,
    };
  }

  async insertSyntheticUser(targetTable: string, row: NewSyntheticUserRow): Promise<string> {
    const safeTable = assertSafeTableName(targetTable);
    if (row.id !== undefined) {
      const res = await this.pool.query<{ id: string | number }>(
        `INSERT INTO public.${safeTable} (id, email, full_name, role, password_hash, created_at)
         OVERRIDING SYSTEM VALUE
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id`,
        [row.id, row.email, row.fullName, row.role, row.passwordHash, row.createdAt]
      );
      return String(res.rows[0]?.id ?? row.id);
    }

    const res = await this.pool.query<{ id: string | number }>(
      `INSERT INTO public.${safeTable} (email, full_name, role, password_hash, created_at)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id`,
      [row.email, row.fullName, row.role, row.passwordHash, row.createdAt]
    );
    return String(res.rows[0]?.id ?? '');
  }

  async listActiveBlocks(): Promise<BlockEntry[]> {
    const res = await this.pool.query<PgBlockRow>(
      `SELECT id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at
       FROM public.shield_blocklist
       WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
       ORDER BY id ASC`
    );
    return res.rows.map(mapBlock);
  }

  async recordEventAndBlocks(input: RecordEventAndBlocksInput): Promise<{
    eventId: number;
    outboxId: number;
    blocks: BlockEntry[];
  }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const eventRes = await client.query<{ id: string | number }>(
        `INSERT INTO public.shield_events (
          client_event_id, event_type, block_scope, target_hash, ip_hash,
          field_names, field_types, route_pattern, http_method, occurred_at
        ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10)
        RETURNING id`,
        [
          input.clientEventId,
          input.eventType,
          input.blockScope,
          input.targetHash,
          input.ipHash,
          JSON.stringify(input.fieldNames),
          JSON.stringify(input.fieldTypes),
          input.routePattern,
          input.httpMethod,
          input.occurredAt,
        ]
      );
      const eventId = Number(eventRes.rows[0]?.id);

      const blocks: BlockEntry[] = [];
      for (const b of input.blocks) {
        const blockRes = await client.query<PgBlockRow>(
          `INSERT INTO public.shield_blocklist (scope, identifier_hash, reason, trigger_event_id, expires_at)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at`,
          [b.scope, b.identifierHash, b.reason, eventId, b.expiresAt]
        );
        if (blockRes.rows[0]) blocks.push(mapBlock(blockRes.rows[0]));
      }

      const outboxRes = await client.query<{ id: string | number }>(
        `INSERT INTO public.shield_outbox (event_id, payload, status)
         VALUES ($1, $2::jsonb, 'pending')
         RETURNING id`,
        [eventId, JSON.stringify(input.outboxPayload)]
      );
      const outboxId = Number(outboxRes.rows[0]?.id);

      await client.query('COMMIT');
      return { eventId, outboxId, blocks };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async listEvents(limit = 50): Promise<ShieldEventRecord[]> {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const res = await this.pool.query<PgEventRow>(
      `SELECT id, client_event_id, event_type, block_scope, target_hash, ip_hash,
              field_names, field_types, route_pattern, http_method, occurred_at
       FROM public.shield_events
       ORDER BY id DESC
       LIMIT $1`,
      [safeLimit]
    );
    return res.rows.map(mapEvent);
  }

  async revokeBlockById(blockId: number): Promise<BlockEntry | null> {
    await this.pool.query(
      `UPDATE public.shield_blocklist
       SET revoked_at = now()
       WHERE id = $1 AND revoked_at IS NULL`,
      [blockId]
    );
    const res = await this.pool.query<PgBlockRow>(
      `SELECT id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at
       FROM public.shield_blocklist WHERE id = $1`,
      [blockId]
    );
    return res.rows[0] ? mapBlock(res.rows[0]) : null;
  }

  async revokeAllActiveBlocks(): Promise<number> {
    const res = await this.pool.query(
      `UPDATE public.shield_blocklist
       SET revoked_at = now()
       WHERE revoked_at IS NULL`
    );
    return res.rowCount ?? 0;
  }

  async listPendingOutbox(limit = 20): Promise<OutboxRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const res = await this.pool.query<PgOutboxRow>(
      `SELECT id, event_id, payload, status, attempts, next_retry_at, last_error, sent_at, created_at
       FROM public.shield_outbox
       WHERE status = 'pending' AND next_retry_at <= now()
       ORDER BY id ASC
       LIMIT $1`,
      [safeLimit]
    );
    return res.rows.map(mapOutbox);
  }

  async markOutboxSent(outboxId: number): Promise<void> {
    await this.pool.query(
      `UPDATE public.shield_outbox
       SET status = 'sent',
           attempts = attempts + 1,
           sent_at = now(),
           last_error = NULL
       WHERE id = $1`,
      [outboxId]
    );
  }

  async markOutboxFailed(outboxId: number, errorMessage: string, retryAfterMs: number): Promise<void> {
    const nextRetryIso = new Date(Date.now() + Math.max(1000, retryAfterMs)).toISOString();
    await this.pool.query(
      `UPDATE public.shield_outbox
       SET attempts = attempts + 1,
           next_retry_at = $1,
           last_error = $2
       WHERE id = $3`,
      [nextRetryIso, errorMessage.slice(0, 500), outboxId]
    );
  }

  /**
   * Prunes old events, expired/revoked blocks, and outbox rows.
   * GUARANTEES: Active (unrevoked and unexpired) blocklist rows are NEVER deleted.
   */
  async pruneRetention(config: RetentionConfig = {}): Promise<RetentionResult> {
    const eventDays = Math.max(0, config.eventRetentionDays ?? 30);
    const maxEvents = Math.max(0, Math.floor(config.maxEvents ?? 10_000));
    const expiredBlockDays = Math.max(0, config.expiredBlockRetentionDays ?? 7);
    const maxExpiredBlocks = Math.max(0, Math.floor(config.maxExpiredBlocks ?? 10_000));
    const outboxDays = Math.max(0, config.outboxRetentionDays ?? 14);
    const maxOutbox = Math.max(0, Math.floor(config.maxOutbox ?? 10_000));

    const nowMs = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;
    const eventCutoff = new Date(nowMs - eventDays * dayMs).toISOString();
    const blockCutoff = new Date(nowMs - expiredBlockDays * dayMs).toISOString();
    const outboxCutoff = new Date(nowMs - outboxDays * dayMs).toISOString();

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      const outboxAge = await client.query(
        `DELETE FROM public.shield_outbox WHERE created_at < $1`,
        [outboxCutoff]
      );
      let deletedOutbox = outboxAge.rowCount ?? 0;

      const outboxExcess = await client.query(
        `DELETE FROM public.shield_outbox
         WHERE id IN (
           SELECT id FROM public.shield_outbox
           ORDER BY CASE WHEN status = 'sent' THEN 0 WHEN status = 'failed' THEN 1 ELSE 2 END, id ASC
           LIMIT GREATEST((SELECT count(*) FROM public.shield_outbox) - $1, 0)
         )`,
        [maxOutbox]
      );
      deletedOutbox += outboxExcess.rowCount ?? 0;

      const inactivePredicate = `(revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= now()))`;
      const blocksAge = await client.query(
        `DELETE FROM public.shield_blocklist
         WHERE ${inactivePredicate} AND COALESCE(revoked_at, expires_at) < $1`,
        [blockCutoff]
      );
      let deletedExpiredBlocks = blocksAge.rowCount ?? 0;

      const blocksExcess = await client.query(
        `DELETE FROM public.shield_blocklist
         WHERE id IN (
           SELECT id FROM public.shield_blocklist
           WHERE ${inactivePredicate}
           ORDER BY id ASC
           LIMIT GREATEST((SELECT count(*) FROM public.shield_blocklist WHERE ${inactivePredicate}) - $1, 0)
         )`,
        [maxExpiredBlocks]
      );
      deletedExpiredBlocks += blocksExcess.rowCount ?? 0;

      const eventsAge = await client.query(
        `DELETE FROM public.shield_events WHERE occurred_at < $1`,
        [eventCutoff]
      );
      let deletedEvents = eventsAge.rowCount ?? 0;

      const eventsExcess = await client.query(
        `DELETE FROM public.shield_events
         WHERE id IN (
           SELECT id FROM public.shield_events
           ORDER BY id ASC
           LIMIT GREATEST((SELECT count(*) FROM public.shield_events) - $1, 0)
         )`,
        [maxEvents]
      );
      deletedEvents += eventsExcess.rowCount ?? 0;

      await client.query('COMMIT');
      return { deletedEvents, deletedExpiredBlocks, deletedOutbox };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    if (this.ownsPool) {
      await this.pool.end();
    }
  }
}
