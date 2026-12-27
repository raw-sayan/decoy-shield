import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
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

interface SqliteDecoyRow {
  id: number;
  decoy_type: DecoyType;
  target_table: string | null;
  record_id: string | null;
  email_hash: string | null;
  key_hash: string | null;
  key_prefix: string | null;
  route_pattern: string | null;
  label: string;
  active: number;
  created_at: string;
}

interface SqliteBlockRow {
  id: number;
  scope: BlockTargetScope;
  identifier_hash: string;
  reason: string;
  trigger_event_id: number | null;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

interface SqliteEventRow {
  id: number;
  client_event_id: string;
  event_type: DecoyEventType;
  block_scope: BlockScope;
  target_hash: string;
  ip_hash: string | null;
  field_names: string;
  field_types: string;
  route_pattern: string;
  http_method: string;
  occurred_at: string;
}

interface SqliteOutboxRow {
  id: number;
  event_id: number;
  payload: string;
  status: 'pending' | 'sent' | 'failed';
  attempts: number;
  next_retry_at: string;
  last_error: string | null;
  sent_at: string | null;
  created_at: string;
}

function mapDecoy(row: SqliteDecoyRow): DecoyRecord {
  return {
    id: row.id,
    decoyType: row.decoy_type,
    targetTable: row.target_table,
    recordId: row.record_id,
    emailHash: row.email_hash,
    keyHash: row.key_hash,
    keyPrefix: row.key_prefix,
    routePattern: row.route_pattern,
    label: row.label,
    active: row.active === 1,
    createdAt: row.created_at,
  };
}

function mapBlock(row: SqliteBlockRow): BlockEntry {
  return {
    id: row.id,
    scope: row.scope,
    identifierHash: row.identifier_hash,
    reason: row.reason,
    triggerEventId: row.trigger_event_id,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
  };
}

function mapEvent(row: SqliteEventRow): ShieldEventRecord {
  return {
    id: row.id,
    clientEventId: row.client_event_id,
    eventType: row.event_type,
    blockScope: row.block_scope,
    targetHash: row.target_hash,
    ipHash: row.ip_hash,
    fieldNames: JSON.parse(row.field_names) as string[],
    fieldTypes: JSON.parse(row.field_types) as Record<string, string>,
    routePattern: row.route_pattern,
    httpMethod: row.http_method,
    occurredAt: row.occurred_at,
  };
}

function mapOutbox(row: SqliteOutboxRow): OutboxRecord {
  return {
    id: row.id,
    eventId: row.event_id,
    payload: row.payload,
    status: row.status,
    attempts: row.attempts,
    nextRetryAt: row.next_retry_at,
    lastError: row.last_error,
    sentAt: row.sent_at,
    createdAt: row.created_at,
  };
}

const DEFAULT_SHIELD_SCHEMA_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../../../db/migrations/002_decoy_shield.sql'
);

const SHIELD_SCHEMA_FALLBACK = `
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
CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_record ON shield_decoys (target_table, record_id) WHERE active = 1 AND record_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_email ON shield_decoys (email_hash) WHERE active = 1 AND email_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_key ON shield_decoys (key_hash) WHERE active = 1 AND key_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_shield_decoys_active_route ON shield_decoys (route_pattern) WHERE active = 1 AND route_pattern IS NOT NULL;
CREATE TABLE IF NOT EXISTS shield_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_event_id TEXT NOT NULL UNIQUE,
  event_type TEXT NOT NULL CHECK (event_type IN ('decoy_record_id', 'decoy_record_email', 'decoy_login', 'decoy_api_key', 'decoy_route')),
  block_scope TEXT NOT NULL CHECK (block_scope IN ('session+user', 'session', 'api_key+ip', 'api_key', 'ip', 'none')),
  target_hash TEXT NOT NULL,
  ip_hash TEXT,
  field_names TEXT NOT NULL DEFAULT '[]',
  field_types TEXT NOT NULL DEFAULT '{}',
  route_pattern TEXT NOT NULL,
  http_method TEXT NOT NULL,
  occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
) STRICT;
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
CREATE INDEX IF NOT EXISTS idx_shield_blocklist_active_lookup ON shield_blocklist (scope, identifier_hash) WHERE revoked_at IS NULL;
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
CREATE INDEX IF NOT EXISTS idx_shield_outbox_pending ON shield_outbox (next_retry_at) WHERE status = 'pending';
`;

function assertSafeTableName(name: string): string {
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name)) {
    throw new Error(`Invalid SQL table name: ${name}`);
  }
  return name;
}

/**
 * SQLite implementation of `ShieldStore` using Node's built-in `node:sqlite`.
 * Keeps all queries parameterized and never exposes raw decoy emails or keys.
 */
export class SqliteShieldStore implements ShieldStore {
  public readonly db: DatabaseSync;
  private readonly ownsConnection: boolean;

  constructor(dbOrPath: string | DatabaseSync) {
    if (typeof dbOrPath === 'string') {
      if (dbOrPath !== ':memory:') {
        fs.mkdirSync(path.dirname(path.resolve(dbOrPath)), { recursive: true });
      }
      this.db = new DatabaseSync(dbOrPath, {
        enableForeignKeyConstraints: true,
        timeout: 5000,
      });
      this.db.exec('PRAGMA foreign_keys = ON;');
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.ownsConnection = true;
    } else {
      this.db = dbOrPath;
      this.db.exec('PRAGMA foreign_keys = ON;');
      this.ownsConnection = false;
    }
  }

  async ensureSchema(): Promise<void> {
    const sql = fs.existsSync(DEFAULT_SHIELD_SCHEMA_PATH)
      ? fs.readFileSync(DEFAULT_SHIELD_SCHEMA_PATH, 'utf8')
      : SHIELD_SCHEMA_FALLBACK;
    this.db.exec(sql);
  }

  async listActiveDecoys(): Promise<DecoyRecord[]> {
    const rows = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys
         WHERE active = 1
         ORDER BY id ASC`
      )
      .all() as unknown as SqliteDecoyRow[];
    return rows.map(mapDecoy);
  }

  async findActiveDecoyByRecordId(targetTable: string, recordId: string): Promise<DecoyRecord | null> {
    const row = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys
         WHERE active = 1 AND decoy_type = 'user_record' AND target_table = ? AND record_id = ?
         LIMIT 1`
      )
      .get(targetTable, recordId) as unknown as SqliteDecoyRow | undefined;
    return row ? mapDecoy(row) : null;
  }

  async findActiveDecoyByEmailHash(emailHash: string): Promise<DecoyRecord | null> {
    const row = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys
         WHERE active = 1 AND decoy_type = 'user_record' AND email_hash = ?
         LIMIT 1`
      )
      .get(emailHash) as unknown as SqliteDecoyRow | undefined;
    return row ? mapDecoy(row) : null;
  }

  async findActiveDecoyByKeyHash(keyHash: string): Promise<DecoyRecord | null> {
    const row = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys
         WHERE active = 1 AND decoy_type = 'api_key' AND key_hash = ?
         LIMIT 1`
      )
      .get(keyHash) as unknown as SqliteDecoyRow | undefined;
    return row ? mapDecoy(row) : null;
  }

  async countActiveDecoysByType(type: 'user_record' | 'api_key' | 'route'): Promise<number> {
    const row = this.db
      .prepare(`SELECT count(*) AS count FROM shield_decoys WHERE active = 1 AND decoy_type = ?`)
      .get(type) as { count: number };
    return Number(row.count);
  }

  async insertUserDecoy(input: CreateUserDecoyInput): Promise<DecoyRecord> {
    const res = this.db
      .prepare(
        `INSERT INTO shield_decoys (decoy_type, target_table, record_id, email_hash, label, active)
         VALUES ('user_record', ?, ?, ?, ?, 1)`
      )
      .run(input.targetTable, input.recordId, input.emailHash, input.label);

    const row = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys WHERE id = ?`
      )
      .get(Number(res.lastInsertRowid)) as unknown as SqliteDecoyRow | undefined;
    if (!row) {
      throw new Error('Failed to read inserted user decoy record.');
    }
    return mapDecoy(row);
  }

  async insertApiKeyDecoy(input: CreateApiKeyDecoyInput): Promise<DecoyRecord> {
    const res = this.db
      .prepare(
        `INSERT INTO shield_decoys (decoy_type, key_hash, key_prefix, label, active)
         VALUES ('api_key', ?, ?, ?, 1)`
      )
      .run(input.keyHash, input.keyPrefix, input.label);

    const row = this.db
      .prepare(
        `SELECT id, decoy_type, target_table, record_id, email_hash, key_hash, key_prefix, route_pattern, label, active, created_at
         FROM shield_decoys WHERE id = ?`
      )
      .get(Number(res.lastInsertRowid)) as unknown as SqliteDecoyRow | undefined;
    if (!row) {
      throw new Error('Failed to read inserted API key decoy record.');
    }
    return mapDecoy(row);
  }

  async getExistingUserStats(targetTable: string): Promise<ExistingUserStats> {
    const safeTable = assertSafeTableName(targetTable);

    // Check that the table exists and has all columns required by Full mode.
    const tableRow = this.db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`)
      .get(safeTable) as { name: string } | undefined;

    if (!tableRow) {
      throw new Error(
        `Table "${safeTable}" does not exist in this database. ` +
          `Create it first (with columns: id, email, full_name, role, password_hash, created_at), ` +
          `or run "decoy-shield init --lite" for Lite mode (decoy API key + decoy routes only, no users table needed).`
      );
    }

    const columns = (
      this.db.prepare(`PRAGMA table_info(${safeTable})`).all() as Array<{ name: string }>
    ).map((c) => c.name);
    const requiredColumns = ['id', 'email', 'full_name', 'role', 'password_hash', 'created_at'];
    const missingColumns = requiredColumns.filter((col) => !columns.includes(col));

    if (missingColumns.length > 0) {
      throw new Error(
        `Table "${safeTable}" is missing required column(s): ${missingColumns.join(', ')}. ` +
          `Full mode expects columns: ${requiredColumns.join(', ')}. ` +
          `Or run "decoy-shield init --lite" for Lite mode (decoy API key + decoy routes only, no users table needed).`
      );
    }

    const rows = this.db
      .prepare(`SELECT id, email, created_at FROM ${safeTable} ORDER BY id ASC`)
      .all() as unknown as Array<{ id: number; email: string; created_at: string }>;

    const usedIds = new Set<number>();
    const usedEmails = new Set<string>();
    let minId: number | null = null;
    let maxId: number | null = null;
    let minCreatedAtMs: number | null = null;
    let maxCreatedAtMs: number | null = null;
    let sampleDomain: string | null = null;
    let userNumberMatches = 0;

    for (const row of rows) {
      usedIds.add(Number(row.id));
      const lowerEmail = row.email.trim().toLowerCase();
      usedEmails.add(lowerEmail);

      if (minId === null || row.id < minId) minId = Number(row.id);
      if (maxId === null || row.id > maxId) maxId = Number(row.id);

      const ms = Date.parse(row.created_at);
      if (!Number.isNaN(ms)) {
        if (minCreatedAtMs === null || ms < minCreatedAtMs) minCreatedAtMs = ms;
        if (maxCreatedAtMs === null || ms > maxCreatedAtMs) maxCreatedAtMs = ms;
      }

      if (!sampleDomain) {
        const at = lowerEmail.indexOf('@');
        if (at !== -1) {
          sampleDomain = lowerEmail.slice(at + 1);
        }
      }
      if (/^user\d+@/.test(lowerEmail)) {
        userNumberMatches += 1;
      }
    }

    return {
      count: rows.length,
      minId,
      maxId,
      minCreatedAtMs,
      maxCreatedAtMs,
      usedIds,
      usedEmails,
      sampleDomain,
      usesUserNumberPattern: rows.length > 0 && userNumberMatches / rows.length >= 0.5,
    };
  }

  async insertSyntheticUser(targetTable: string, row: NewSyntheticUserRow): Promise<string> {
    const safeTable = assertSafeTableName(targetTable);
    if (row.id !== undefined) {
      this.db
        .prepare(
          `INSERT INTO ${safeTable} (id, email, full_name, role, password_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(row.id, row.email, row.fullName, row.role, row.passwordHash, row.createdAt);
      return String(row.id);
    }

    const res = this.db
      .prepare(
        `INSERT INTO ${safeTable} (email, full_name, role, password_hash, created_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(row.email, row.fullName, row.role, row.passwordHash, row.createdAt);
    return String(res.lastInsertRowid);
  }

  async listActiveBlocks(): Promise<BlockEntry[]> {
    const rows = this.db
      .prepare(
        `SELECT id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at
         FROM shield_blocklist
         WHERE revoked_at IS NULL
         ORDER BY id ASC`
      )
      .all() as unknown as SqliteBlockRow[];

    const nowMs = Date.now();
    return rows
      .filter((row) => row.expires_at === null || Date.parse(row.expires_at) > nowMs)
      .map(mapBlock);
  }

  async recordEventAndBlocks(input: RecordEventAndBlocksInput): Promise<{
    eventId: number;
    outboxId: number;
    blocks: BlockEntry[];
  }> {
    this.db.exec('BEGIN');
    try {
      const eventRes = this.db
        .prepare(
          `INSERT INTO shield_events (
            client_event_id, event_type, block_scope, target_hash, ip_hash,
            field_names, field_types, route_pattern, http_method, occurred_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          input.clientEventId,
          input.eventType,
          input.blockScope,
          input.targetHash,
          input.ipHash,
          JSON.stringify(input.fieldNames),
          JSON.stringify(input.fieldTypes),
          input.routePattern,
          input.httpMethod,
          input.occurredAt
        );
      const eventId = Number(eventRes.lastInsertRowid);

      const blocks: BlockEntry[] = [];
      const insertBlock = this.db.prepare(
        `INSERT INTO shield_blocklist (scope, identifier_hash, reason, trigger_event_id, expires_at)
         VALUES (?, ?, ?, ?, ?)`
      );
      const selectBlock = this.db.prepare(
        `SELECT id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at
         FROM shield_blocklist WHERE id = ?`
      );

      for (const b of input.blocks) {
        const blockRes = insertBlock.run(b.scope, b.identifierHash, b.reason, eventId, b.expiresAt);
        const row = selectBlock.get(Number(blockRes.lastInsertRowid)) as unknown as SqliteBlockRow;
        blocks.push(mapBlock(row));
      }

      const outboxRes = this.db
        .prepare(
          `INSERT INTO shield_outbox (event_id, payload, status)
           VALUES (?, ?, 'pending')`
        )
        .run(eventId, JSON.stringify(input.outboxPayload));
      const outboxId = Number(outboxRes.lastInsertRowid);

      this.db.exec('COMMIT');
      return { eventId, outboxId, blocks };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  async listEvents(limit = 50): Promise<ShieldEventRecord[]> {
    const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT id, client_event_id, event_type, block_scope, target_hash, ip_hash,
                field_names, field_types, route_pattern, http_method, occurred_at
         FROM shield_events
         ORDER BY id DESC
         LIMIT ?`
      )
      .all(safeLimit) as unknown as SqliteEventRow[];
    return rows.map(mapEvent);
  }

  async revokeBlockById(blockId: number): Promise<BlockEntry | null> {
    this.db
      .prepare(
        `UPDATE shield_blocklist
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ? AND revoked_at IS NULL`
      )
      .run(blockId);

    const row = this.db
      .prepare(
        `SELECT id, scope, identifier_hash, reason, trigger_event_id, expires_at, revoked_at, created_at
         FROM shield_blocklist WHERE id = ?`
      )
      .get(blockId) as unknown as SqliteBlockRow | undefined;
    return row ? mapBlock(row) : null;
  }

  async revokeAllActiveBlocks(): Promise<number> {
    const res = this.db
      .prepare(
        `UPDATE shield_blocklist
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE revoked_at IS NULL`
      )
      .run();
    return Number(res.changes);
  }

  async listPendingOutbox(limit = 20): Promise<OutboxRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    const nowIso = new Date().toISOString();
    const rows = this.db
      .prepare(
        `SELECT id, event_id, payload, status, attempts, next_retry_at, last_error, sent_at, created_at
         FROM shield_outbox
         WHERE status = 'pending' AND next_retry_at <= ?
         ORDER BY id ASC
         LIMIT ?`
      )
      .all(nowIso, safeLimit) as unknown as SqliteOutboxRow[];
    return rows.map(mapOutbox);
  }

  async markOutboxSent(outboxId: number): Promise<void> {
    this.db
      .prepare(
        `UPDATE shield_outbox
         SET status = 'sent',
             attempts = attempts + 1,
             sent_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             last_error = NULL
         WHERE id = ?`
      )
      .run(outboxId);
  }

  async markOutboxFailed(outboxId: number, errorMessage: string, retryAfterMs: number): Promise<void> {
    const nextRetryIso = new Date(Date.now() + Math.max(1000, retryAfterMs)).toISOString();
    this.db
      .prepare(
        `UPDATE shield_outbox
         SET attempts = attempts + 1,
             next_retry_at = ?,
             last_error = ?
         WHERE id = ?`
      )
      .run(nextRetryIso, errorMessage.slice(0, 500), outboxId);
  }

  /**
   * Prunes old events, expired/revoked blocks, and outbox rows according to retention & size limits.
   * GUARANTEES: Active (unrevoked and unexpired) blocklist entries are NEVER deleted.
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
    const nowIso = new Date(nowMs).toISOString();
    const eventCutoff = new Date(nowMs - eventDays * dayMs).toISOString();
    const blockCutoff = new Date(nowMs - expiredBlockDays * dayMs).toISOString();
    const outboxCutoff = new Date(nowMs - outboxDays * dayMs).toISOString();

    this.db.exec('BEGIN');
    try {
      // 1. Prune outbox rows by age (sent/failed first; then cap total size preferring sent/failed)
      let deletedOutbox = 0;
      deletedOutbox += Number(
        this.db
          .prepare(`DELETE FROM shield_outbox WHERE status IN ('sent', 'failed') AND created_at < ?`)
          .run(outboxCutoff).changes
      );
      deletedOutbox += Number(
        this.db
          .prepare(`DELETE FROM shield_outbox WHERE created_at < ?`)
          .run(outboxCutoff).changes
      );
      const outboxCount = (this.db.prepare(`SELECT count(*) AS c FROM shield_outbox`).get() as { c: number }).c;
      if (outboxCount > maxOutbox) {
        const excess = outboxCount - maxOutbox;
        deletedOutbox += Number(
          this.db
            .prepare(
              `DELETE FROM shield_outbox
               WHERE id IN (
                 SELECT id FROM shield_outbox
                 ORDER BY CASE WHEN status = 'sent' THEN 0 WHEN status = 'failed' THEN 1 ELSE 2 END, id ASC
                 LIMIT ?
               )`
            )
            .run(excess).changes
        );
      }

      // 2. Prune ONLY expired or revoked blocks — NEVER delete active blocks!
      const inactivePredicate = `(revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?))`;
      let deletedExpiredBlocks = 0;
      deletedExpiredBlocks += Number(
        this.db
          .prepare(
            `DELETE FROM shield_blocklist
             WHERE ${inactivePredicate}
               AND COALESCE(revoked_at, expires_at) < ?`
          )
          .run(nowIso, blockCutoff).changes
      );
      const inactiveCount = (
        this.db
          .prepare(`SELECT count(*) AS c FROM shield_blocklist WHERE ${inactivePredicate}`)
          .get(nowIso) as { c: number }
      ).c;
      if (inactiveCount > maxExpiredBlocks) {
        const excess = inactiveCount - maxExpiredBlocks;
        deletedExpiredBlocks += Number(
          this.db
            .prepare(
              `DELETE FROM shield_blocklist
               WHERE id IN (
                 SELECT id FROM shield_blocklist
                 WHERE ${inactivePredicate}
                 ORDER BY id ASC
                 LIMIT ?
               )`
            )
            .run(nowIso, excess).changes
        );
      }

      // 3. Prune shield_events by age and max count (note: ON DELETE SET NULL keeps active blocklist rows safe)
      let deletedEvents = 0;
      deletedEvents += Number(
        this.db.prepare(`DELETE FROM shield_events WHERE occurred_at < ?`).run(eventCutoff).changes
      );
      const eventCount = (this.db.prepare(`SELECT count(*) AS c FROM shield_events`).get() as { c: number }).c;
      if (eventCount > maxEvents) {
        const excess = eventCount - maxEvents;
        deletedEvents += Number(
          this.db
            .prepare(
              `DELETE FROM shield_events
               WHERE id IN (
                 SELECT id FROM shield_events
                 ORDER BY id ASC
                 LIMIT ?
               )`
            )
            .run(excess).changes
        );
      }

      this.db.exec('COMMIT');
      return { deletedEvents, deletedExpiredBlocks, deletedOutbox };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  async close(): Promise<void> {
    if (this.ownsConnection) {
      this.db.close();
    }
  }
}
