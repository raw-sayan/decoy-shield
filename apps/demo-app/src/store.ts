import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import type { SessionRecord, UserRecord, UserRole } from './types.js';

/**
 * Storage contract for the demo app.
 * Today backed by SQLite (`SqliteDemoStore`). Later a Postgres/Supabase adapter
 * can implement the exact same interface without changing routes or auth logic.
 */
export interface DemoStore {
  listUsers(search?: string): Promise<UserRecord[]>;
  getUserById(id: string): Promise<UserRecord | null>;
  getUserByEmail(email: string): Promise<UserRecord | null>;
  insertUser(input: {
    id?: number;
    email: string;
    fullName: string;
    role: UserRole;
    passwordHash: string;
    createdAt?: string;
  }): Promise<UserRecord>;
  createSession(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<SessionRecord>;
  getActiveSessionByTokenHash(tokenHash: string): Promise<SessionRecord | null>;
  revokeSessionById(sessionId: string): Promise<void>;
  close(): Promise<void>;
}

interface SqliteUserRow {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  password_hash: string;
  created_at: string;
}

interface SqliteSessionRow {
  id: string;
  user_id: number;
  token_hash: string;
  revoked_at: string | null;
  expires_at: string;
  created_at: string;
}

function mapUser(row: SqliteUserRow): UserRecord {
  return {
    id: String(row.id),
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    passwordHash: row.password_hash,
    createdAt: row.created_at,
  };
}

function mapSession(row: SqliteSessionRow): SessionRecord {
  return {
    id: row.id,
    userId: String(row.user_id),
    tokenHash: row.token_hash,
    revokedAt: row.revoked_at,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

const DEFAULT_MIGRATIONS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../../db/migrations'
);

const MIGRATION_FILES = ['001_demo_app.sql', '002_decoy_shield.sql'];

/**
 * Applies SQLite schema migrations idempotently to an open DatabaseSync handle.
 */
export function runSqliteMigrations(db: DatabaseSync, migrationsDir = DEFAULT_MIGRATIONS_DIR): void {
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');

  for (const file of MIGRATION_FILES) {
    const sqlPath = path.join(migrationsDir, file);
    const sql = fs.readFileSync(sqlPath, 'utf8');
    db.exec('BEGIN');
    try {
      db.exec(sql);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

/**
 * SQLite store using Node's built-in `node:sqlite` (`DatabaseSync`).
 * All queries are parameterized. Database file stays outside static folders.
 */
export class SqliteDemoStore implements DemoStore {
  public readonly db: DatabaseSync;

  constructor(dbPath: string, options?: { runMigrations?: boolean; migrationsDir?: string }) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath, {
      enableForeignKeyConstraints: true,
      timeout: 5000,
    });
    if (options?.runMigrations !== false) {
      runSqliteMigrations(this.db, options?.migrationsDir);
    } else {
      this.db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  async listUsers(search?: string): Promise<UserRecord[]> {
    // Always exclude active decoy user records from normal list and search queries
    // so honest use never sees or searches a decoy.
    const excludeDecoysSql = `
      NOT EXISTS (
        SELECT 1 FROM shield_decoys d
        WHERE d.active = 1
          AND d.decoy_type = 'user_record'
          AND d.target_table = 'users'
          AND d.record_id = CAST(u.id AS TEXT)
      )`;

    const q = search?.trim();
    if (!q) {
      const rows = this.db
        .prepare(
          `SELECT u.id, u.email, u.full_name, u.role, u.password_hash, u.created_at
           FROM users u
           WHERE ${excludeDecoysSql}
           ORDER BY u.id ASC`
        )
        .all() as unknown as SqliteUserRow[];
      return rows.map(mapUser);
    }
    const pattern = `%${q}%`;
    const rows = this.db
      .prepare(
        `SELECT u.id, u.email, u.full_name, u.role, u.password_hash, u.created_at
         FROM users u
         WHERE ${excludeDecoysSql}
           AND (lower(u.email) LIKE lower(?) OR lower(u.full_name) LIKE lower(?))
         ORDER BY u.id ASC`
      )
      .all(pattern, pattern) as unknown as SqliteUserRow[];
    return rows.map(mapUser);
  }

  async getUserById(id: string): Promise<UserRecord | null> {
    if (!/^\d+$/.test(id)) {
      return null;
    }
    const row = this.db
      .prepare(
        'SELECT id, email, full_name, role, password_hash, created_at FROM users WHERE id = ?'
      )
      .get(Number(id)) as unknown as SqliteUserRow | undefined;
    return row ? mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const row = this.db
      .prepare(
        'SELECT id, email, full_name, role, password_hash, created_at FROM users WHERE lower(email) = lower(?)'
      )
      .get(email.trim()) as unknown as SqliteUserRow | undefined;
    return row ? mapUser(row) : null;
  }

  async insertUser(input: {
    id?: number;
    email: string;
    fullName: string;
    role: UserRole;
    passwordHash: string;
    createdAt?: string;
  }): Promise<UserRecord> {
    const normalizedEmail = input.email.trim().toLowerCase();
    if (input.id !== undefined && input.createdAt !== undefined) {
      this.db
        .prepare(
          `INSERT INTO users (id, email, full_name, role, password_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(email) DO NOTHING`
        )
        .run(input.id, normalizedEmail, input.fullName, input.role, input.passwordHash, input.createdAt);
    } else if (input.createdAt !== undefined) {
      this.db
        .prepare(
          `INSERT INTO users (email, full_name, role, password_hash, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(email) DO NOTHING`
        )
        .run(normalizedEmail, input.fullName, input.role, input.passwordHash, input.createdAt);
    } else {
      this.db
        .prepare(
          `INSERT INTO users (email, full_name, role, password_hash)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(email) DO NOTHING`
        )
        .run(normalizedEmail, input.fullName, input.role, input.passwordHash);
    }

    const row = this.db
      .prepare(
        'SELECT id, email, full_name, role, password_hash, created_at FROM users WHERE lower(email) = lower(?)'
      )
      .get(normalizedEmail) as unknown as SqliteUserRow | undefined;

    if (!row) {
      throw new Error('Failed to insert or load user row.');
    }
    return mapUser(row);
  }

  async createSession(input: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<SessionRecord> {
    const id = crypto.randomUUID();
    const expiresIso = input.expiresAt.toISOString();
    this.db
      .prepare(
        `INSERT INTO sessions (id, user_id, token_hash, expires_at)
         VALUES (?, ?, ?, ?)`
      )
      .run(id, Number(input.userId), input.tokenHash, expiresIso);

    const row = this.db
      .prepare(
        'SELECT id, user_id, token_hash, revoked_at, expires_at, created_at FROM sessions WHERE id = ?'
      )
      .get(id) as unknown as SqliteSessionRow | undefined;

    if (!row) {
      throw new Error('Failed to create session row.');
    }
    return mapSession(row);
  }

  async getActiveSessionByTokenHash(tokenHash: string): Promise<SessionRecord | null> {
    const row = this.db
      .prepare(
        `SELECT id, user_id, token_hash, revoked_at, expires_at, created_at
         FROM sessions
         WHERE token_hash = ? AND revoked_at IS NULL`
      )
      .get(tokenHash) as unknown as SqliteSessionRow | undefined;

    if (!row) {
      return null;
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      return null;
    }
    return mapSession(row);
  }

  async revokeSessionById(sessionId: string): Promise<void> {
    this.db
      .prepare(
        `UPDATE sessions SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?`
      )
      .run(sessionId);
  }

  async close(): Promise<void> {
    this.db.close();
  }
}
