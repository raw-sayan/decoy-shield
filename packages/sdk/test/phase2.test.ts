import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, it } from 'node:test';
import express from 'express';
import {
  decoyShield,
  hmacSha256,
  initDecoys,
  normalizeEmail,
  SqliteShieldStore,
  type DecoyDetection,
} from '../src/index.js';

interface TestUserRow {
  id: number;
  email: string;
  full_name: string;
  role: 'member' | 'admin';
  password_hash: string;
  created_at: string;
}

const FIRST_NAMES = [
  'Aarav', 'Maya', 'Noah', 'Priya', 'Liam', 'Sana', 'Ethan', 'Nadia', 'Lucas', 'Riya',
  'Owen', 'Tara', 'Caleb', 'Ananya', 'Miles', 'Elena', 'Jack', 'Zara', 'Leo', 'Kiran',
];
const LAST_NAMES = [
  'Patel', 'Chen', 'Rivera', 'Brooks', 'Singh', 'Miller', 'Diaz', 'Kapoor', 'Hayes', 'Kim',
];

function seedDemoUsersWithGaps(db: DatabaseSync): { normalIds: number[]; normalEmails: string[] } {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    ) STRICT;
  `);

  const reserved = new Set<number>([18, 53, 87]);
  const now = Date.now();
  const ninetyDaysMs = 90 * 24 * 60 * 60 * 1000;
  const insert = db.prepare(
    `INSERT INTO users (id, email, full_name, role, password_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  );

  const normalIds: number[] = [];
  const normalEmails: string[] = [];
  let idx = 0;

  for (let id = 1; id <= 103; id++) {
    if (reserved.has(id)) continue;
    idx += 1;
    const first = FIRST_NAMES[(idx - 1) % FIRST_NAMES.length] ?? 'Maya';
    const last = LAST_NAMES[Math.floor((idx - 1) / FIRST_NAMES.length) % LAST_NAMES.length] ?? 'Patel';
    const email = `user${String(id).padStart(3, '0')}@demo.example`;
    const createdAt = new Date(now - crypto.randomInt(1, ninetyDaysMs)).toISOString();
    insert.run(id, email, `${first} ${last}`, idx <= 2 ? 'admin' : 'member', 'salt:hash', createdAt);
    normalIds.push(id);
    normalEmails.push(email);
  }

  return { normalIds, normalEmails };
}

function createTestServer(
  db: DatabaseSync,
  shieldStore: SqliteShieldStore,
  hmacSecret: string,
  decoyRoutes: string[],
  detections: DecoyDetection[]
): Promise<{ server: Server; baseUrl: string }> {
  const app = express();
  app.use(express.json());
  app.use(
    decoyShield({
      store: shieldStore,
      hmacSecret,
      decoyRoutes,
      mode: 'detect',
      onDetect: (d) => {
        detections.push(d);
      },
    })
  );

  const excludeDecoys = `
    NOT EXISTS (
      SELECT 1 FROM shield_decoys d
      WHERE d.active = 1
        AND d.decoy_type = 'user_record'
        AND d.target_table = 'users'
        AND d.record_id = CAST(u.id AS TEXT)
    )`;

  app.get('/api/users', (req, res) => {
    const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';
    const rows = search
      ? (db
          .prepare(
            `SELECT u.id, u.email, u.full_name, u.role, u.created_at
             FROM users u
             WHERE ${excludeDecoys} AND (lower(u.email) LIKE lower(?) OR lower(u.full_name) LIKE lower(?))
             ORDER BY u.id ASC`
          )
          .all(`%${search}%`, `%${search}%`) as unknown as TestUserRow[])
      : (db
          .prepare(
            `SELECT u.id, u.email, u.full_name, u.role, u.created_at
             FROM users u
             WHERE ${excludeDecoys}
             ORDER BY u.id ASC`
          )
          .all() as unknown as TestUserRow[]);
    res.json({ count: rows.length, users: rows });
  });

  app.get('/api/users/by-email', (req, res) => {
    const email = typeof req.query.email === 'string' ? req.query.email.trim() : '';
    const row = db
      .prepare(`SELECT id, email, full_name, role, created_at FROM users WHERE lower(email) = lower(?)`)
      .get(email) as unknown as TestUserRow | undefined;
    if (!row) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.json({ user: row });
  });

  app.get('/api/users/:id', (req, res) => {
    const id = req.params.id ?? '';
    if (!/^\d+$/.test(id)) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    const row = db
      .prepare(`SELECT id, email, full_name, role, created_at FROM users WHERE id = ?`)
      .get(Number(id)) as unknown as TestUserRow | undefined;
    if (!row) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.json({ user: row });
  });

  app.post('/api/auth/login', (_req, res) => {
    // Phase 2 is detect-only: route still responds normally
    res.status(401).json({ error: 'Invalid credentials' });
  });

  app.get('/api/private/trap-export', (_req, res) => {
    // Phase 2 is detect-only: route still responds normally
    res.status(200).json({ ok: true });
  });

  app.get('/api/admin/debug-dump', (_req, res) => {
    res.status(200).json({ ok: true });
  });

  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr !== 'object') {
        throw new Error('Could not bind test server');
      }
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

describe('Phase 2: decoys and all 4 triggers (detect only)', () => {
  const hmacSecret = crypto.randomBytes(32).toString('hex');
  const configuredDecoyRoutes = ['/api/private/trap-export'];
  let tempDir: string;
  let dbPath: string;
  let db: DatabaseSync;
  let shieldStore: SqliteShieldStore;
  let normalIds: number[];
  let normalEmails: string[];
  let rawDecoyKey = '';
  let decoyUsers: TestUserRow[] = [];
  let server: Server;
  let baseUrl: string;
  const detections: DecoyDetection[] = [];

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-shield-p2-'));
    dbPath = path.join(tempDir, 'test.sqlite');
    db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true, timeout: 5000 });
    const seeded = seedDemoUsersWithGaps(db);
    normalIds = seeded.normalIds;
    normalEmails = seeded.normalEmails;
    shieldStore = new SqliteShieldStore(db);

    // First init run
    const first = await initDecoys({ store: shieldStore, hmacSecret });
    assert.equal(first.createdUserDecoys, 3);
    assert.equal(first.createdApiKeyDecoys, 1);
    assert.ok(first.rawApiKey);
    rawDecoyKey = first.rawApiKey;

    const decoyRows = await shieldStore.listActiveDecoys();
    const decoyIds = decoyRows
      .filter((d) => d.decoyType === 'user_record' && d.recordId !== null)
      .map((d) => Number(d.recordId));
    decoyUsers = db
      .prepare(
        `SELECT id, email, full_name, role, password_hash, created_at
         FROM users WHERE id IN (${decoyIds.map(() => '?').join(',')})`
      )
      .all(...decoyIds) as unknown as TestUserRow[];

    const started = await createTestServer(db, shieldStore, hmacSecret, configuredDecoyRoutes, detections);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    await shieldStore.close();
    db.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('running init twice creates zero duplicate decoys and does not reprint the key', async () => {
    const second = await initDecoys({ store: shieldStore, hmacSecret });
    assert.equal(second.createdUserDecoys, 0);
    assert.equal(second.createdApiKeyDecoys, 0);
    assert.equal(second.totalUserDecoys, 3);
    assert.equal(second.totalApiKeyDecoys, 1);
    assert.equal(second.rawApiKey, null);

    const allDecoys = await shieldStore.listActiveDecoys();
    assert.equal(allDecoys.length, 4);
  });

  it('decoy users blend with synthetic users in domain, name, fields, ID range, and creation time', () => {
    assert.equal(decoyUsers.length, 3);

    const normalMinId = Math.min(...normalIds);
    const normalMaxId = Math.max(...normalIds);
    const normalTimes = (
      db
        .prepare(`SELECT created_at FROM users WHERE id IN (${normalIds.map(() => '?').join(',')})`)
        .all(...normalIds) as Array<{ created_at: string }>
    ).map((r) => Date.parse(r.created_at));
    const minTime = Math.min(...normalTimes);
    const maxTime = Math.max(...normalTimes);

    for (const decoy of decoyUsers) {
      assert.match(decoy.email, /^user\d{3}@demo\.example$/);
      assert.match(decoy.full_name, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
      assert.equal(decoy.role, 'member');
      assert.ok(decoy.password_hash.includes(':'));
      assert.ok(decoy.id > normalMinId && decoy.id < normalMaxId, `decoy id ${decoy.id} must be inside normal ID range`);
      const ts = Date.parse(decoy.created_at);
      assert.ok(ts >= minTime && ts <= maxTime, 'decoy created_at must fall within normal user time window');
    }
  });

  it('stores only keyed HMAC hashes of decoy emails and the decoy API key', async () => {
    const rawRows = db.prepare('SELECT * FROM shield_decoys').all() as Array<Record<string, unknown>>;
    const serialized = JSON.stringify(rawRows);

    assert.equal(serialized.includes(rawDecoyKey), false, 'raw decoy API key must never be stored in DB');
    for (const decoy of decoyUsers) {
      assert.equal(serialized.includes(decoy.email), false, 'raw decoy email must never be stored in DB');
      const expectedHash = hmacSha256(hmacSecret, normalizeEmail(decoy.email));
      assert.equal(
        rawRows.some((r) => r.email_hash === expectedHash),
        true,
        'stored email_hash must match keyed HMAC-SHA256'
      );
    }

    const expectedKeyHash = hmacSha256(hmacSecret, rawDecoyKey);
    assert.equal(
      rawRows.some((r) => r.key_hash === expectedKeyHash),
      true,
      'stored key_hash must match keyed HMAC-SHA256'
    );
  });

  it('excludes decoys from normal list and search results', async () => {
    const listRes = await fetch(`${baseUrl}/api/users`);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { count: number; users: TestUserRow[] };
    assert.equal(listBody.count, 100);
    for (const decoy of decoyUsers) {
      assert.equal(
        listBody.users.some((u) => u.id === decoy.id || u.email === decoy.email),
        false,
        'decoy must never appear in list results'
      );

      const searchRes = await fetch(`${baseUrl}/api/users?search=${encodeURIComponent(decoy.email)}`);
      assert.equal(searchRes.status, 200);
      const searchBody = (await searchRes.json()) as { count: number; users: TestUserRow[] };
      assert.equal(searchBody.count, 0, 'decoy must never appear in search results');
    }
  });

  it('1,000 normal requests cause 0 detections', async () => {
    detections.length = 0;

    for (let i = 0; i < 1000; i++) {
      const idx = i % normalIds.length;
      const id = normalIds[idx];
      const email = normalEmails[idx];
      assert.ok(id !== undefined && email !== undefined);

      let res: Response;
      if (i % 4 === 0) {
        res = await fetch(`${baseUrl}/api/users`);
      } else if (i % 4 === 1) {
        res = await fetch(`${baseUrl}/api/users/${id}`);
      } else if (i % 4 === 2) {
        res = await fetch(`${baseUrl}/api/users/by-email?email=${encodeURIComponent(email)}`);
      } else {
        res = await fetch(`${baseUrl}/api/users?search=${encodeURIComponent(email)}`);
      }
      assert.equal(res.status, 200);
    }

    assert.equal(detections.length, 0, '1,000 normal requests must cause 0 detections');
  });

  it('detects all 4 triggers (detect only, no blocking yet) with privacy-safe payloads', async () => {
    detections.length = 0;
    const decoy = decoyUsers[0];
    assert.ok(decoy);

    // 1a. Direct lookup by ID (still returns 200 in Phase 2 — detect only!)
    const byIdRes = await fetch(`${baseUrl}/api/users/${decoy.id}`);
    assert.equal(byIdRes.status, 200);

    // 1b. Direct lookup by email (still returns 200 in Phase 2 — detect only!)
    const byEmailRes = await fetch(`${baseUrl}/api/users/by-email?email=${encodeURIComponent(decoy.email)}`);
    assert.equal(byEmailRes.status, 200);

    // 2. Login attempt with decoy email
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: decoy.email, password: 'guessed-password' }),
    });
    assert.equal(loginRes.status, 401);

    // 3. Request carrying decoy API key
    const keyRes = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-api-key': rawDecoyKey },
    });
    assert.equal(keyRes.status, 200);

    // 4. Request to developer-configured decoy route
    const routeRes = await fetch(`${baseUrl}/api/private/trap-export`);
    assert.equal(routeRes.status, 200);

    assert.deepEqual(
      detections.map((d) => d.eventType),
      ['decoy_record_id', 'decoy_record_email', 'decoy_login', 'decoy_api_key', 'decoy_route']
    );

    // Verify route_pattern is templated and NO raw secrets/emails/IDs/passwords appear
    const byIdDet = detections[0];
    assert.equal(byIdDet?.routePattern, '/api/users/:id');
    assert.deepEqual(byIdDet?.fieldNames, ['id']);
    assert.equal(detections[4]?.routePattern, '/api/private/trap-export');

    const serialized = JSON.stringify(detections);
    assert.equal(serialized.includes(decoy.email), false);
    assert.equal(serialized.includes(rawDecoyKey), false);
    assert.equal(serialized.includes('guessed-password'), false);
    assert.equal(serialized.includes('127.0.0.1'), false);

    // Verify NO blocklist entries were written in Phase 2 (detect only)
    const blocks = db.prepare('SELECT count(*) AS count FROM shield_blocklist').get() as { count: number };
    assert.equal(blocks.count, 0);
  });

  it('has ZERO default decoy routes in the SDK', async () => {
    const defaultDetections: DecoyDetection[] = [];
    const started = await createTestServer(db, shieldStore, hmacSecret, [], defaultDetections);
    try {
      const res = await fetch(`${started.baseUrl}/api/admin/debug-dump`);
      assert.equal(res.status, 200);
      assert.equal(defaultDetections.length, 0, 'unconfigured paths must never trigger decoy_route');
    } finally {
      await new Promise<void>((resolve, reject) => {
        started.server.close((err) => (err ? reject(err) : resolve()));
      });
    }
  });

  it('refuses to start if hmacSecret is missing or too short', () => {
    assert.throws(
      () => decoyShield({ store: shieldStore, hmacSecret: '' }),
      /hmacSecret.*missing or too short/
    );
    assert.throws(
      () => decoyShield({ store: shieldStore, hmacSecret: 'short' }),
      /hmacSecret.*missing or too short/
    );
  });

  it('supports Lite mode without any users table and gives clear errors for missing table/columns in Full mode', async () => {
    const liteDb = new DatabaseSync(':memory:');
    const liteStore = new SqliteShieldStore(liteDb);
    try {
      const first = await initDecoys({ store: liteStore, hmacSecret, lite: true, apiKeyPrefix: 'lite_' });
      assert.equal(first.createdUserDecoys, 0);
      assert.equal(first.createdApiKeyDecoys, 1);
      assert.ok(first.rawApiKey?.startsWith('lite_'));

      // Idempotent second run
      const second = await initDecoys({ store: liteStore, hmacSecret, lite: true, apiKeyPrefix: 'lite_' });
      assert.equal(second.createdApiKeyDecoys, 0);
      assert.equal(second.rawApiKey, null);

      // Full mode with missing users table -> clear error mentioning --lite
      await assert.rejects(
        () => initDecoys({ store: liteStore, hmacSecret }),
        /Table "users" does not exist.*--lite/
      );

      // Full mode with missing columns -> lists exact missing column names
      liteDb.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE)`);
      await assert.rejects(
        () => initDecoys({ store: liteStore, hmacSecret }),
        /missing required column\(s\): full_name, role, password_hash, created_at/
      );
    } finally {
      await liteStore.close();
      liteDb.close();
    }
  });
});
