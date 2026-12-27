import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { buildSeedRows, DEMO_USER_PASSWORD } from '../src/seedData.js';
import { SqliteDemoStore } from '../src/store.js';

interface JsonUser {
  id: string;
  email: string;
  fullName: string;
  role: string;
  createdAt: string;
  passwordHash?: unknown;
  password_hash?: unknown;
  isDecoy?: unknown;
  is_decoy?: unknown;
}

async function listen(store: SqliteDemoStore): Promise<{ server: Server; baseUrl: string }> {
  const app = createApp(store);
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

async function closeServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

describe('Phase 1 demo app (SQLite)', () => {
  let tempDir: string;
  let dbPath: string;
  let store: SqliteDemoStore;
  let server: Server;
  let baseUrl: string;

  before(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-shield-p1-'));
    dbPath = path.join(tempDir, 'decoy-shield.sqlite');
    store = new SqliteDemoStore(dbPath);
    for (const row of buildSeedRows(100)) {
      await store.insertUser(row);
    }
    const started = await listen(store);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  after(async () => {
    await closeServer(server);
    await store.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('creates all demo and shield tables with foreign keys and no is_decoy column on users', () => {
    const tables = store.db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
      .all() as Array<{ name: string }>;
    const names = tables.map((t) => t.name);

    for (const required of [
      'users',
      'sessions',
      'shield_decoys',
      'shield_events',
      'shield_blocklist',
      'shield_outbox',
    ]) {
      assert.ok(names.includes(required), `missing table: ${required}`);
    }

    const userColumns = store.db
      .prepare(`PRAGMA table_info(users)`)
      .all() as Array<{ name: string }>;
    assert.equal(
      userColumns.some((c) => c.name === 'is_decoy'),
      false,
      'users table must not have an is_decoy column'
    );

    const fk = store.db.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number };
    assert.equal(fk.foreign_keys, 1);
  });

  it('supports backend CRUD and CHECK constraints on all shield_* tables', () => {
    const decoyRes = store.db
      .prepare(
        `INSERT INTO shield_decoys (decoy_type, route_pattern, label, active)
         VALUES ('route', '/__phase1_probe', 'probe', 0)`
      )
      .run();
    assert.ok(Number(decoyRes.lastInsertRowid) > 0);

    const eventRes = store.db
      .prepare(
        `INSERT INTO shield_events (client_event_id, event_type, block_scope, target_hash, route_pattern, http_method)
         VALUES ('00000000-0000-4000-8000-000000000001', 'decoy_route', 'ip', 'hash_1', '/__phase1_probe', 'GET')`
      )
      .run();
    const eventId = Number(eventRes.lastInsertRowid);
    assert.ok(eventId > 0);

    const blockRes = store.db
      .prepare(
        `INSERT INTO shield_blocklist (scope, identifier_hash, reason, trigger_event_id)
         VALUES ('ip', 'ip_hash_1', 'decoy_route', ?)`
      )
      .run(eventId);
    assert.ok(Number(blockRes.lastInsertRowid) > 0);

    const outboxRes = store.db
      .prepare(
        `INSERT INTO shield_outbox (event_id, payload)
         VALUES (?, '{"probe":true}')`
      )
      .run(eventId);
    assert.ok(Number(outboxRes.lastInsertRowid) > 0);

    // Invalid block_scope must be rejected by CHECK constraint
    assert.throws(() => {
      store.db
        .prepare(
          `INSERT INTO shield_events (client_event_id, event_type, block_scope, target_hash, route_pattern, http_method)
           VALUES ('00000000-0000-4000-8000-000000000002', 'decoy_route', 'alert_only', 'hash_2', '/__bad', 'GET')`
        )
        .run();
    });

    // Clean up probe rows (deleting shield_events cascades to shield_outbox)
    store.db.prepare('DELETE FROM shield_blocklist WHERE id = ?').run(Number(blockRes.lastInsertRowid));
    store.db.prepare('DELETE FROM shield_events WHERE id = ?').run(eventId);
    store.db.prepare('DELETE FROM shield_decoys WHERE id = ?').run(Number(decoyRes.lastInsertRowid));

    const remainingOutbox = store.db
      .prepare('SELECT count(*) AS count FROM shield_outbox WHERE id = ?')
      .get(Number(outboxRes.lastInsertRowid)) as { count: number };
    assert.equal(remainingOutbox.count, 0);
  });

  it('serves 100 synthetic fake users with no real domains, passwords, or decoy markers', async () => {
    const res = await fetch(`${baseUrl}/api/users`);
    assert.equal(res.status, 200);
    const body = (await res.json()) as { count: number; users: JsonUser[] };
    assert.equal(body.count, 100);
    assert.equal(body.users.length, 100);
    for (const user of body.users) {
      assert.match(user.email, /@demo\.example$/);
      assert.equal(user.passwordHash, undefined);
      assert.equal(user.password_hash, undefined);
      assert.equal(user.isDecoy, undefined);
      assert.equal(user.is_decoy, undefined);
    }
  });

  it('supports search, lookup by id, and lookup by email', async () => {
    const listRes = await fetch(`${baseUrl}/api/users`);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { count: number; users: JsonUser[] };
    const sample = listBody.users[41];
    assert.ok(sample);

    const searchRes = await fetch(`${baseUrl}/api/users?search=${encodeURIComponent(sample.email)}`);
    assert.equal(searchRes.status, 200);
    const searchBody = (await searchRes.json()) as { count: number; users: JsonUser[] };
    assert.equal(searchBody.count, 1);
    const target = searchBody.users[0];
    assert.ok(target);

    const byIdRes = await fetch(`${baseUrl}/api/users/${target.id}`);
    assert.equal(byIdRes.status, 200);
    const byIdBody = (await byIdRes.json()) as { user: JsonUser };
    assert.equal(byIdBody.user.email, sample.email);

    const byEmailRes = await fetch(`${baseUrl}/api/users/by-email?email=${encodeURIComponent(sample.email)}`);
    assert.equal(byEmailRes.status, 200);
    const byEmailBody = (await byEmailRes.json()) as { user: JsonUser };
    assert.equal(byEmailBody.user.id, target.id);

    const missingRes = await fetch(`${baseUrl}/api/users/99999`);
    assert.equal(missingRes.status, 404);
  });

  it('supports both Bearer token and cookie-based login, and revokes on logout', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'user001@demo.example', password: DEMO_USER_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);

    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie);
    assert.match(setCookie, /ds_session=/);
    const cookieHeader = setCookie.split(';')[0] ?? '';

    const loginBody = (await loginRes.json()) as { token: string; user: JsonUser };
    assert.ok(loginBody.token);
    assert.equal(loginBody.user.passwordHash, undefined);
    assert.equal(loginBody.user.password_hash, undefined);

    const bearerMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(bearerMe.status, 200);
    const bearerBody = (await bearerMe.json()) as { authSource: string; user: JsonUser };
    assert.equal(bearerBody.authSource, 'bearer');
    assert.equal(bearerBody.user.email, 'user001@demo.example');

    const cookieMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { cookie: cookieHeader },
    });
    assert.equal(cookieMe.status, 200);
    const cookieBody = (await cookieMe.json()) as { authSource: string; user: JsonUser };
    assert.equal(cookieBody.authSource, 'cookie');

    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(afterLogout.status, 401);
  });

  it('never serves the SQLite database file over HTTP', async () => {
    for (const badPath of [
      '/data/decoy-shield.sqlite',
      '/decoy-shield.sqlite',
      '/db/migrations/001_demo_app.sql',
      '/.env',
    ]) {
      const res = await fetch(`${baseUrl}${badPath}`);
      assert.equal(res.status, 404, `expected 404 for ${badPath}`);
    }
  });

  it('persists users and active sessions across an app and database restart', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'user002@demo.example', password: DEMO_USER_PASSWORD }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = (await loginRes.json()) as { token: string };

    // Close server + SQLite connection completely
    await closeServer(server);
    await store.close();

    // Reopen fresh store + fresh Express app on the same SQLite file
    store = new SqliteDemoStore(dbPath, { runMigrations: false });
    const restarted = await listen(store);
    server = restarted.server;
    baseUrl = restarted.baseUrl;

    const usersRes = await fetch(`${baseUrl}/api/users`);
    assert.equal(usersRes.status, 200);
    const usersBody = (await usersRes.json()) as { count: number };
    assert.equal(usersBody.count, 100);

    const meRes = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meRes.status, 200);
    const meBody = (await meRes.json()) as { user: JsonUser };
    assert.equal(meBody.user.email, 'user002@demo.example');
  });
});
