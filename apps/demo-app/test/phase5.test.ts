import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  decoyShield,
  initDecoys,
  SqliteShieldStore,
  type AlertEmail,
  type EmailSender,
} from '@decoy-shield/sdk';
import { createApp } from '../src/app.js';
import { buildSeedRows, DEMO_USER_PASSWORD } from '../src/seedData.js';
import { SqliteDemoStore } from '../src/store.js';

class FakeEmailSender implements EmailSender {
  public readonly sent: AlertEmail[] = [];
  async send(alert: AlertEmail): Promise<void> {
    this.sent.push(alert);
  }
}

async function stopServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

async function waitFor(fn: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
}

describe('Phase 5 pre-checks: unsafe X-Forwarded-For & retention limits', () => {
  const hmacSecret = crypto.randomBytes(32).toString('hex');
  const decoyRoutes = ['/api/demo-trap/export'];

  let tempDir: string;
  let dbPath: string;
  let demoStore: SqliteDemoStore;
  let shieldStore: SqliteShieldStore;
  let emailSender: FakeEmailSender;
  let rawDecoyKey: string;
  let decoyUser: { id: string; email: string };
  let normalUser: { id: string; email: string };
  let warnings: string[];
  let server: Server;
  let baseUrl: string;

  beforeEach(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-shield-p5-'));
    dbPath = path.join(tempDir, 'decoy-shield.sqlite');
    demoStore = new SqliteDemoStore(dbPath);
    for (const row of buildSeedRows(100)) {
      await demoStore.insertUser(row);
    }
    shieldStore = new SqliteShieldStore(demoStore.db);
    const init = await initDecoys({ store: shieldStore, hmacSecret, apiKeyPrefix: 'app_' });
    assert.ok(init.rawApiKey);
    rawDecoyKey = init.rawApiKey;

    const decoy = (await shieldStore.listActiveDecoys()).find(
      (d) => d.decoyType === 'user_record' && d.recordId
    );
    assert.ok(decoy?.recordId);
    const dRow = await demoStore.getUserById(decoy.recordId);
    assert.ok(dRow);
    decoyUser = { id: dRow.id, email: dRow.email };

    const normals = await demoStore.listUsers();
    normalUser = { id: normals[0]!.id, email: normals[0]!.email };

    emailSender = new FakeEmailSender();
    warnings = [];

    const app = createApp(demoStore, {
      shieldMiddleware: decoyShield({
        store: shieldStore,
        hmacSecret,
        decoyRoutes,
        emailSender,
        onError: (err) => warnings.push(err instanceof Error ? err.message : String(err)),
      }),
    });
    // Explicitly DISABLE trust proxy
    app.set('trust proxy', false);
    app.get('/api/demo-trap/export', (_req, res) => {
      res.json({ ok: true });
    });

    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await stopServer(server);
    await shieldStore.close();
    await demoStore.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('when X-Forwarded-For arrives with trust proxy disabled: skips IP block, alerts loudly, still blocks session, user, and decoy API key', async () => {
    // 1. Unauthenticated decoy route hit -> alert only, NO IP block, loud warning
    const routeRes = await fetch(`${baseUrl}/api/demo-trap/export`, {
      headers: { 'x-forwarded-for': '203.0.113.10' },
    });
    assert.equal(routeRes.status, 200);

    const followUp = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.20' },
    });
    assert.equal(followUp.status, 200, 'proxy IP must NOT be blocked when trust proxy is disabled');
    assert.equal(
      warnings.some((w) => w.includes('trust proxy') && w.includes('Skipping IP blocking')),
      true
    );

    // 2. Unauthenticated decoy API key hit -> STILL blocks the API key permanently, NOT the IP
    const keyRes = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-api-key': rawDecoyKey, 'x-forwarded-for': '203.0.113.10' },
    });
    assert.equal(keyRes.status, 403);

    const sameIpNoKey = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.10' },
    });
    assert.equal(sameIpNoKey.status, 200, 'IP must NOT be blocked even on decoy API key hit when trust proxy is disabled');

    const reuseKey = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-api-key': rawDecoyKey },
    });
    assert.equal(reuseKey.status, 403, 'decoy API key MUST stay blocked permanently');

    // 3. Authenticated Bearer hit -> STILL blocks BOTH session and user
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ email: normalUser.email, password: DEMO_USER_PASSWORD }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    const authTrap = await fetch(`${baseUrl}/api/users/${decoyUser.id}`, {
      headers: { authorization: `Bearer ${token}`, 'x-forwarded-for': '203.0.113.10' },
    });
    assert.equal(authTrap.status, 403);

    const relogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: normalUser.email, password: DEMO_USER_PASSWORD }),
    });
    const { token: freshToken } = (await relogin.json()) as { token: string };
    const afterRelogin = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${freshToken}` },
    });
    assert.equal(afterRelogin.status, 403, 'user must remain blocked even when trust proxy is disabled');

    const blocks = await shieldStore.listActiveBlocks();
    assert.deepEqual(
      blocks.map((b) => b.scope).sort(),
      ['api_key', 'session', 'user']
    );

    await waitFor(() => emailSender.sent.length === 3);
    assert.deepEqual(
      emailSender.sent.map((e) => e.blockScope),
      ['none', 'api_key', 'session+user']
    );
  });

  it('retention cleanup enforces age and size limits on events, expired blocks, and outbox while NEVER deleting active blocks', async () => {
    const oldDate = new Date(Date.now() - 10 * 365 * 24 * 60 * 60 * 1000).toISOString();
    const expiredDate = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
    const futureDate = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    const insertEvent = demoStore.db.prepare(
      `INSERT INTO shield_events (client_event_id, event_type, block_scope, target_hash, route_pattern, http_method, occurred_at)
       VALUES (?, 'decoy_route', 'ip', 'h', '/api/demo-trap/export', 'GET', ?)`
    );
    const insertOutbox = demoStore.db.prepare(
      `INSERT INTO shield_outbox (event_id, payload, status, created_at)
       VALUES (?, '{}', ?, ?)`
    );

    // 1 old event (>30d) + 4 recent events (cap maxEvents=2 should leave only the 2 newest)
    const oldEvId = Number(insertEvent.run(crypto.randomUUID(), oldDate).lastInsertRowid);
    insertOutbox.run(oldEvId, 'sent', oldDate);
    for (let i = 0; i < 4; i++) {
      const evId = Number(insertEvent.run(crypto.randomUUID(), new Date().toISOString()).lastInsertRowid);
      insertOutbox.run(evId, i < 2 ? 'sent' : 'pending', new Date().toISOString());
    }

    // Blocks:
    // - 1 very old ACTIVE permanent block (expires_at = NULL, revoked_at = NULL) -> MUST SURVIVE!
    // - 1 very old ACTIVE unexpired IP block (expires_at = future, revoked_at = NULL) -> MUST SURVIVE!
    // - 1 old expired IP block (>7d) -> MUST BE DELETED
    // - 3 recently revoked blocks (cap maxExpiredBlocks=1 should leave only 1)
    demoStore.db
      .prepare(
        `INSERT INTO shield_blocklist (scope, identifier_hash, reason, expires_at, revoked_at, created_at)
         VALUES ('user', 'active_perm', 'decoy_record_id', NULL, NULL, ?)`
      )
      .run(oldDate);
    demoStore.db
      .prepare(
        `INSERT INTO shield_blocklist (scope, identifier_hash, reason, expires_at, revoked_at, created_at)
         VALUES ('ip', 'active_ip', 'decoy_route', ?, NULL, ?)`
      )
      .run(futureDate, oldDate);
    demoStore.db
      .prepare(
        `INSERT INTO shield_blocklist (scope, identifier_hash, reason, expires_at, revoked_at, created_at)
         VALUES ('ip', 'old_expired', 'decoy_route', ?, NULL, ?)`
      )
      .run(expiredDate, oldDate);
    for (let i = 0; i < 3; i++) {
      demoStore.db
        .prepare(
          `INSERT INTO shield_blocklist (scope, identifier_hash, reason, expires_at, revoked_at, created_at)
           VALUES ('session', ?, 'decoy_route', NULL, ?, ?)`
        )
        .run(`revoked_${i}`, new Date().toISOString(), new Date().toISOString());
    }

    const result = await shieldStore.pruneRetention({
      eventRetentionDays: 30,
      maxEvents: 2,
      expiredBlockRetentionDays: 7,
      maxExpiredBlocks: 1,
      outboxRetentionDays: 14,
      maxOutbox: 2,
    });

    assert.equal(result.deletedEvents, 3);
    assert.equal(result.deletedExpiredBlocks, 3);
    assert.ok(result.deletedOutbox >= 1);

    const remainingEvents = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_events').get() as { c: number }).c;
    assert.equal(remainingEvents, 2);

    const remainingOutbox = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_outbox').get() as { c: number }).c;
    assert.ok(remainingOutbox <= 2);

    // CRITICAL INVARIANT: BOTH active blocks survived intact!
    const remainingActive = await shieldStore.listActiveBlocks();
    assert.deepEqual(
      remainingActive.map((b) => b.identifierHash).sort(),
      ['active_ip', 'active_perm']
    );

    const totalBlocks = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_blocklist').get() as { c: number }).c;
    assert.equal(totalBlocks, 3); // 2 active + 1 capped revoked row
  });
});
