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
  type ShieldStore,
} from '@decoy-shield/sdk';
import { createApp } from '../src/app.js';
import { buildSeedRows, DEMO_USER_PASSWORD } from '../src/seedData.js';
import { SqliteDemoStore } from '../src/store.js';

class FakeEmailSender implements EmailSender {
  public readonly sent: AlertEmail[] = [];
  public failWith: Error | null = null;

  async send(alert: AlertEmail): Promise<void> {
    if (this.failWith) {
      throw this.failWith;
    }
    this.sent.push(alert);
  }
}

async function startServer(
  demoStore: SqliteDemoStore,
  shieldStore: ShieldStore,
  options: {
    hmacSecret: string;
    decoyRoutes: string[];
    emailSender: EmailSender;
    trustProxy?: boolean;
    onError?: (err: unknown) => void;
    blocklistSyncIntervalMs?: number;
  }
): Promise<{ server: Server; baseUrl: string }> {
  const middleware = decoyShield({
    store: shieldStore,
    hmacSecret: options.hmacSecret,
    decoyRoutes: options.decoyRoutes,
    emailSender: options.emailSender,
    ipBlockMinutes: 15,
    blocklistSyncIntervalMs: options.blocklistSyncIntervalMs ?? 50,
    onError: options.onError ?? (() => {}),
  });
  const app = createApp(demoStore, { shieldMiddleware: middleware });
  if (options.trustProxy) {
    app.set('trust proxy', true);
  }

  // Register a demo decoy route handler so we prove middleware blocks BEFORE it runs
  let trapHandlerRan = false;
  app.get('/api/demo-trap/export', (_req, res) => {
    trapHandlerRan = true;
    res.json({ leaked: trapHandlerRan });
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

async function stopServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

async function waitFor(fn: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe('Phase 3: real HTTP blocking via @decoy-shield/sdk', () => {
  const hmacSecret = crypto.randomBytes(32).toString('hex');
  const customPrefix = 'acme_live_';
  const demoDecoyRoutes = ['/api/demo-trap/export'];

  let tempDir: string;
  let dbPath: string;
  let demoStore: SqliteDemoStore;
  let shieldStore: SqliteShieldStore;
  let emailSender: FakeEmailSender;
  let rawDecoyKey: string;
  let decoyUser: { id: string; email: string };
  let normalUserA: { id: string; email: string };
  let normalUserB: { id: string; email: string };
  let server: Server;
  let baseUrl: string;

  beforeEach(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-shield-p3-'));
    dbPath = path.join(tempDir, 'decoy-shield.sqlite');
    demoStore = new SqliteDemoStore(dbPath);
    for (const row of buildSeedRows(100)) {
      await demoStore.insertUser(row);
    }

    shieldStore = new SqliteShieldStore(demoStore.db);
    const initResult = await initDecoys({
      store: shieldStore,
      hmacSecret,
      apiKeyPrefix: customPrefix,
    });
    assert.ok(initResult.rawApiKey);
    rawDecoyKey = initResult.rawApiKey;

    const allDecoys = await shieldStore.listActiveDecoys();
    const firstDecoy = allDecoys.find((d) => d.decoyType === 'user_record' && d.recordId);
    assert.ok(firstDecoy?.recordId);
    const foundDecoy = await demoStore.getUserById(firstDecoy.recordId);
    assert.ok(foundDecoy);
    decoyUser = { id: foundDecoy.id, email: foundDecoy.email };

    const normalUsers = await demoStore.listUsers();
    assert.equal(normalUsers.length, 100);
    normalUserA = { id: normalUsers[0]!.id, email: normalUsers[0]!.email };
    normalUserB = { id: normalUsers[1]!.id, email: normalUsers[1]!.email };

    emailSender = new FakeEmailSender();
    const started = await startServer(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes: demoDecoyRoutes,
      emailSender,
      trustProxy: true,
    });
    server = started.server;
    baseUrl = started.baseUrl;
  });

  afterEach(async () => {
    await stopServer(server);
    await shieldStore.close();
    await demoStore.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('uses configurable API key prefix instead of a fixed ds_ prefix', async () => {
    assert.ok(rawDecoyKey.startsWith(customPrefix), 'key must start with configured prefix');
    assert.equal(rawDecoyKey.startsWith('ds_'), false, 'must not use a fixed ds_ prefix');

    const freshDbPath = path.join(tempDir, 'no-prefix.sqlite');
    const freshStore = new SqliteDemoStore(freshDbPath);
    const freshShield = new SqliteShieldStore(freshStore.db);
    try {
      const res = await initDecoys({ store: freshShield, hmacSecret });
      assert.ok(res.rawApiKey);
      assert.equal(res.rawApiKey.startsWith('ds_'), false, 'default key must not use ds_ prefix');
    } finally {
      await freshShield.close();
      await freshStore.close();
    }
  });

  it('authenticated Bearer hit blocks BOTH session and user until manually unblocked (and other users keep working)', async () => {
    const loginA = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
      body: JSON.stringify({ email: normalUserA.email, password: DEMO_USER_PASSWORD }),
    });
    const { token: tokenA } = (await loginA.json()) as { token: string };

    const loginB = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.11' },
      body: JSON.stringify({ email: normalUserB.email, password: DEMO_USER_PASSWORD }),
    });
    const { token: tokenB } = (await loginB.json()) as { token: string };

    const startMs = Date.now();
    const hitRes = await fetch(`${baseUrl}/api/users/${decoyUser.id}`, {
      headers: { authorization: `Bearer ${tokenA}`, 'x-forwarded-for': '203.0.113.10' },
    });
    const elapsedMs = Date.now() - startMs;
    assert.equal(hitRes.status, 403);
    assert.ok(elapsedMs < 2000, `block must take effect in under 2s (took ${elapsedMs}ms)`);

    // Next request from blocked session gets 403
    const nextA = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${tokenA}`, 'x-forwarded-for': '203.0.113.99' },
    });
    assert.equal(nextA.status, 403);

    // Brand-new login for userA is ALSO blocked because BOTH session and user were blocked
    const reloginA = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.99' },
      body: JSON.stringify({ email: normalUserA.email, password: DEMO_USER_PASSWORD }),
    });
    const { token: newTokenA } = (await reloginA.json()) as { token: string };
    const newSessionCheck = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${newTokenA}`, 'x-forwarded-for': '203.0.113.99' },
    });
    assert.equal(newSessionCheck.status, 403);

    // User B keeps working unaffected
    const checkB = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${tokenB}`, 'x-forwarded-for': '203.0.113.11' },
    });
    assert.equal(checkB.status, 200);

    // Both DB rows have expires_at = NULL (permanent until manually unblocked)
    const activeBlocks = await shieldStore.listActiveBlocks();
    assert.deepEqual(
      activeBlocks.map((b) => b.scope).sort(),
      ['session', 'user']
    );
    for (const block of activeBlocks) {
      assert.equal(block.expiresAt, null);
    }

    await waitFor(() => emailSender.sent.length === 1);
    assert.equal(emailSender.sent[0]?.blockScope, 'session+user');
    assert.equal(emailSender.sent[0]?.routePattern, '/api/users/:id');

    // Manual unblock restores access
    await shieldStore.revokeAllActiveBlocks();
    await new Promise((r) => setTimeout(r, 80));
    const afterUnblock = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${newTokenA}`, 'x-forwarded-for': '203.0.113.99' },
    });
    assert.equal(afterUnblock.status, 200);
  });

  it('cross-site cookie-authenticated decoy hit blocks THAT SESSION ONLY (not the user) and alerts', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.30' },
      body: JSON.stringify({ email: normalUserA.email, password: DEMO_USER_PASSWORD }),
    });
    const cookieHeader = (loginRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.ok(cookieHeader.includes('ds_session='));

    // Cross-site request carrying the user's cookie hits the decoy route
    const trapRes = await fetch(`${baseUrl}/api/demo-trap/export`, {
      headers: {
        cookie: cookieHeader,
        'sec-fetch-site': 'cross-site',
        origin: 'https://evil.example',
        'x-forwarded-for': '203.0.113.30',
      },
    });
    assert.equal(trapRes.status, 403);

    // The compromised cookie session stays blocked
    const reuseCookie = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { cookie: cookieHeader, 'x-forwarded-for': '203.0.113.30' },
    });
    assert.equal(reuseCookie.status, 403);

    // The USER account is NOT blocked: a brand-new login/session works immediately
    const reloginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.30' },
      body: JSON.stringify({ email: normalUserA.email, password: DEMO_USER_PASSWORD }),
    });
    const { token: freshToken } = (await reloginRes.json()) as { token: string };
    const freshCheck = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${freshToken}`, 'x-forwarded-for': '203.0.113.30' },
    });
    assert.equal(freshCheck.status, 200);

    const activeBlocks = await shieldStore.listActiveBlocks();
    assert.equal(activeBlocks.length, 1);
    assert.equal(activeBlocks[0]?.scope, 'session');

    await waitFor(() => emailSender.sent.length === 1);
    assert.equal(emailSender.sent[0]?.blockScope, 'session');
    assert.equal(emailSender.sent[0]?.eventType, 'decoy_route');
    assert.equal(emailSender.sent[0]?.routePattern, '/api/demo-trap/export');
  });

  it('unauthenticated decoy route and decoy record hits block the IP for 15 minutes (other IPs keep working)', async () => {
    const beforeMs = Date.now();
    const trapRes = await fetch(`${baseUrl}/api/demo-trap/export`, {
      headers: { 'x-forwarded-for': '203.0.113.40' },
    });
    assert.equal(trapRes.status, 403);

    const nextSameIp = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.40' },
    });
    assert.equal(nextSameIp.status, 403);

    const otherIp = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.41' },
    });
    assert.equal(otherIp.status, 200);

    const blocks = await shieldStore.listActiveBlocks();
    assert.equal(blocks.length, 1);
    assert.equal(blocks[0]?.scope, 'ip');
    assert.ok(blocks[0]?.expiresAt);
    const ttlMs = Date.parse(blocks[0]!.expiresAt!) - beforeMs;
    assert.ok(ttlMs > 14 * 60 * 1000 && ttlMs < 16 * 60 * 1000, `expected ~15m TTL, got ${ttlMs}ms`);

    // Unauthenticated decoy record lookup by email from a second IP also blocks that IP for 15m
    const byEmailRes = await fetch(
      `${baseUrl}/api/users/by-email?email=${encodeURIComponent(decoyUser.email)}`,
      { headers: { 'x-forwarded-for': '203.0.113.42' } }
    );
    assert.equal(byEmailRes.status, 403);
    const blockedIp2 = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.42' },
    });
    assert.equal(blockedIp2.status, 403);
  });

  it('unauthenticated decoy login and decoy API key hits block IP (15m) and API key (permanent)', async () => {
    const loginTrap = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.50' },
      body: JSON.stringify({ email: decoyUser.email, password: 'wrong' }),
    });
    assert.equal(loginTrap.status, 403);
    const followUpLogin = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.50' },
    });
    assert.equal(followUpLogin.status, 403);

    const keyTrap = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-api-key': rawDecoyKey, 'x-forwarded-for': '203.0.113.60' },
    });
    assert.equal(keyTrap.status, 403);

    // Same decoy key from a DIFFERENT IP is still blocked permanently
    const keyDifferentIp = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-api-key': rawDecoyKey, 'x-forwarded-for': '203.0.113.61' },
    });
    assert.equal(keyDifferentIp.status, 403);

    const blocks = await shieldStore.listActiveBlocks();
    const apiKeyBlock = blocks.find((b) => b.scope === 'api_key');
    assert.ok(apiKeyBlock);
    assert.equal(apiKeyBlock.expiresAt, null);

    await waitFor(() => emailSender.sent.length === 2);
    assert.equal(emailSender.sent[0]?.blockScope, 'ip');
    assert.equal(emailSender.sent[1]?.blockScope, 'api_key+ip');

    // Privacy check: zero raw secrets/emails/passwords/IPs in alert payloads
    const serialized = JSON.stringify(emailSender.sent);
    assert.equal(serialized.includes(decoyUser.email), false);
    assert.equal(serialized.includes(rawDecoyKey), false);
    assert.equal(serialized.includes('203.0.113.50'), false);
    assert.equal(serialized.includes('wrong'), false);
  });

  it('blocks survive an app and database restart', async () => {
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.70' },
      body: JSON.stringify({ email: normalUserA.email, password: DEMO_USER_PASSWORD }),
    });
    const { token } = (await loginRes.json()) as { token: string };

    const trapRes = await fetch(`${baseUrl}/api/users/${decoyUser.id}`, {
      headers: { authorization: `Bearer ${token}`, 'x-forwarded-for': '203.0.113.70' },
    });
    assert.equal(trapRes.status, 403);

    // Full shutdown: close HTTP server and SQLite handles
    await stopServer(server);
    await shieldStore.close();
    await demoStore.close();

    // Fresh startup with brand-new empty in-memory cache
    demoStore = new SqliteDemoStore(dbPath, { runMigrations: false });
    shieldStore = new SqliteShieldStore(demoStore.db);
    const restarted = await startServer(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes: demoDecoyRoutes,
      emailSender,
      trustProxy: true,
    });
    server = restarted.server;
    baseUrl = restarted.baseUrl;

    const afterRestart = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { authorization: `Bearer ${token}`, 'x-forwarded-for': '203.0.113.71' },
    });
    assert.equal(afterRestart.status, 403);
  });

  it('keeps blocking when email provider is down and fails open loudly on shield DB errors', async () => {
    emailSender.failWith = new Error('SMTP connection refused');
    const trapRes = await fetch(`${baseUrl}/api/demo-trap/export`, {
      headers: { 'x-forwarded-for': '203.0.113.80' },
    });
    assert.equal(trapRes.status, 403);
    const nextRes = await fetch(`${baseUrl}/api/users`, {
      headers: { 'x-forwarded-for': '203.0.113.80' },
    });
    assert.equal(nextRes.status, 403);

    // Outbox kept the failed event pending for retry
    await waitFor(() => {
      const row = demoStore.db.prepare('SELECT attempts, status FROM shield_outbox LIMIT 1').get() as
        | { attempts: number; status: string }
        | undefined;
      return Boolean(row && row.attempts >= 1);
    });
    const outboxRow = demoStore.db.prepare('SELECT attempts, status, last_error FROM shield_outbox LIMIT 1').get() as {
      attempts: number;
      status: string;
      last_error: string | null;
    };
    assert.equal(outboxRow.status, 'pending');
    assert.ok(outboxRow.last_error?.includes('SMTP connection refused'));

    // Now simulate shield DB throwing errors on a second server while retaining a cached block
    const loggedErrors: unknown[] = [];
    let shouldFail = false;
    const flakyStore: ShieldStore = {
      ...shieldStore,
      ensureSchema: () => shieldStore.ensureSchema(),
      listActiveDecoys: () =>
        shouldFail ? Promise.reject(new Error('DB down')) : shieldStore.listActiveDecoys(),
      findActiveDecoyByRecordId: (t, id) => shieldStore.findActiveDecoyByRecordId(t, id),
      findActiveDecoyByEmailHash: (h) => shieldStore.findActiveDecoyByEmailHash(h),
      findActiveDecoyByKeyHash: (h) => shieldStore.findActiveDecoyByKeyHash(h),
      countActiveDecoysByType: (t) => shieldStore.countActiveDecoysByType(t),
      insertUserDecoy: (i) => shieldStore.insertUserDecoy(i),
      insertApiKeyDecoy: (i) => shieldStore.insertApiKeyDecoy(i),
      getExistingUserStats: (t) => shieldStore.getExistingUserStats(t),
      insertSyntheticUser: (t, r) => shieldStore.insertSyntheticUser(t, r),
      listActiveBlocks: () =>
        shouldFail ? Promise.reject(new Error('DB down')) : shieldStore.listActiveBlocks(),
      recordEventAndBlocks: (i) =>
        shouldFail ? Promise.reject(new Error('DB down')) : shieldStore.recordEventAndBlocks(i),
      listEvents: (l) => shieldStore.listEvents(l),
      revokeBlockById: (id) => shieldStore.revokeBlockById(id),
      revokeAllActiveBlocks: () => shieldStore.revokeAllActiveBlocks(),
      listPendingOutbox: (l) => shieldStore.listPendingOutbox(l),
      markOutboxSent: (id) => shieldStore.markOutboxSent(id),
      markOutboxFailed: (id, m, r) => shieldStore.markOutboxFailed(id, m, r),
      pruneRetention: (c) => shieldStore.pruneRetention(c),
      close: async () => {},
    };

    const flaky = await startServer(demoStore, flakyStore, {
      hmacSecret,
      decoyRoutes: demoDecoyRoutes,
      emailSender,
      trustProxy: true,
      blocklistSyncIntervalMs: 1,
      onError: (e) => loggedErrors.push(e),
    });
    try {
      // Trigger once while DB is up so IP is cached
      const cachedHit = await fetch(`${flaky.baseUrl}/api/demo-trap/export`, {
        headers: { 'x-forwarded-for': '203.0.113.88' },
      });
      assert.equal(cachedHit.status, 403);

      // Now break the shield DB
      shouldFail = true;
      const stillBlocked = await fetch(`${flaky.baseUrl}/api/users`, {
        headers: { 'x-forwarded-for': '203.0.113.88' },
      });
      assert.equal(stillBlocked.status, 403, 'already-cached block must stay blocked during DB error');

      const normalStillWorks = await fetch(`${flaky.baseUrl}/api/users`, {
        headers: { 'x-forwarded-for': '203.0.113.89' },
      });
      assert.equal(normalStillWorks.status, 200, 'app must not crash when shield DB fails');
      assert.ok(loggedErrors.length >= 1, 'shield DB error must be logged loudly');
    } finally {
      await stopServer(flaky.server);
    }
  });

  it('init on a users table with NO ID gaps never renumbers or changes real users (documents limit)', async () => {
    const noGapPath = path.join(tempDir, 'no-gaps.sqlite');
    const noGapDemo = new SqliteDemoStore(noGapPath);
    const noGapShield = new SqliteShieldStore(noGapDemo.db);
    try {
      const now = Date.now();
      const ninetyDays = 90 * 24 * 60 * 60 * 1000;
      const originalRows: Array<{ id: number; email: string; createdAt: string }> = [];

      // Insert contiguous IDs 1..100 with zero gaps
      for (let id = 1; id <= 100; id++) {
        const email = `user${String(id).padStart(3, '0')}@demo.example`;
        const createdAt = new Date(now - crypto.randomInt(1, ninetyDays)).toISOString();
        await noGapDemo.insertUser({
          id,
          email,
          fullName: 'Maya Patel',
          role: 'member',
          passwordHash: 'salt:hash',
          createdAt,
        });
        originalRows.push({ id, email, createdAt });
      }

      const initRes = await initDecoys({ store: noGapShield, hmacSecret });
      assert.equal(initRes.createdUserDecoys, 3);

      // Verify ALL 100 original users kept their exact ID, email, and created_at
      for (const orig of originalRows) {
        const actual = await noGapDemo.getUserById(String(orig.id));
        assert.ok(actual);
        assert.equal(actual.email, orig.email);
        assert.equal(actual.createdAt, orig.createdAt);
      }

      // Inspect assigned decoy IDs (expected limit: appended > 100 when zero gaps exist)
      const decoys = (await noGapShield.listActiveDecoys()).filter((d) => d.decoyType === 'user_record');
      const decoyIds = decoys.map((d) => Number(d.recordId)).sort((a, b) => a - b);
      console.log(`NO-GAP TEST OBSERVED: real IDs untouched (1..100); decoy IDs appended at [${decoyIds.join(', ')}]`);
      assert.deepEqual(decoyIds, [101, 102, 103]);
    } finally {
      await noGapShield.close();
      await noGapDemo.close();
    }
  });

  it('measures extra latency added by decoyShield middleware per normal request', async () => {
    const bareApp = createApp(demoStore);
    const bareServer = await new Promise<Server>((resolve) => {
      const s = bareApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    const bareAddr = bareServer.address();
    assert.ok(bareAddr && typeof bareAddr === 'object');
    const bareUrl = `http://127.0.0.1:${bareAddr.port}`;

    const N = 300;
    async function timeRequests(targetUrl: string): Promise<number[]> {
      // Warmup
      for (let i = 0; i < 20; i++) {
        await fetch(`${targetUrl}/api/users/${normalUserA.id}`);
      }
      const samples: number[] = [];
      for (let i = 0; i < N; i++) {
        const t0 = performance.now();
        const res = await fetch(`${targetUrl}/api/users/${normalUserA.id}`);
        assert.equal(res.status, 200);
        samples.push(performance.now() - t0);
      }
      return samples.sort((a, b) => a - b);
    }

    function stats(samples: number[]) {
      const avg = samples.reduce((s, x) => s + x, 0) / samples.length;
      const p50 = samples[Math.floor(samples.length * 0.5)] ?? 0;
      const p95 = samples[Math.floor(samples.length * 0.95)] ?? 0;
      return { avg, p50, p95 };
    }

    try {
      const bare = stats(await timeRequests(bareUrl));
      const shielded = stats(await timeRequests(baseUrl));
      console.log(
        `LATENCY (${N} normal requests): bare avg=${bare.avg.toFixed(3)}ms p50=${bare.p50.toFixed(3)}ms p95=${bare.p95.toFixed(3)}ms | ` +
          `shielded avg=${shielded.avg.toFixed(3)}ms p50=${shielded.p50.toFixed(3)}ms p95=${shielded.p95.toFixed(3)}ms | ` +
          `overhead avg=${(shielded.avg - bare.avg).toFixed(3)}ms p50=${(shielded.p50 - bare.p50).toFixed(3)}ms p95=${(shielded.p95 - bare.p95).toFixed(3)}ms`
      );
    } finally {
      await stopServer(bareServer);
    }
  });
});
