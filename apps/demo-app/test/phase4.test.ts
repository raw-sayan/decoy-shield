import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http, { type Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  decoyShield,
  flushPendingOutbox,
  initDecoys,
  SqliteShieldStore,
  type AlertEmail,
  type EmailSender,
} from '@decoy-shield/sdk';
import { createApp } from '../src/app.js';
import { buildSeedRows } from '../src/seedData.js';
import { SqliteDemoStore } from '../src/store.js';

class FakeEmailSender implements EmailSender {
  public readonly sent: AlertEmail[] = [];
  async send(alert: AlertEmail): Promise<void> {
    this.sent.push(alert);
  }
}

/**
 * Raw HTTP request helper that does NOT pre-normalize `..`, `//`, or percent-encoding
 * the way WHATWG `fetch()` does — so alternate-path bypass tests truly hit Express raw.
 */
function rawHttpGet(
  port: number,
  rawPath: string,
  headers: Record<string, string> = {}
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method: 'GET',
        path: rawPath,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function stopServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

async function listenExpress(
  demoStore: SqliteDemoStore,
  shieldStore: SqliteShieldStore,
  opts: {
    hmacSecret: string;
    decoyRoutes: string[];
    emailSender: EmailSender;
    trustProxy: boolean | number;
    onError?: (err: unknown) => void;
  }
): Promise<{ server: Server; port: number; baseUrl: string }> {
  const middleware = decoyShield({
    store: shieldStore,
    hmacSecret: opts.hmacSecret,
    decoyRoutes: opts.decoyRoutes,
    emailSender: opts.emailSender,
    ipBlockMinutes: 15,
    blocklistSyncIntervalMs: 5000,
    decoyCacheTtlMs: 5000,
    onError: opts.onError ?? (() => {}),
  });
  const app = createApp(demoStore, { shieldMiddleware: middleware });
  app.set('trust proxy', opts.trustProxy);
  app.get('/api/demo-trap/export', (_req, res) => {
    res.json({ ok: true });
  });

  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr !== 'object') {
        throw new Error('Could not bind server');
      }
      resolve({ server, port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function waitFor(fn: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
}

describe('Phase 4: break-the-shield & planned integration tests', () => {
  const hmacSecret = crypto.randomBytes(32).toString('hex');
  const decoyRoutes = ['/api/demo-trap/export'];

  let tempDir: string;
  let dbPath: string;
  let demoStore: SqliteDemoStore;
  let shieldStore: SqliteShieldStore;
  let emailSender: FakeEmailSender;
  let rawDecoyKey: string;
  let decoyUser: { id: string; email: string };
  let normalUsers: Array<{ id: string; email: string }>;

  beforeEach(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'decoy-shield-p4-'));
    dbPath = path.join(tempDir, 'decoy-shield.sqlite');
    demoStore = new SqliteDemoStore(dbPath);
    for (const row of buildSeedRows(100)) {
      await demoStore.insertUser(row);
    }
    shieldStore = new SqliteShieldStore(demoStore.db);
    const init = await initDecoys({ store: shieldStore, hmacSecret, apiKeyPrefix: 'test_' });
    assert.ok(init.rawApiKey);
    rawDecoyKey = init.rawApiKey;

    const firstDecoy = (await shieldStore.listActiveDecoys()).find(
      (d) => d.decoyType === 'user_record' && d.recordId
    );
    assert.ok(firstDecoy?.recordId);
    const row = await demoStore.getUserById(firstDecoy.recordId);
    assert.ok(row);
    decoyUser = { id: row.id, email: row.email };

    normalUsers = (await demoStore.listUsers()).map((u) => ({ id: u.id, email: u.email }));
    emailSender = new FakeEmailSender();
  });

  afterEach(async () => {
    await shieldStore.close();
    await demoStore.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('reverse proxy: isolates attacker IP when trust proxy is enabled, and warns loudly when disabled', async () => {
    // A. Properly configured trust proxy = 1 behind a real HTTP reverse proxy
    const goodApp = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: 1,
    });
    const proxy = http.createServer((clientReq, clientRes) => {
      const forwardedIp = clientReq.headers['x-simulated-client-ip'];
      const xff = typeof forwardedIp === 'string' ? forwardedIp : '203.0.113.1';
      const upstreamReq = http.request(
        {
          host: '127.0.0.1',
          port: goodApp.port,
          method: clientReq.method,
          path: clientReq.url,
          headers: {
            ...clientReq.headers,
            'x-forwarded-for': xff,
          },
        },
        (upstreamRes) => {
          clientRes.writeHead(upstreamRes.statusCode ?? 500, upstreamRes.headers);
          upstreamRes.pipe(clientRes);
        }
      );
      clientReq.pipe(upstreamReq);
    });
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', () => resolve()));
    const proxyAddr = proxy.address();
    assert.ok(proxyAddr && typeof proxyAddr === 'object');
    const proxyUrl = `http://127.0.0.1:${proxyAddr.port}`;

    try {
      const attack = await fetch(`${proxyUrl}/api/demo-trap/export`, {
        headers: { 'x-simulated-client-ip': '203.0.113.10' },
      });
      assert.equal(attack.status, 403);

      const attackerRetry = await fetch(`${proxyUrl}/api/users`, {
        headers: { 'x-simulated-client-ip': '203.0.113.10' },
      });
      assert.equal(attackerRetry.status, 403);

      // Different user behind the EXACT SAME reverse proxy keeps working!
      const innocent = await fetch(`${proxyUrl}/api/users`, {
        headers: { 'x-simulated-client-ip': '203.0.113.20' },
      });
      assert.equal(innocent.status, 200);
    } finally {
      await stopServer(proxy);
      await stopServer(goodApp.server);
    }

    // B. Misconfigured trust proxy = false with X-Forwarded-For MUST warn loudly
    const warnings: string[] = [];
    const badApp = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: false,
      onError: (err) => warnings.push(err instanceof Error ? err.message : String(err)),
    });
    try {
      const res = await fetch(`${badApp.baseUrl}/api/users`, {
        headers: { 'x-forwarded-for': '203.0.113.55' },
      });
      assert.equal(res.status, 200);
      assert.equal(
        warnings.some((w) => w.includes('trust proxy') && w.includes('X-Forwarded-For')),
        true,
        'must warn loudly when X-Forwarded-For arrives with trust proxy disabled'
      );
    } finally {
      await stopServer(badApp.server);
    }
  });

  it('unauthenticated cross-site requests alert only (no IP block), but STILL block a decoy API key', async () => {
    const app = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: true,
    });
    try {
      // 1. Cross-site unauth hit on decoy route -> alert only, IP NOT blocked
      const crossRoute = await fetch(`${app.baseUrl}/api/demo-trap/export`, {
        headers: { 'sec-fetch-site': 'cross-site', 'x-forwarded-for': '203.0.113.100' },
      });
      assert.equal(crossRoute.status, 200);

      const followUpSameIp = await fetch(`${app.baseUrl}/api/users`, {
        headers: { 'x-forwarded-for': '203.0.113.100' },
      });
      assert.equal(followUpSameIp.status, 200, 'IP must NOT be blocked on cross-site unauth decoy route hit');

      // 2. Cross-site unauth hit with DECOY API KEY -> MUST still block the key permanently, NOT the IP
      const crossKey = await fetch(`${app.baseUrl}/api/users`, {
        headers: {
          'sec-fetch-site': 'cross-site',
          'x-api-key': rawDecoyKey,
          'x-forwarded-for': '203.0.113.101',
        },
      });
      assert.equal(crossKey.status, 403);

      // Same IP WITHOUT the decoy key still works!
      const sameIpNoKey = await fetch(`${app.baseUrl}/api/users`, {
        headers: { 'x-forwarded-for': '203.0.113.101' },
      });
      assert.equal(sameIpNoKey.status, 200, 'IP must NOT be blocked on cross-site unauth decoy API key hit');

      // Same decoy key from ANY IP is permanently blocked!
      const reuseKey = await fetch(`${app.baseUrl}/api/users`, {
        headers: { 'x-api-key': rawDecoyKey, 'x-forwarded-for': '203.0.113.102' },
      });
      assert.equal(reuseKey.status, 403);

      await waitFor(() => emailSender.sent.length === 2);
      assert.equal(emailSender.sent[0]?.blockScope, 'none');
      assert.equal(emailSender.sent[0]?.eventType, 'decoy_route');
      assert.equal(emailSender.sent[1]?.blockScope, 'api_key');
      assert.equal(emailSender.sent[1]?.eventType, 'decoy_api_key');

      const blocks = await shieldStore.listActiveBlocks();
      assert.deepEqual(blocks.map((b) => b.scope), ['api_key']);
      assert.equal(blocks[0]?.expiresAt, null);
    } finally {
      await stopServer(app.server);
    }
  });

  it('catches alternate forms of decoy IDs, emails, and paths (leading zeros, case, encoding, slashes, dot segments)', async () => {
    const app = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: true,
    });

    const encodedEmail = encodeURIComponent(`  ${decoyUser.email.toUpperCase()}  `);
    const encodedAtEmail = decoyUser.email.replace('@', '%40');
    const encodedId = Buffer.from(decoyUser.id)
      .toString('utf8')
      .split('')
      .map((c) => `%${c.charCodeAt(0).toString(16)}`)
      .join('');

    const probes = [
      // ID variants
      { label: 'leading zeros ID', path: `/api/users/000${decoyUser.id}`, ip: '198.51.100.1' },
      { label: 'plus prefix ID', path: `/api/users/+${decoyUser.id}`, ip: '198.51.100.2' },
      { label: 'percent-encoded ID', path: `/api/users/${encodedId}`, ip: '198.51.100.3' },
      { label: 'uppercase ID route', path: `/API/USERS/${decoyUser.id}`, ip: '198.51.100.4' },
      { label: 'double slash + trailing slash ID', path: `/api//users//${decoyUser.id}///`, ip: '198.51.100.5' },
      { label: 'dot-segment ID', path: `/api/foo/../users/./${decoyUser.id}`, ip: '198.51.100.6' },
      // Email variants
      { label: 'uppercase + spaces email', path: `/api/users/by-email?email=${encodedEmail}`, ip: '198.51.100.7' },
      { label: 'encoded @ email', path: `/api/users/by-email?email=${encodedAtEmail}`, ip: '198.51.100.8' },
      { label: 'encoded dash route email', path: `/api/users/by%2demail?email=${decoyUser.email}`, ip: '198.51.100.9' },
      { label: 'uppercase email route', path: `/API/USERS/BY-EMAIL?email=${decoyUser.email.toUpperCase()}`, ip: '198.51.100.10' },
      // Decoy route variants
      { label: 'single trailing slash', path: '/api/demo-trap/export/', ip: '198.51.100.11' },
      { label: 'multiple trailing slashes', path: '/api/demo-trap/export///', ip: '198.51.100.12' },
      { label: 'uppercase decoy route', path: '/API/DEMO-TRAP/EXPORT', ip: '198.51.100.13' },
      { label: 'double slash decoy route', path: '/api//demo-trap//export', ip: '198.51.100.14' },
      { label: 'percent-encoded decoy route', path: '/api/demo-trap/%65xport', ip: '198.51.100.15' },
      { label: 'dot-segment decoy route', path: '/api/x/../demo-trap/./export', ip: '198.51.100.16' },
    ];

    try {
      for (const probe of probes) {
        const res = await rawHttpGet(app.port, probe.path, {
          'x-forwarded-for': probe.ip,
        });
        assert.equal(res.status, 403, `bypass found for "${probe.label}" (${probe.path}) -> got ${res.status}`);
        assert.equal(res.body.includes('decoy'), false, '403 body must not reveal decoy word');
      }

      // Malformed percent encoding must NOT crash the app
      const malformed = await rawHttpGet(app.port, '/api/users/%E0%A4%A', {
        'x-forwarded-for': '198.51.100.99',
      });
      assert.equal(malformed.status === 404 || malformed.status === 400, true);
    } finally {
      await stopServer(app.server);
    }
  });

  it('outbox queues events while receiver is offline and delivers them once it returns (Test #9)', async () => {
    const app = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: true,
    });

    // Pick a free port, then keep receiver OFF initially
    const received: Array<Record<string, unknown>> = [];
    const receiver = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        received.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
    });

    const deadPort = await new Promise<number>((resolve) => {
      const tmp = http.createServer().listen(0, '127.0.0.1', () => {
        const a = tmp.address();
        const p = typeof a === 'object' && a ? a.port : 0;
        tmp.close(() => resolve(p));
      });
    });
    const endpointUrl = `http://127.0.0.1:${deadPort}/v1/events`;

    try {
      // Blocking works while receiver is switched off
      const trapRes = await fetch(`${app.baseUrl}/api/demo-trap/export`, {
        headers: { 'x-forwarded-for': '203.0.113.120' },
      });
      assert.equal(trapRes.status, 403);

      // Reset outbox row to pending to simulate cloud receiver being down (console sender marks sent immediately)
      demoStore.db.prepare(`UPDATE shield_outbox SET status = 'pending', next_retry_at = '2000-01-01T00:00:00.000Z'`).run();

      const offlineFlush = await flushPendingOutbox({
        store: shieldStore,
        endpointUrl,
        retryAfterMs: 1000,
      });
      assert.equal(offlineFlush.failed, 1);
      assert.equal(offlineFlush.sent, 0);

      // Now bring receiver online on the same port and retry
      await new Promise<void>((resolve) => receiver.listen(deadPort, '127.0.0.1', () => resolve()));
      demoStore.db.prepare(`UPDATE shield_outbox SET next_retry_at = '2000-01-01T00:00:00.000Z'`).run();

      const onlineFlush = await flushPendingOutbox({
        store: shieldStore,
        endpointUrl,
      });
      assert.equal(onlineFlush.sent, 1);
      assert.equal(received.length, 1);
      assert.equal(received[0]?.routePattern, '/api/demo-trap/export');
      assert.equal(received[0]?.blockScope, 'ip');
      assert.equal(received[0]?.eventType, 'decoy_route');
      assert.equal(JSON.stringify(received[0]).includes('203.0.113.120'), false);
    } finally {
      if (receiver.listening) {
        await stopServer(receiver);
      }
      await stopServer(app.server);
    }
  });

  it('1,000 normal requests cause 0 blocks and expose zero decoy markers', async () => {
    const app = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: true,
    });
    try {
      for (let i = 0; i < 1000; i++) {
        const u = normalUsers[i % normalUsers.length]!;
        const r =
          i % 3 === 0
            ? await rawHttpGet(app.port, `/api/users/${u.id}`, { 'x-forwarded-for': '203.0.113.150' })
            : i % 3 === 1
              ? await rawHttpGet(app.port, `/api/users/by-email?email=${encodeURIComponent(u.email)}`, {
                  'x-forwarded-for': '203.0.113.150',
                })
              : await rawHttpGet(app.port, `/api/users`, { 'x-forwarded-for': '203.0.113.150' });
        assert.equal(r.status, 200);
        assert.equal(r.body.includes('is_decoy'), false);
        assert.equal(r.body.includes('isDecoy'), false);
        assert.equal(r.body.includes('shield_decoys'), false);
        assert.equal(r.body.includes('passwordHash'), false);
        assert.equal(r.body.includes('password_hash'), false);
      }
      assert.equal((await shieldStore.listActiveBlocks()).length, 0);
      assert.equal((await shieldStore.listEvents(10)).length, 0);
    } finally {
      await stopServer(app.server);
    }
  });

  it('survives a flood of 10,000 decoy hits from one IP and reports DB growth + app response', async () => {
    const app = await listenExpress(demoStore, shieldStore, {
      hmacSecret,
      decoyRoutes,
      emailSender,
      trustProxy: true,
    });
    const sizeOf = (p: string) => (fs.existsSync(p) ? fs.statSync(p).size : 0);
    const totalDbBytes = () => sizeOf(dbPath) + sizeOf(`${dbPath}-wal`) + sizeOf(`${dbPath}-shm`);

    const TOTAL_HITS = 10_000;
    const CONCURRENCY = 50;

    try {
      const beforeBytes = totalDbBytes();
      const t0 = performance.now();
      let status403 = 0;
      let otherStatus = 0;
      let nextIdx = 0;

      async function worker() {
        while (true) {
          const mine = nextIdx++;
          if (mine >= TOTAL_HITS) break;
          const res = await rawHttpGet(app.port, '/api/demo-trap/export', {
            'x-forwarded-for': '203.0.113.200',
          });
          if (res.status === 403) status403 += 1;
          else otherStatus += 1;
        }
      }

      await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
      const elapsedMs = performance.now() - t0;
      const afterBytes = totalDbBytes();

      const events = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_events').get() as { c: number }).c;
      const blocks = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_blocklist').get() as { c: number }).c;
      const outbox = (demoStore.db.prepare('SELECT count(*) AS c FROM shield_outbox').get() as { c: number }).c;

      // App still responds quickly to honest users right after the flood
      const normalRes = await rawHttpGet(app.port, '/api/users', {
        'x-forwarded-for': '203.0.113.201',
      });
      assert.equal(normalRes.status, 200);
      assert.equal(status403, TOTAL_HITS);
      assert.equal(otherStatus, 0);

      console.log(
        `FLOOD TEST (10,000 hits, 1 IP, concurrency=${CONCURRENCY}): ` +
          `403s=${status403}, other=${otherStatus}, elapsed=${elapsedMs.toFixed(0)}ms (${((TOTAL_HITS / elapsedMs) * 1000).toFixed(0)} req/s), ` +
          `db_before=${beforeBytes}B, db_after=${afterBytes}B, growth=${afterBytes - beforeBytes}B, ` +
          `events=${events}, blocks=${blocks}, outbox=${outbox}, honest_status=${normalRes.status}`
      );
    } finally {
      await stopServer(app.server);
    }
  });
});
