import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  POSTGRES_SHIELD_SCHEMA_SQL,
  PostgresShieldStore,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from '../src/store/postgres.js';

interface RecordedQuery {
  text: string;
  values: unknown[];
}

function createFakePool(handler: (text: string, values: unknown[]) => PgQueryResult<any>): {
  pool: PgPoolLike;
  queries: RecordedQuery[];
  released: () => number;
} {
  const queries: RecordedQuery[] = [];
  let releaseCount = 0;

  const client: PgClientLike = {
    async query(text, values = []) {
      queries.push({ text, values });
      return handler(text, values);
    },
    release() {
      releaseCount += 1;
    },
  };

  const pool: PgPoolLike = {
    async query(text, values = []) {
      queries.push({ text, values });
      return handler(text, values);
    },
    async connect() {
      return client;
    },
    async end() {},
  };

  return { pool, queries, released: () => releaseCount };
}

describe('PostgresShieldStore (unit tests with fake pool; live Postgres NOT run here)', () => {
  it('schema SQL enables RLS, revokes PUBLIC/anon/authenticated, and includes all block_scope values', () => {
    for (const table of ['shield_decoys', 'shield_events', 'shield_blocklist', 'shield_outbox']) {
      assert.match(POSTGRES_SHIELD_SCHEMA_SQL, new RegExp(`ALTER TABLE public\\.${table} ENABLE ROW LEVEL SECURITY`));
      assert.match(POSTGRES_SHIELD_SCHEMA_SQL, new RegExp(`REVOKE ALL ON TABLE public\\.${table} FROM PUBLIC, anon, authenticated`));
    }
    for (const scope of ['session+user', 'session', 'api_key+ip', 'api_key', 'ip', 'none']) {
      assert.ok(POSTGRES_SHIELD_SCHEMA_SQL.includes(`'${scope}'`));
    }
    assert.ok(POSTGRES_SHIELD_SCHEMA_SQL.includes('GRANT SELECT, INSERT, UPDATE, DELETE'));
    assert.ok(POSTGRES_SHIELD_SCHEMA_SQL.includes('service_role'));
  });

  it('commits event, blocks, and outbox atomically inside a transaction', async () => {
    const fake = createFakePool((text) => {
      if (text.includes('INSERT INTO public.shield_events')) {
        return { rows: [{ id: '10' }], rowCount: 1 };
      }
      if (text.includes('INSERT INTO public.shield_blocklist')) {
        return {
          rows: [
            {
              id: '20',
              scope: 'session',
              identifier_hash: 'h_sess',
              reason: 'decoy_route',
              trigger_event_id: '10',
              expires_at: null,
              revoked_at: null,
              created_at: '2026-12-27T07:00:00.000Z',
            },
          ],
          rowCount: 1,
        };
      }
      if (text.includes('INSERT INTO public.shield_outbox')) {
        return { rows: [{ id: '30' }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PostgresShieldStore(fake.pool);
    const saved = await store.recordEventAndBlocks({
      clientEventId: '11111111-1111-4111-8111-111111111111',
      eventType: 'decoy_route',
      blockScope: 'session',
      targetHash: 'h_sess',
      ipHash: 'h_ip',
      fieldNames: [],
      fieldTypes: {},
      routePattern: '/api/trap',
      httpMethod: 'GET',
      occurredAt: '2026-12-27T07:00:00.000Z',
      blocks: [
        {
          scope: 'session',
          identifierHash: 'h_sess',
          reason: 'decoy_route',
          expiresAt: null,
        },
      ],
      outboxPayload: { routePattern: '/api/trap', blockScope: 'session' },
    });

    assert.equal(saved.eventId, 10);
    assert.equal(saved.outboxId, 30);
    assert.equal(saved.blocks.length, 1);
    assert.equal(fake.queries[0]?.text, 'BEGIN');
    assert.equal(fake.queries[fake.queries.length - 1]?.text, 'COMMIT');
    assert.equal(fake.released(), 1);
  });

  it('rolls back cleanly if an insert fails', async () => {
    const fake = createFakePool((text) => {
      if (text.includes('INSERT INTO public.shield_blocklist')) {
        throw new Error('simulated constraint error');
      }
      if (text.includes('INSERT INTO public.shield_events')) {
        return { rows: [{ id: '1' }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const store = new PostgresShieldStore(fake.pool);
    await assert.rejects(
      () =>
        store.recordEventAndBlocks({
          clientEventId: '11111111-1111-4111-8111-111111111111',
          eventType: 'decoy_route',
          blockScope: 'ip',
          targetHash: 'h_ip',
          ipHash: 'h_ip',
          fieldNames: [],
          fieldTypes: {},
          routePattern: '/api/trap',
          httpMethod: 'GET',
          occurredAt: '2026-12-27T07:00:00.000Z',
          blocks: [{ scope: 'ip', identifierHash: 'h_ip', reason: 'decoy_route', expiresAt: null }],
          outboxPayload: {},
        }),
      /simulated constraint error/
    );
    assert.ok(fake.queries.some((q) => q.text === 'ROLLBACK'));
    assert.equal(fake.released(), 1);
  });

  it('gives clear errors when public.users is missing or lacks required columns', async () => {
    const missingTableFake = createFakePool(() => ({ rows: [{ exists: false }], rowCount: 1 }));
    await assert.rejects(
      () => new PostgresShieldStore(missingTableFake.pool).getExistingUserStats('users'),
      /public\.users.*does not exist.*--lite/
    );

    const missingColFake = createFakePool((text) => {
      if (text.includes('information_schema.tables')) return { rows: [{ exists: true }], rowCount: 1 };
      if (text.includes('information_schema.columns')) {
        return { rows: [{ column_name: 'id' }, { column_name: 'email' }], rowCount: 2 };
      }
      return { rows: [], rowCount: 0 };
    });
    await assert.rejects(
      () => new PostgresShieldStore(missingColFake.pool).getExistingUserStats('users'),
      /missing required column\(s\): full_name, role, password_hash, created_at/
    );
  });

  it('pruneRetention never deletes active blocks in SQL predicate', async () => {
    const fake = createFakePool(() => ({ rows: [], rowCount: 2 }));
    const store = new PostgresShieldStore(fake.pool);
    await store.pruneRetention({ maxEvents: 10, maxExpiredBlocks: 5, maxOutbox: 10 });

    const blockDeletes = fake.queries.filter((q) => q.text.includes('DELETE FROM public.shield_blocklist'));
    assert.equal(blockDeletes.length, 2);
    for (const q of blockDeletes) {
      assert.ok(
        q.text.includes('revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= now())'),
        'DELETE must only target revoked or expired rows'
      );
    }
  });
});
