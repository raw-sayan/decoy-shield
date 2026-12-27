#!/usr/bin/env node
import path from 'node:path';
import dotenv from 'dotenv';
import { initDecoys } from '../init.js';
import { SqliteShieldStore } from '../store/sqlite.js';

dotenv.config({ path: path.resolve(process.cwd(), '.env') });

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function getDbPath(): string {
  return path.resolve(process.env.SQLITE_DB_PATH ?? './data/decoy-shield.sqlite');
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const command = args[0];

  if (command === 'init') {
    const hmacSecret = process.env.DECOY_SHIELD_HMAC_SECRET ?? '';
    if (!hmacSecret || hmacSecret.trim().length < 16) {
      console.error(
        'Error: DECOY_SHIELD_HMAC_SECRET is missing or too short (minimum 16 characters). ' +
          'Set it in your .env file or environment before running init.'
      );
      process.exit(1);
    }

    const lite = hasFlag(args, '--lite');
    const apiKeyPrefix =
      getFlagValue(args, '--key-prefix') ?? process.env.DECOY_API_KEY_PREFIX ?? '';
    const targetTable = getFlagValue(args, '--table') ?? 'users';

    const store = new SqliteShieldStore(getDbPath());
    try {
      const result = await initDecoys({
        store,
        hmacSecret,
        lite,
        targetTable,
        apiKeyPrefix,
      });

      if (lite) {
        console.log(
          `Decoy Shield initialized (Lite mode): ${result.totalApiKeyDecoys} decoy API keys (+${result.createdApiKeyDecoys} new). No users table required.`
        );
      } else {
        console.log(
          `Decoy Shield initialized (Full mode): ${result.totalUserDecoys} decoy users (+${result.createdUserDecoys} new), ${result.totalApiKeyDecoys} decoy API keys (+${result.createdApiKeyDecoys} new).`
        );
      }

      if (result.rawApiKey) {
        console.log('');
        console.log('IMPORTANT: Copy your decoy API key now. It will NOT be shown again:');
        console.log(`  ${result.rawApiKey}`);
        console.log('Only its keyed HMAC hash is stored in the database.');
      } else {
        console.log('Existing decoys were kept intact (no duplicates created).');
      }
    } finally {
      await store.close();
    }
    return;
  }

  if (command === 'events') {
    const rawLimit = getFlagValue(args, '--limit');
    const limit = rawLimit ? Number(rawLimit) : 25;
    const store = new SqliteShieldStore(getDbPath());
    try {
      await store.ensureSchema();
      const events = await store.listEvents(Number.isFinite(limit) ? limit : 25);
      if (events.length === 0) {
        console.log('No decoy events recorded yet.');
        return;
      }
      console.log(`Recent decoy events (${events.length}):`);
      for (const ev of events) {
        const fields = ev.fieldNames.length > 0 ? ev.fieldNames.join(',') : '-';
        console.log(
          `  #${ev.id} | ${ev.occurredAt} | ${ev.eventType} | scope=${ev.blockScope} | ${ev.httpMethod} ${ev.routePattern} | fields=${fields}`
        );
      }
    } finally {
      await store.close();
    }
    return;
  }

  if (command === 'unblock') {
    const target = args[1];
    if (!target) {
      console.error('Usage: decoy-shield unblock <block-id | all>');
      process.exit(1);
    }

    const store = new SqliteShieldStore(getDbPath());
    try {
      await store.ensureSchema();
      if (target === 'all') {
        const count = await store.revokeAllActiveBlocks();
        console.log(`Unblocked ${count} active blocklist entries.`);
        return;
      }

      const id = Number(target);
      if (!Number.isInteger(id) || id <= 0) {
        console.error('Error: block ID must be a positive integer or "all".');
        process.exit(1);
      }

      const revoked = await store.revokeBlockById(id);
      if (!revoked) {
        console.error(`No blocklist entry found with id #${id}.`);
        process.exit(1);
      }
      console.log(`Unblocked entry #${revoked.id} (scope=${revoked.scope}, reason=${revoked.reason}).`);
    } finally {
      await store.close();
    }
    return;
  }

  if (command === 'prune') {
    const store = new SqliteShieldStore(getDbPath());
    try {
      await store.ensureSchema();
      const result = await store.pruneRetention();
      console.log(
        `Retention cleanup complete: deleted ${result.deletedEvents} old events, ${result.deletedExpiredBlocks} expired/revoked blocks, ${result.deletedOutbox} old outbox rows. Active blocks were not touched.`
      );
    } finally {
      await store.close();
    }
    return;
  }

  console.log('Usage:');
  console.log('  decoy-shield init --lite [--key-prefix <prefix>]');
  console.log('  decoy-shield init [--key-prefix <prefix>] [--table <name>]');
  console.log('  decoy-shield events [--limit <n>]');
  console.log('  decoy-shield unblock <block-id | all>');
  console.log('  decoy-shield prune');
  process.exit(command ? 1 : 0);
}

main().catch((err: unknown) => {
  console.error('decoy-shield failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
