import crypto from 'node:crypto';
import { generateDecoyApiKey, hmacSha256, normalizeEmail } from './hash.js';
import type { ExistingUserStats, ShieldStore } from './store/interface.js';

const TARGET_USER_DECOY_COUNT = 3;
const TARGET_API_KEY_DECOY_COUNT = 1;

const FIRST_NAMES = [
  'Aarav', 'Maya', 'Noah', 'Priya', 'Liam', 'Sana', 'Ethan', 'Nadia', 'Lucas', 'Riya',
  'Owen', 'Tara', 'Caleb', 'Ananya', 'Miles', 'Elena', 'Jack', 'Zara', 'Leo', 'Kiran',
] as const;

const LAST_NAMES = [
  'Patel', 'Chen', 'Rivera', 'Brooks', 'Singh', 'Miller', 'Diaz', 'Kapoor', 'Hayes', 'Kim',
] as const;

export interface InitDecoysOptions {
  store: ShieldStore;
  hmacSecret: string;
  /**
   * Lite mode: plants only the decoy API key (no `users` table needed).
   * Combine with developer-configured `decoyRoutes` in `decoyShield(config)`.
   */
  lite?: boolean;
  targetTable?: string;
  userDecoyCount?: number;
  apiKeyDecoyCount?: number;
  /**
   * Optional prefix matching the app's own API key format (e.g. 'sk_live_' or 'acme_').
   * No fixed `ds_` prefix is applied when omitted.
   */
  apiKeyPrefix?: string;
}

export interface InitDecoysResult {
  createdUserDecoys: number;
  createdApiKeyDecoys: number;
  totalUserDecoys: number;
  totalApiKeyDecoys: number;
  /**
   * Populated ONLY when a brand-new decoy API key is created during this run.
   * On subsequent `init` runs, this is `null` so no raw key is ever reprinted or duplicated.
   */
  rawApiKey: string | null;
  apiKeyPrefix: string | null;
}

function hashRandomPassword(): string {
  const randomPassword = crypto.randomBytes(24).toString('base64url');
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(randomPassword, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function randomIntInclusive(min: number, max: number): number {
  if (max <= min) return min;
  return crypto.randomInt(min, max + 1);
}

function pickRandomTimestamp(stats: ExistingUserStats): string {
  const now = Date.now();
  const ninetyDaysAgo = now - 90 * 24 * 60 * 60 * 1000;
  const start = stats.minCreatedAtMs ?? ninetyDaysAgo;
  const end = stats.maxCreatedAtMs ?? now;
  const low = Math.min(start, end);
  const high = Math.max(start, end);
  const span = Math.max(high - low, 1000);
  const offset = Math.floor((crypto.randomInt(0, 1_000_000) / 1_000_000) * span);
  return new Date(low + offset).toISOString();
}

function pickBlendedId(stats: ExistingUserStats, chosenIds: Set<number>): number | undefined {
  // Prefer filling random unused gaps inside the existing ID range so decoys never sit at the end.
  if (stats.minId !== null && stats.maxId !== null && stats.maxId > stats.minId) {
    const gaps: number[] = [];
    for (let id = stats.minId; id <= stats.maxId; id++) {
      if (!stats.usedIds.has(id) && !chosenIds.has(id)) {
        gaps.push(id);
      }
    }
    if (gaps.length > 0) {
      const picked = gaps[crypto.randomInt(0, gaps.length)];
      if (picked !== undefined) {
        chosenIds.add(picked);
        return picked;
      }
    }
  }

  // If the table is empty, scatter decoys within 1..100 rather than 1, 2, 3.
  if (stats.count === 0) {
    for (let attempt = 0; attempt < 50; attempt++) {
      const candidate = randomIntInclusive(5, 95);
      if (!stats.usedIds.has(candidate) && !chosenIds.has(candidate)) {
        chosenIds.add(candidate);
        return candidate;
      }
    }
  }

  // Fallback when no gaps exist inside [minId, maxId]: let DB assign an ID without touching real rows.
  return undefined;
}

function pickBlendedEmail(
  stats: ExistingUserStats,
  assignedId: number | undefined,
  fullName: string,
  chosenEmails: Set<string>
): string {
  const domain = stats.sampleDomain ?? 'demo.example';

  if (stats.usesUserNumberPattern && assignedId !== undefined) {
    const padded = String(assignedId).padStart(3, '0');
    const candidate = `user${padded}@${domain}`.toLowerCase();
    if (!stats.usedEmails.has(candidate) && !chosenEmails.has(candidate)) {
      chosenEmails.add(candidate);
      return candidate;
    }
  }

  const slug = fullName.toLowerCase().replace(/[^a-z0-9]+/g, '.').replace(/^\.+|\.+$/g, '');
  for (let attempt = 0; attempt < 50; attempt++) {
    const num = String(randomIntInclusive(10, 999)).padStart(3, '0');
    const candidate = stats.usesUserNumberPattern
      ? `user${num}@${domain}`.toLowerCase()
      : `${slug}.${num}@${domain}`.toLowerCase();
    if (!stats.usedEmails.has(candidate) && !chosenEmails.has(candidate)) {
      chosenEmails.add(candidate);
      return candidate;
    }
  }

  const fallback = `user${crypto.randomInt(1000, 9999)}@${domain}`.toLowerCase();
  chosenEmails.add(fallback);
  return fallback;
}

function pickRealisticName(index: number): string {
  const first = FIRST_NAMES[crypto.randomInt(0, FIRST_NAMES.length)] ?? FIRST_NAMES[index % FIRST_NAMES.length] ?? 'Maya';
  const last = LAST_NAMES[crypto.randomInt(0, LAST_NAMES.length)] ?? LAST_NAMES[index % LAST_NAMES.length] ?? 'Patel';
  return `${first} ${last}`;
}

/**
 * Idempotently creates shield tables and plants realistic decoy users + 1 decoy API key.
 * - Stores ONLY keyed HMAC-SHA256 hashes of decoy emails and the decoy API key.
 * - Safe to run multiple times: never creates duplicate decoys.
 * - Returns `rawApiKey` ONCE when newly created (null on re-runs).
 */
export async function initDecoys(options: InitDecoysOptions): Promise<InitDecoysResult> {
  const { store, hmacSecret } = options;
  const targetTable = options.targetTable ?? 'users';
  const wantedUsers = options.lite ? 0 : (options.userDecoyCount ?? TARGET_USER_DECOY_COUNT);
  const wantedKeys = options.apiKeyDecoyCount ?? TARGET_API_KEY_DECOY_COUNT;

  // Fail fast if secret is missing or too weak before writing anything.
  hmacSha256(hmacSecret, 'decoy-shield-self-check');

  await store.ensureSchema();

  const existingUsers = options.lite ? 0 : await store.countActiveDecoysByType('user_record');
  const existingKeys = await store.countActiveDecoysByType('api_key');

  const toCreateUsers = Math.max(0, wantedUsers - existingUsers);
  const toCreateKeys = Math.max(0, wantedKeys - existingKeys);

  let createdUserDecoys = 0;
  if (toCreateUsers > 0) {
    const stats = await store.getExistingUserStats(targetTable);
    const chosenIds = new Set<number>();
    const chosenEmails = new Set<string>();

    for (let i = 0; i < toCreateUsers; i++) {
      const assignedId = pickBlendedId(stats, chosenIds);
      const fullName = pickRealisticName(i);
      const email = pickBlendedEmail(stats, assignedId, fullName, chosenEmails);
      const createdAt = pickRandomTimestamp(stats);

      const recordId = await store.insertSyntheticUser(targetTable, {
        id: assignedId,
        email,
        fullName,
        role: 'member',
        passwordHash: hashRandomPassword(),
        createdAt,
      });

      const emailHash = hmacSha256(hmacSecret, normalizeEmail(email));
      await store.insertUserDecoy({
        targetTable,
        recordId,
        emailHash,
        label: `user-record-${existingUsers + i + 1}`,
      });
      createdUserDecoys += 1;
    }
  }

  let createdApiKeyDecoys = 0;
  let rawApiKey: string | null = null;
  let apiKeyPrefix: string | null = null;

  if (toCreateKeys > 0) {
    for (let i = 0; i < toCreateKeys; i++) {
      const generated = generateDecoyApiKey(options.apiKeyPrefix ?? '');
      const keyHash = hmacSha256(hmacSecret, generated.rawKey);
      await store.insertApiKeyDecoy({
        keyHash,
        keyPrefix: generated.keyPrefix,
        label: `api-key-${existingKeys + i + 1}`,
      });
      createdApiKeyDecoys += 1;
      if (rawApiKey === null) {
        rawApiKey = generated.rawKey;
        apiKeyPrefix = generated.keyPrefix;
      }
    }
  }

  return {
    createdUserDecoys,
    createdApiKeyDecoys,
    totalUserDecoys: existingUsers + createdUserDecoys,
    totalApiKeyDecoys: existingKeys + createdApiKeyDecoys,
    rawApiKey,
    apiKeyPrefix,
  };
}
