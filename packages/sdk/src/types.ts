import type { Request } from 'express';
import type { EmailSender } from './email/interface.js';

export type DecoyType = 'user_record' | 'api_key' | 'route';

export type DecoyEventType =
  | 'decoy_record_id'
  | 'decoy_record_email'
  | 'decoy_login'
  | 'decoy_api_key'
  | 'decoy_route';

/**
 * Scope recorded on shield_events and alert payloads.
 */
export type BlockScope = 'session+user' | 'session' | 'api_key+ip' | 'api_key' | 'ip' | 'none';

/**
 * Individual row scope inside shield_blocklist.
 */
export type BlockTargetScope = 'session' | 'user' | 'api_key' | 'ip';

export type AuthSource = 'bearer' | 'cookie';

export interface AuthContextLike {
  userId: string;
  sessionId: string;
  authSource: AuthSource;
}

export interface DecoyRecord {
  id: number;
  decoyType: DecoyType;
  targetTable: string | null;
  recordId: string | null;
  emailHash: string | null;
  keyHash: string | null;
  keyPrefix: string | null;
  routePattern: string | null;
  label: string;
  active: boolean;
  createdAt: string;
}

export interface BlockEntry {
  id: number;
  scope: BlockTargetScope;
  identifierHash: string;
  reason: string;
  triggerEventId: number | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface ShieldEventRecord {
  id: number;
  clientEventId: string;
  eventType: DecoyEventType;
  blockScope: BlockScope;
  targetHash: string;
  ipHash: string | null;
  fieldNames: string[];
  fieldTypes: Record<string, string>;
  routePattern: string;
  httpMethod: string;
  occurredAt: string;
}

export interface OutboxRecord {
  id: number;
  eventId: number;
  payload: string;
  status: 'pending' | 'sent' | 'failed';
  attempts: number;
  nextRetryAt: string;
  lastError: string | null;
  sentAt: string | null;
  createdAt: string;
}

/**
 * Privacy-safe detection payload emitted when one of the 4 triggers matches.
 * Contains NO raw passwords, tokens, API keys, customer records, emails, or raw IPs.
 */
export interface DecoyDetection {
  eventType: DecoyEventType;
  routePattern: string;
  httpMethod: string;
  fieldNames: string[];
  fieldTypes: Record<string, string>;
  ipHash: string | null;
  occurredAt: string;
}

export interface DecoyLookupPaths {
  recordIdRoutes?: string[];
  recordEmailRoutes?: string[];
  loginRoutes?: string[];
  apiKeyHeaders?: string[];
}

export interface RetentionConfig {
  /** Keep shield_events rows for at most this many days (default: 30). */
  eventRetentionDays?: number;
  /** Hard cap on shield_events rows kept, deleting oldest first (default: 10000). */
  maxEvents?: number;
  /** Keep expired/revoked shield_blocklist rows for at most this many days (default: 7). */
  expiredBlockRetentionDays?: number;
  /** Hard cap on expired/revoked shield_blocklist rows (default: 10000). Active blocks are NEVER deleted. */
  maxExpiredBlocks?: number;
  /** Keep shield_outbox rows for at most this many days (default: 14). */
  outboxRetentionDays?: number;
  /** Hard cap on shield_outbox rows (default: 10000). */
  maxOutbox?: number;
  /** How often the middleware runs retention cleanup (ms, default: 1 hour). */
  cleanupIntervalMs?: number;
}

export interface RetentionResult {
  deletedEvents: number;
  deletedExpiredBlocks: number;
  deletedOutbox: number;
}

export interface DecoyShieldConfig {
  /**
   * Storage implementation backing `shield_*` tables (SQLite today; Postgres/Supabase later).
   */
  store: import('./store/interface.js').ShieldStore;
  /**
   * Keyed HMAC secret loaded from `.env` (`DECOY_SHIELD_HMAC_SECRET`).
   */
  hmacSecret: string;
  /**
   * Developer-configured decoy route paths that no real user or link ever uses.
   * ZERO defaults exist in the SDK — if omitted or empty, no route triggers exist.
   */
  decoyRoutes?: string[];
  /**
   * `'enforce'` (default): blocks matching requests and later requests with HTTP 403.
   * `'detect'`: observe-only mode (used by Phase 2 tests).
   */
  mode?: 'enforce' | 'detect';
  /**
   * Default expiry for IP blocks (minutes). Defaults to 15 minutes.
   * Session, user, and API key blocks never expire automatically (manual unblock only).
   */
  ipBlockMinutes?: number;
  /**
   * How long active decoy records stay cached in memory (ms) to keep overhead tiny.
   * Defaults to 2000ms.
   */
  decoyCacheTtlMs?: number;
  /**
   * How long blocklist cache stays fresh before re-syncing from DB (ms).
   * Defaults to 1000ms.
   */
  blocklistSyncIntervalMs?: number;
  /**
   * Optional override for record lookup, login, and API key header locations.
   */
  paths?: DecoyLookupPaths;
  /**
   * Optional custom auth extractor. Defaults to reading `req.auth`.
   */
  extractAuth?: (req: Request) => AuthContextLike | null | undefined;
  /**
   * Swappable email sender. Defaults to `ConsoleEmailSender`.
   */
  emailSender?: EmailSender;
  /**
   * Called whenever a decoy trigger matches.
   */
  onDetect?: (detection: DecoyDetection) => void | Promise<void>;
  /**
   * Optional retention and row-count limits for events, expired blocks, and outbox.
   * Active (unexpired, unrevoked) blocks are NEVER deleted by retention cleanup.
   */
  retention?: RetentionConfig;
  /**
   * Optional logger for internal shield errors (shield fails open if storage errors).
   */
  onError?: (error: unknown) => void;
}
