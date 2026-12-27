export { BlocklistCache } from './blocklist.js';
export { isCrossSiteRequest } from './crossSite.js';
export { ConsoleEmailSender } from './email/console.js';
export { ResendEmailSender, type ResendEmailSenderOptions } from './email/resend.js';
export type { AlertEmail, EmailSender } from './email/interface.js';
export { decoyShield } from './middleware.js';
export { initDecoys, type InitDecoysOptions, type InitDecoysResult } from './init.js';
export {
  detectDecoyRequest,
  matchDecoyRequest,
  type DetectionMatch,
  type DetectRequestOptions,
} from './triggers.js';
export { flushPendingOutbox, type FlushOutboxOptions, type FlushOutboxResult } from './outbox.js';
export {
  generateDecoyApiKey,
  hmacSha256,
  normalizeEmail,
  normalizePath,
  normalizeRecordId,
  safeDecode,
  timingSafeEqualHex,
} from './hash.js';
export type {
  CreateApiKeyDecoyInput,
  CreateUserDecoyInput,
  ExistingUserStats,
  NewSyntheticUserRow,
  RecordBlockTargetInput,
  RecordEventAndBlocksInput,
  ShieldStore,
} from './store/interface.js';
export { SqliteShieldStore } from './store/sqlite.js';
export {
  PostgresShieldStore,
  POSTGRES_SHIELD_SCHEMA_SQL,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from './store/postgres.js';
export type {
  AuthContextLike,
  AuthSource,
  BlockEntry,
  BlockScope,
  BlockTargetScope,
  DecoyDetection,
  DecoyEventType,
  DecoyLookupPaths,
  DecoyRecord,
  DecoyShieldConfig,
  DecoyType,
  OutboxRecord,
  RetentionConfig,
  RetentionResult,
  ShieldEventRecord,
} from './types.js';
