import type {
  BlockEntry,
  BlockScope,
  BlockTargetScope,
  DecoyEventType,
  DecoyRecord,
  OutboxRecord,
  RetentionConfig,
  RetentionResult,
  ShieldEventRecord,
} from '../types.js';

export interface CreateUserDecoyInput {
  targetTable: string;
  recordId: string;
  emailHash: string;
  label: string;
}

export interface CreateApiKeyDecoyInput {
  keyHash: string;
  keyPrefix: string;
  label: string;
}

export interface ExistingUserStats {
  count: number;
  minId: number | null;
  maxId: number | null;
  minCreatedAtMs: number | null;
  maxCreatedAtMs: number | null;
  usedIds: Set<number>;
  usedEmails: Set<string>;
  sampleDomain: string | null;
  usesUserNumberPattern: boolean;
}

export interface NewSyntheticUserRow {
  id?: number;
  email: string;
  fullName: string;
  role: 'member';
  passwordHash: string;
  createdAt: string;
}

export interface RecordBlockTargetInput {
  scope: BlockTargetScope;
  identifierHash: string;
  reason: string;
  expiresAt: string | null;
}

export interface RecordEventAndBlocksInput {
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
  blocks: RecordBlockTargetInput[];
  outboxPayload: Record<string, unknown>;
}

/**
 * Storage contract for Decoy Shield.
 * Implemented with SQLite today; Postgres/Supabase can implement this same interface later.
 */
export interface ShieldStore {
  ensureSchema(): Promise<void>;
  listActiveDecoys(): Promise<DecoyRecord[]>;
  findActiveDecoyByRecordId(targetTable: string, recordId: string): Promise<DecoyRecord | null>;
  findActiveDecoyByEmailHash(emailHash: string): Promise<DecoyRecord | null>;
  findActiveDecoyByKeyHash(keyHash: string): Promise<DecoyRecord | null>;
  countActiveDecoysByType(type: 'user_record' | 'api_key' | 'route'): Promise<number>;
  insertUserDecoy(input: CreateUserDecoyInput): Promise<DecoyRecord>;
  insertApiKeyDecoy(input: CreateApiKeyDecoyInput): Promise<DecoyRecord>;
  getExistingUserStats(targetTable: string): Promise<ExistingUserStats>;
  insertSyntheticUser(targetTable: string, row: NewSyntheticUserRow): Promise<string>;

  // Phase 3: blocklist, events, and durable outbox
  listActiveBlocks(): Promise<BlockEntry[]>;
  recordEventAndBlocks(input: RecordEventAndBlocksInput): Promise<{
    eventId: number;
    outboxId: number;
    blocks: BlockEntry[];
  }>;
  listEvents(limit?: number): Promise<ShieldEventRecord[]>;
  revokeBlockById(blockId: number): Promise<BlockEntry | null>;
  revokeAllActiveBlocks(): Promise<number>;
  listPendingOutbox(limit?: number): Promise<OutboxRecord[]>;
  markOutboxSent(outboxId: number): Promise<void>;
  markOutboxFailed(outboxId: number, errorMessage: string, retryAfterMs: number): Promise<void>;
  pruneRetention(config?: RetentionConfig): Promise<RetentionResult>;

  close(): Promise<void>;
}
