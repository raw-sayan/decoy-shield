import type { BlockScope, DecoyEventType } from '../types.js';

export interface AlertEmail {
  clientEventId: string;
  eventType: DecoyEventType;
  blockScope: BlockScope;
  routePattern: string;
  httpMethod: string;
  fieldNames: string[];
  fieldTypes: Record<string, string>;
  ipHash: string | null;
  occurredAt: string;
}

/**
 * Small swappable email interface.
 * Uses `ConsoleEmailSender` for now; tests use a fake sender; Phase 6 Rust service replaces this.
 */
export interface EmailSender {
  send(alert: AlertEmail): Promise<void>;
}
