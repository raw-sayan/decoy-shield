import type { AlertEmail, EmailSender } from './interface.js';

/**
 * Default email sender used until the Rust cloud service (Phase 6) is wired in.
 * Prints a readable, privacy-safe alert to the server console (no passwords, tokens, or PII).
 */
export class ConsoleEmailSender implements EmailSender {
  async send(alert: AlertEmail): Promise<void> {
    const fields = alert.fieldNames.length > 0 ? alert.fieldNames.join(', ') : '(none)';
    console.warn(
      [
        '[decoy-shield] ALERT',
        `  event_type:    ${alert.eventType}`,
        `  block_scope:   ${alert.blockScope}`,
        `  route_pattern: ${alert.httpMethod} ${alert.routePattern}`,
        `  fields:        ${fields}`,
        `  ip_hash:       ${alert.ipHash ?? 'unknown'}`,
        `  occurred_at:   ${alert.occurredAt}`,
        `  event_id:      ${alert.clientEventId}`,
      ].join('\n')
    );
  }
}
