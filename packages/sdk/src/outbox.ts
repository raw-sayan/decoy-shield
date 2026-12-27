import type { ShieldStore } from './store/interface.js';

export interface FlushOutboxOptions {
  store: ShieldStore;
  endpointUrl: string;
  apiKey?: string;
  batchSize?: number;
  retryAfterMs?: number;
}

export interface FlushOutboxResult {
  attempted: number;
  sent: number;
  failed: number;
}

/**
 * Delivers queued events from `shield_outbox` to an HTTP alert endpoint (mock server in Phase 4,
 * Rust cloud service in Phase 6). Retries safely using `client_event_id` in each payload.
 */
export async function flushPendingOutbox(options: FlushOutboxOptions): Promise<FlushOutboxResult> {
  const pending = await options.store.listPendingOutbox(options.batchSize ?? 25);
  let sent = 0;
  let failed = 0;

  for (const item of pending) {
    try {
      const headers: Record<string, string> = {
        'content-type': 'application/json',
      };
      if (options.apiKey) {
        headers['x-api-key'] = options.apiKey;
      }

      const res = await fetch(options.endpointUrl, {
        method: 'POST',
        headers,
        body: item.payload,
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }

      await options.store.markOutboxSent(item.id);
      sent += 1;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      await options.store.markOutboxFailed(item.id, message, options.retryAfterMs ?? 1000);
      failed += 1;
    }
  }

  return {
    attempted: pending.length,
    sent,
    failed,
  };
}
