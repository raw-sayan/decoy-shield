import type { BlockEntry, BlockTargetScope } from './types.js';

/**
 * In-memory blocklist cache.
 * - Checked on every request before any database call (microsecond latency).
 * - Keeps already-blocked sessions/users/keys/IPs blocked even if the DB fails later.
 * - Syncs from persistent storage so blocks survive app restarts and CLI `unblock`.
 */
export class BlocklistCache {
  /** Key: `${scope}:${identifierHash}` -> expiresAt timestamp ms (or null for permanent). */
  private entries = new Map<string, number | null>();

  private static makeKey(scope: BlockTargetScope, identifierHash: string): string {
    return `${scope}:${identifierHash}`;
  }

  add(scope: BlockTargetScope, identifierHash: string, expiresAt: string | null): void {
    const expiresMs = expiresAt === null ? null : Date.parse(expiresAt);
    this.entries.set(BlocklistCache.makeKey(scope, identifierHash), expiresMs);
  }

  replaceAll(blocks: BlockEntry[]): void {
    const next = new Map<string, number | null>();
    const nowMs = Date.now();
    for (const block of blocks) {
      const expiresMs = block.expiresAt === null ? null : Date.parse(block.expiresAt);
      if (expiresMs === null || expiresMs > nowMs) {
        next.set(BlocklistCache.makeKey(block.scope, block.identifierHash), expiresMs);
      }
    }
    this.entries = next;
  }

  isBlocked(scope: BlockTargetScope, identifierHash: string): boolean {
    const key = BlocklistCache.makeKey(scope, identifierHash);
    if (!this.entries.has(key)) {
      return false;
    }
    const expiresMs = this.entries.get(key) ?? null;
    if (expiresMs !== null && expiresMs <= Date.now()) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  size(): number {
    return this.entries.size;
  }
}
