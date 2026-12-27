import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { BlocklistCache } from './blocklist.js';
import { isCrossSiteRequest } from './crossSite.js';
import { ConsoleEmailSender } from './email/console.js';
import type { AlertEmail } from './email/interface.js';
import { hmacSha256 } from './hash.js';
import type { RecordBlockTargetInput } from './store/interface.js';
import { extractApiKeyCandidates, getIpHash, matchDecoyRequest } from './triggers.js';
import type {
  AuthContextLike,
  BlockScope,
  DecoyDetection,
  DecoyRecord,
  DecoyShieldConfig,
} from './types.js';

declare global {
  namespace Express {
    interface Request {
      decoyDetection?: DecoyDetection;
      auth?: AuthContextLike;
    }
  }
}

function defaultExtractAuth(req: Request): AuthContextLike | null {
  return req.auth ?? null;
}

/**
 * Express middleware for Decoy Shield v0.2.
 *
 * Blocking rules (in `'enforce'` mode, the default):
 * 1. Check active blocklist FIRST (session, user, API key, IP) -> return 403 immediately.
 * 2. On an authenticated decoy hit:
 *    - Cross-site cookie auth: block THAT SESSION ONLY (`block_scope = 'session'`), alert.
 *    - Same-site cookie or Bearer auth: block BOTH SESSION AND USER (`block_scope = 'session+user'`), alert.
 * 3. On an unauthenticated decoy hit:
 *    - If browser marks request cross-site (`Sec-Fetch-Site: cross-site` or mismatched Origin/Referer):
 *      - Decoy API key: still block the API KEY permanently (`block_scope = 'api_key'`), do NOT block IP, alert.
 *      - Other triggers: alert ONLY (`block_scope = 'none'`), do NOT block IP.
 *      (Note: non-browser attackers can spoof cross-site headers — documented limit.)
 *    - Otherwise:
 *      - Decoy API key: block API KEY (permanent) + IP (15 min) (`block_scope = 'api_key+ip'`), alert.
 *      - Decoy route, record, or login: block IP for 15 min (`block_scope = 'ip'`), alert.
 * 4. Warn loudly if `X-Forwarded-For` is present while Express `trust proxy` is disabled.
 * 5. Never waits for email or cloud calls. Fails open loudly on DB errors while keeping cached blocks.
 * 6. Zero default decoy route paths exist in the SDK — only `config.decoyRoutes` are matched.
 */
export function decoyShield(config: DecoyShieldConfig) {
  if (typeof config.hmacSecret !== 'string' || config.hmacSecret.trim().length < 16) {
    throw new Error(
      'Decoy Shield cannot start: hmacSecret (DECOY_SHIELD_HMAC_SECRET) is missing or too short ' +
        '(minimum 16 characters). Load your .env file (e.g. `node --env-file=.env app.js` or `import "dotenv/config"`) ' +
        'before calling decoyShield().'
    );
  }

  const mode = config.mode ?? 'enforce';
  const decoyRoutes = config.decoyRoutes ?? [];
  const ipBlockMs = (config.ipBlockMinutes ?? 15) * 60 * 1000;
  const decoyCacheTtlMs = config.decoyCacheTtlMs ?? 2000;
  const blocklistSyncIntervalMs = config.blocklistSyncIntervalMs ?? 1000;
  const emailSender = config.emailSender ?? new ConsoleEmailSender();
  const extractAuth = config.extractAuth ?? defaultExtractAuth;
  const onError =
    config.onError ??
    ((err: unknown) => {
      console.error('[decoy-shield] ERROR (failing open):', err);
    });

  const blocklistCache = new BlocklistCache();
  let lastBlocklistSyncMs = 0;
  let cachedDecoys: DecoyRecord[] | null = null;
  let lastDecoySyncMs = 0;
  let warnedTrustProxy = false;
  let lastRetentionCleanupMs = Date.now();
  const retentionIntervalMs = config.retention?.cleanupIntervalMs ?? 60 * 60 * 1000;

  async function syncCachesIfNeeded(): Promise<void> {
    const now = Date.now();
    if (now - lastBlocklistSyncMs >= blocklistSyncIntervalMs) {
      const activeBlocks = await config.store.listActiveBlocks();
      blocklistCache.replaceAll(activeBlocks);
      lastBlocklistSyncMs = now;
    }
    if (cachedDecoys === null || now - lastDecoySyncMs >= decoyCacheTtlMs) {
      cachedDecoys = await config.store.listActiveDecoys();
      lastDecoySyncMs = now;
    }
    if (retentionIntervalMs > 0 && now - lastRetentionCleanupMs >= retentionIntervalMs) {
      lastRetentionCleanupMs = now;
      await config.store.pruneRetention(config.retention);
    }
  }

  /**
   * Returns `true` if `X-Forwarded-For` arrived while Express `trust proxy` is disabled.
   * Logs a loud warning once so operators know not to trust `req.ip` for blocking.
   */
  function hasUnsafeProxyIp(req: Request): boolean {
    const xff = req.header('x-forwarded-for');
    if (!xff) {
      return false;
    }
    const trustProxySetting: unknown = req.app?.get('trust proxy');
    if (trustProxySetting) {
      return false;
    }
    if (!warnedTrustProxy) {
      warnedTrustProxy = true;
      onError(
        new Error(
          '[decoy-shield] WARNING: Received X-Forwarded-For header while Express "trust proxy" is disabled. ' +
            'Skipping IP blocking to avoid blocking all users behind the reverse proxy. ' +
            'Session, user, and decoy API key blocking remain active. ' +
            'Configure app.set("trust proxy", <hop-count>) for your proxy setup.'
        )
      );
    }
    return true;
  }

  function isRequestBlockedInCache(
    auth: AuthContextLike | null,
    ipHash: string | null,
    req: Request
  ): boolean {
    if (auth) {
      const sessionHash = hmacSha256(config.hmacSecret, auth.sessionId);
      if (blocklistCache.isBlocked('session', sessionHash)) {
        return true;
      }
      const userHash = hmacSha256(config.hmacSecret, auth.userId);
      if (blocklistCache.isBlocked('user', userHash)) {
        return true;
      }
    }

    if (ipHash && blocklistCache.isBlocked('ip', ipHash)) {
      return true;
    }

    const candidates = extractApiKeyCandidates(req, config.paths?.apiKeyHeaders);
    for (const candidate of candidates) {
      const keyHash = hmacSha256(config.hmacSecret, candidate.value);
      if (blocklistCache.isBlocked('api_key', keyHash)) {
        return true;
      }
    }

    return false;
  }

  function buildBlockPlan(
    req: Request,
    auth: AuthContextLike | null,
    detection: DecoyDetection,
    matchedKeyHash: string | undefined,
    unsafeProxyIp: boolean
  ): {
    blockScope: BlockScope;
    targetHash: string;
    blocks: RecordBlockTargetInput[];
    rejectThisRequest: boolean;
  } {
    const ipExpiresAt = new Date(Date.now() + ipBlockMs).toISOString();
    const crossSite = isCrossSiteRequest(req);

    if (auth) {
      const sessionHash = hmacSha256(config.hmacSecret, auth.sessionId);
      if (auth.authSource === 'cookie' && crossSite) {
        return {
          blockScope: 'session',
          targetHash: sessionHash,
          blocks: [
            {
              scope: 'session',
              identifierHash: sessionHash,
              reason: detection.eventType,
              expiresAt: null,
            },
          ],
          rejectThisRequest: true,
        };
      }

      const userHash = hmacSha256(config.hmacSecret, auth.userId);
      return {
        blockScope: 'session+user',
        targetHash: userHash,
        blocks: [
          {
            scope: 'session',
            identifierHash: sessionHash,
            reason: detection.eventType,
            expiresAt: null,
          },
          {
            scope: 'user',
            identifierHash: userHash,
            reason: detection.eventType,
            expiresAt: null,
          },
        ],
        rejectThisRequest: true,
      };
    }

    // Do NOT block by IP when:
    // - browser marked an unauthenticated request cross-site, OR
    // - X-Forwarded-For arrived while Express `trust proxy` is disabled.
    // Still block a decoy API key permanently in both cases.
    if (crossSite || unsafeProxyIp) {
      if (detection.eventType === 'decoy_api_key' && matchedKeyHash) {
        return {
          blockScope: 'api_key',
          targetHash: matchedKeyHash,
          blocks: [
            {
              scope: 'api_key',
              identifierHash: matchedKeyHash,
              reason: detection.eventType,
              expiresAt: null,
            },
          ],
          rejectThisRequest: true,
        };
      }

      const targetHash = detection.ipHash ?? hmacSha256(config.hmacSecret, 'unknown-ip');
      return {
        blockScope: 'none',
        targetHash,
        blocks: [],
        rejectThisRequest: false,
      };
    }

    if (detection.eventType === 'decoy_api_key' && matchedKeyHash) {
      const blocks: RecordBlockTargetInput[] = [
        {
          scope: 'api_key',
          identifierHash: matchedKeyHash,
          reason: detection.eventType,
          expiresAt: null,
        },
      ];
      if (detection.ipHash) {
        blocks.push({
          scope: 'ip',
          identifierHash: detection.ipHash,
          reason: detection.eventType,
          expiresAt: ipExpiresAt,
        });
      }
      return {
        blockScope: 'api_key+ip',
        targetHash: matchedKeyHash,
        blocks,
        rejectThisRequest: true,
      };
    }

    const ipHash = detection.ipHash ?? hmacSha256(config.hmacSecret, 'unknown-ip');
    return {
      blockScope: 'ip',
      targetHash: ipHash,
      blocks: [
        {
          scope: 'ip',
          identifierHash: ipHash,
          reason: detection.eventType,
          expiresAt: ipExpiresAt,
        },
      ],
      rejectThisRequest: true,
    };
  }

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const unsafeProxyIp = hasUnsafeProxyIp(req);

    const auth = extractAuth(req) ?? null;
    let ipHash: string | null = null;

    try {
      ipHash = getIpHash(req, config.hmacSecret);
    } catch (err) {
      onError(err);
      next();
      return;
    }

    // 1. Refresh caches from persistent storage when due (so CLI `unblock` and
    //    blocks created after restart take effect). If the DB errors, log loudly
    //    and keep the existing in-memory blocklist cache intact.
    try {
      await syncCachesIfNeeded();
    } catch (err) {
      onError(err);
    }

    // 2. Check active blocklist (uses cache, so already-blocked targets stay 403 even if DB failed!)
    if (mode === 'enforce' && isRequestBlockedInCache(auth, ipHash, req)) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }

    // 3. Check all 4 decoy triggers
    let matched;
    try {
      matched = await matchDecoyRequest(req, {
        store: config.store,
        hmacSecret: config.hmacSecret,
        decoyRoutes,
        paths: config.paths,
        cachedDecoys: cachedDecoys ?? undefined,
      });
    } catch (err) {
      onError(err);
      next();
      return;
    }

    if (!matched) {
      next();
      return;
    }

    const { detection, matchedKeyHash } = matched;
    req.decoyDetection = detection;

    if (config.onDetect) {
      try {
        await config.onDetect(detection);
      } catch (err) {
        onError(err);
      }
    }

    if (mode === 'detect') {
      next();
      return;
    }

    // 4. Enforce block immediately in memory first (never waits on DB or email!)
    const plan = buildBlockPlan(req, auth, detection, matchedKeyHash, unsafeProxyIp);
    for (const b of plan.blocks) {
      blocklistCache.add(b.scope, b.identifierHash, b.expiresAt);
    }

    const clientEventId = crypto.randomUUID();
    const alertPayload: AlertEmail = {
      clientEventId,
      eventType: detection.eventType,
      blockScope: plan.blockScope,
      routePattern: detection.routePattern,
      httpMethod: detection.httpMethod,
      fieldNames: detection.fieldNames,
      fieldTypes: detection.fieldTypes,
      ipHash: detection.ipHash,
      occurredAt: detection.occurredAt,
    };

    // Persist event, blocklist rows, and outbox row (fails open on DB error, keeps cache block!)
    let outboxId: number | null = null;
    try {
      const saved = await config.store.recordEventAndBlocks({
        clientEventId,
        eventType: detection.eventType,
        blockScope: plan.blockScope,
        targetHash: plan.targetHash,
        ipHash: detection.ipHash,
        fieldNames: detection.fieldNames,
        fieldTypes: detection.fieldTypes,
        routePattern: detection.routePattern,
        httpMethod: detection.httpMethod,
        occurredAt: detection.occurredAt,
        blocks: plan.blocks,
        outboxPayload: alertPayload as unknown as Record<string, unknown>,
      });
      outboxId = saved.outboxId;
    } catch (err) {
      onError(err);
    }

    // Send alert asynchronously — blocking NEVER waits for email or fails if email is down!
    Promise.resolve()
      .then(() => emailSender.send(alertPayload))
      .then(async () => {
        if (outboxId !== null) {
          await config.store.markOutboxSent(outboxId);
        }
      })
      .catch(async (err: unknown) => {
        onError(err);
        if (outboxId !== null) {
          try {
            const message = err instanceof Error ? err.message : String(err);
            await config.store.markOutboxFailed(outboxId, message, 30_000);
          } catch (dbErr) {
            onError(dbErr);
          }
        }
      });

    if (plan.rejectThisRequest) {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }

    next();
  };
}
