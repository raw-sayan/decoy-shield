import type { Request } from 'express';
import {
  hmacSha256,
  normalizeEmail,
  normalizePath,
  normalizeRecordId,
  timingSafeEqualHex,
} from './hash.js';
import type { ShieldStore } from './store/interface.js';
import type { DecoyDetection, DecoyLookupPaths, DecoyRecord } from './types.js';

const DEFAULT_RECORD_ID_ROUTES = ['/api/users/:id'];
const DEFAULT_RECORD_EMAIL_ROUTES = ['/api/users/by-email'];
const DEFAULT_LOGIN_ROUTES = ['/api/auth/login'];
const DEFAULT_API_KEY_HEADERS = ['x-api-key'];

function matchRouteTemplate(template: string, actualPath: string): Record<string, string> | null {
  const normTemplate = normalizePath(template);
  const normActual = normalizePath(actualPath);
  const tParts = normTemplate.split('/');
  const aParts = normActual.split('/');
  if (tParts.length !== aParts.length) {
    return null;
  }

  const params: Record<string, string> = {};
  for (let i = 0; i < tParts.length; i++) {
    const t = tParts[i] ?? '';
    const a = aParts[i] ?? '';
    if (t.startsWith(':') && t.length > 1) {
      if (!a) return null;
      params[t.slice(1)] = a;
    } else if (t !== a) {
      return null;
    }
  }
  return params;
}

export function extractApiKeyCandidates(
  req: Request,
  headerNames: string[] = DEFAULT_API_KEY_HEADERS
): Array<{ headerName: string; value: string }> {
  const candidates: Array<{ headerName: string; value: string }> = [];

  for (const rawName of headerNames) {
    const name = rawName.toLowerCase();
    const val = req.header(name);
    if (val && val.trim()) {
      candidates.push({ headerName: name, value: val.trim() });
    }
  }

  const authHeader = req.header('authorization');
  if (authHeader) {
    const lower = authHeader.toLowerCase();
    if (lower.startsWith('bearer ') || lower.startsWith('apikey ')) {
      const token = authHeader.slice(7).trim();
      if (token) candidates.push({ headerName: 'authorization', value: token });
    }
  }

  return candidates;
}

export function getIpHash(req: Request, hmacSecret: string): string | null {
  const rawIp = req.ip ?? req.socket.remoteAddress ?? null;
  if (!rawIp) {
    return null;
  }
  return hmacSha256(hmacSecret, rawIp);
}

export interface DetectRequestOptions {
  store: ShieldStore;
  hmacSecret: string;
  /**
   * Developer-configured decoy routes ONLY. No defaults exist in the SDK.
   */
  decoyRoutes: string[];
  paths?: DecoyLookupPaths;
  targetTable?: string;
  cachedDecoys?: DecoyRecord[];
}

export interface DetectionMatch {
  detection: DecoyDetection;
  matchedKeyHash?: string;
}

/**
 * Internal match helper returning the matched key hash (never exposed on `DecoyDetection`).
 * All paths, IDs, and emails are canonicalized before comparison so alternate forms
 * (leading zeros, letter case, URL encoding, extra slashes, dot segments) cannot bypass detection.
 */
export async function matchDecoyRequest(
  req: Request,
  options: DetectRequestOptions
): Promise<DetectionMatch | null> {
  const { store, hmacSecret } = options;
  const targetTable = options.targetTable ?? 'users';
  // Use originalUrl (without query) so raw dot-segments and encoded chars are normalized by us,
  // matching both Express routing and common reverse proxy normalization.
  const rawUrlPath = (req.originalUrl ?? req.path).split('?')[0] ?? req.path;
  const actualPath = normalizePath(rawUrlPath);
  const occurredAt = new Date().toISOString();

  // Trigger 4: Developer-configured decoy routes (zero default routes in the SDK)
  for (const configuredRoute of options.decoyRoutes) {
    const normRoute = normalizePath(configuredRoute);
    if (matchRouteTemplate(normRoute, actualPath) !== null) {
      return {
        detection: {
          eventType: 'decoy_route',
          routePattern: normRoute,
          httpMethod: req.method.toUpperCase(),
          fieldNames: [],
          fieldTypes: {},
          ipHash: getIpHash(req, hmacSecret),
          occurredAt,
        },
      };
    }
  }

  const activeDecoys = options.cachedDecoys ?? (await store.listActiveDecoys());
  if (activeDecoys.length === 0) {
    return null;
  }

  // Trigger 3: Decoy API key carried in header
  const apiKeyHeaders = options.paths?.apiKeyHeaders ?? DEFAULT_API_KEY_HEADERS;
  const keyCandidates = extractApiKeyCandidates(req, apiKeyHeaders);
  if (keyCandidates.length > 0) {
    const keyHashes = activeDecoys
      .filter((d) => d.decoyType === 'api_key' && d.keyHash !== null)
      .map((d) => d.keyHash as string);

    if (keyHashes.length > 0) {
      for (const candidate of keyCandidates) {
        const candidateHash = hmacSha256(hmacSecret, candidate.value);
        if (keyHashes.some((stored) => timingSafeEqualHex(stored, candidateHash))) {
          return {
            matchedKeyHash: candidateHash,
            detection: {
              eventType: 'decoy_api_key',
              routePattern: actualPath,
              httpMethod: req.method.toUpperCase(),
              fieldNames: [candidate.headerName],
              fieldTypes: { [candidate.headerName]: 'string' },
              ipHash: getIpHash(req, hmacSecret),
              occurredAt,
            },
          };
        }
      }
    }
  }

  // Trigger 2: Login attempt with a decoy email
  const loginRoutes = options.paths?.loginRoutes ?? DEFAULT_LOGIN_ROUTES;
  const body = req.body as Record<string, unknown> | undefined;
  for (const loginTemplate of loginRoutes) {
    if (matchRouteTemplate(loginTemplate, actualPath) !== null) {
      const emailVal = body?.email;
      if (typeof emailVal === 'string' && emailVal.trim()) {
        const emailHash = hmacSha256(hmacSecret, normalizeEmail(emailVal));
        const match = activeDecoys.find(
          (d) =>
            d.decoyType === 'user_record' &&
            d.emailHash !== null &&
            timingSafeEqualHex(d.emailHash, emailHash)
        );
        if (match) {
          return {
            detection: {
              eventType: 'decoy_login',
              routePattern: normalizePath(loginTemplate),
              httpMethod: req.method.toUpperCase(),
              fieldNames: ['email'],
              fieldTypes: { email: 'string' },
              ipHash: getIpHash(req, hmacSecret),
              occurredAt,
            },
          };
        }
      }
      return null;
    }
  }

  // Trigger 1a: Direct record lookup by email (never on normal list/search routes)
  const emailLookupRoutes = options.paths?.recordEmailRoutes ?? DEFAULT_RECORD_EMAIL_ROUTES;
  for (const emailTemplate of emailLookupRoutes) {
    if (matchRouteTemplate(emailTemplate, actualPath) !== null) {
      const queryEmail = typeof req.query.email === 'string' ? req.query.email : undefined;
      const bodyEmail = typeof body?.email === 'string' ? body.email : undefined;
      const emailVal = queryEmail ?? bodyEmail;
      if (emailVal && emailVal.trim()) {
        const emailHash = hmacSha256(hmacSecret, normalizeEmail(emailVal));
        const match = activeDecoys.find(
          (d) =>
            d.decoyType === 'user_record' &&
            d.emailHash !== null &&
            timingSafeEqualHex(d.emailHash, emailHash)
        );
        if (match) {
          return {
            detection: {
              eventType: 'decoy_record_email',
              routePattern: normalizePath(emailTemplate),
              httpMethod: req.method.toUpperCase(),
              fieldNames: ['email'],
              fieldTypes: { email: 'string' },
              ipHash: getIpHash(req, hmacSecret),
              occurredAt,
            },
          };
        }
      }
      return null;
    }
  }

  // Trigger 1b: Direct record lookup by ID (canonicalizes leading zeros, spaces, `+`, encoding)
  const idLookupRoutes = options.paths?.recordIdRoutes ?? DEFAULT_RECORD_ID_ROUTES;
  for (const idTemplate of idLookupRoutes) {
    const params = matchRouteTemplate(idTemplate, actualPath);
    if (params !== null) {
      const idVal = params.id;
      if (idVal) {
        const normalizedId = normalizeRecordId(idVal);
        const match = activeDecoys.find(
          (d) =>
            d.decoyType === 'user_record' &&
            d.targetTable === targetTable &&
            d.recordId !== null &&
            normalizeRecordId(d.recordId) === normalizedId
        );
        if (match) {
          return {
            detection: {
              eventType: 'decoy_record_id',
              routePattern: normalizePath(idTemplate),
              httpMethod: req.method.toUpperCase(),
              fieldNames: ['id'],
              fieldTypes: { id: 'string' },
              ipHash: getIpHash(req, hmacSecret),
              occurredAt,
            },
          };
        }
      }
      return null;
    }
  }

  return null;
}

/**
 * Public detect helper returning only the privacy-safe `DecoyDetection` object.
 */
export async function detectDecoyRequest(
  req: Request,
  options: DetectRequestOptions
): Promise<DecoyDetection | null> {
  const matched = await matchDecoyRequest(req, options);
  return matched ? matched.detection : null;
}
