import crypto from 'node:crypto';
import path from 'node:path';

/**
 * Normalizes an email before hashing so case, spaces, or URL-encoding cannot bypass detection.
 */
export function normalizeEmail(email: string): string {
  return safeDecode(email).trim().toLowerCase();
}

/**
 * Safely decodes a percent-encoded string without throwing on malformed sequences.
 */
export function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Normalizes a numeric record ID so leading zeros (`018`), spaces, or `+18` match `18`.
 * Leaves non-numeric IDs (such as UUIDs) trimmed and lowercased.
 */
export function normalizeRecordId(rawId: string): string {
  const decoded = safeDecode(rawId).trim();
  if (/^\+?\d+$/.test(decoded)) {
    const stripped = decoded.replace(/^\+/, '').replace(/^0+/, '');
    return stripped === '' ? '0' : stripped;
  }
  return decoded.toLowerCase();
}

/**
 * Computes a keyed HMAC-SHA256 hex digest.
 * Used for decoy emails, decoy API keys, and client IPs so raw values are never stored or logged.
 */
export function hmacSha256(secret: string, value: string): string {
  if (!secret || secret.trim().length < 16) {
    throw new Error('DECOY_SHIELD_HMAC_SECRET must be set and at least 16 characters long.');
  }
  return crypto.createHmac('sha256', secret).update(value, 'utf8').digest('hex');
}

/**
 * Compares two hex digests in constant time to avoid timing leaks.
 */
export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length || bufA.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates a realistic decoy API key and its non-secret prefix.
 * No fixed `ds_` prefix is used — pass `apiKeyPrefix` to match your app's own key style.
 * The raw key is printed once at init time and only its HMAC hash is saved to the DB.
 */
export function generateDecoyApiKey(apiKeyPrefix = ''): { rawKey: string; keyPrefix: string } {
  const prefix = apiKeyPrefix.trim();
  const token = crypto.randomBytes(24).toString('base64url');
  const rawKey = `${prefix}${token}`;
  const displayPrefix = prefix ? `${prefix}${token.slice(0, 4)}` : token.slice(0, 8);
  return {
    rawKey,
    keyPrefix: displayPrefix,
  };
}

/**
 * Canonicalizes a request or template path so alternate forms cannot bypass triggers:
 * - strips query string and fragment
 * - decodes percent-encoded segments safely (no crash on bad `%` escapes)
 * - collapses duplicate slashes (`//` -> `/`)
 * - resolves `.` and `..` dot segments
 * - strips trailing slash(es)
 * - lowercases to match Express's default case-insensitive routing
 */
export function normalizePath(rawPath: string): string {
  const withoutFragment = rawPath.split('#')[0] ?? rawPath;
  const withoutQuery = withoutFragment.split('?')[0] ?? withoutFragment;
  const rawSegments = withoutQuery.split('/').map((seg) => safeDecode(seg));
  const joined = `/${rawSegments.join('/')}`;
  const collapsed = path.posix.normalize(joined).replace(/\/+/g, '/');
  const trimmed = collapsed.length > 1 ? collapsed.replace(/\/+$/, '') : collapsed;
  return (trimmed || '/').toLowerCase();
}
