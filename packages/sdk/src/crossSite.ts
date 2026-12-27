import type { Request } from 'express';

function parseHostname(urlOrOrigin: string | undefined): string | null {
  if (!urlOrOrigin) {
    return null;
  }
  try {
    return new URL(urlOrOrigin).host.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Checks whether an incoming browser request looks cross-site.
 * Used ONLY when auth came from a cookie, so a third-party CSRF site can only kill
 * that single cookie session and cannot lock out the victim's user account.
 */
export function isCrossSiteRequest(req: Request): boolean {
  const secFetchSite = req.header('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite) {
    return secFetchSite === 'cross-site';
  }

  const requestHost = req.header('host')?.trim().toLowerCase() ?? null;
  if (!requestHost) {
    return false;
  }

  const originHost = parseHostname(req.header('origin'));
  if (originHost !== null) {
    return originHost !== requestHost;
  }

  const refererHost = parseHostname(req.header('referer'));
  if (refererHost !== null) {
    return refererHost !== requestHost;
  }

  return false;
}
