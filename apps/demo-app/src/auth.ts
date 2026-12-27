import type { NextFunction, Request, Response } from 'express';
import { hashToken } from './crypto.js';
import type { DemoStore } from './store.js';
import type { AuthContext, AuthSource } from './types.js';

export const SESSION_COOKIE_NAME = 'ds_session';

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

function readCookie(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) {
    return null;
  }
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const eqIndex = pair.indexOf('=');
    if (eqIndex === -1) {
      continue;
    }
    const key = pair.slice(0, eqIndex).trim();
    if (key === name) {
      return decodeURIComponent(pair.slice(eqIndex + 1).trim());
    }
  }
  return null;
}

function extractToken(req: Request): { token: string; source: AuthSource } | null {
  const authHeader = req.header('authorization');
  if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) {
      return { token, source: 'bearer' };
    }
  }
  const cookieToken = readCookie(req.header('cookie'), SESSION_COOKIE_NAME);
  if (cookieToken) {
    return { token: cookieToken, source: 'cookie' };
  }
  return null;
}

/**
 * Loads `req.auth` if the caller sent a valid Bearer token or session cookie.
 * Does not reject unauthenticated requests so public routes (like /api/auth/login) still run.
 */
export function attachAuth(store: DemoStore) {
  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      const extracted = extractToken(req);
      if (!extracted) {
        next();
        return;
      }
      const tokenHash = hashToken(extracted.token);
      const session = await store.getActiveSessionByTokenHash(tokenHash);
      if (session) {
        req.auth = {
          userId: session.userId,
          sessionId: session.id,
          authSource: extracted.source,
        };
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  next();
}
