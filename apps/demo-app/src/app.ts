import express, { type Request, type Response } from 'express';
import { attachAuth, requireAuth, SESSION_COOKIE_NAME } from './auth.js';
import { generateSessionToken, hashToken, verifyPassword } from './crypto.js';
import type { DemoStore } from './store.js';
import { toPublicUser } from './types.js';

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

export interface CreateAppOptions {
  /**
   * Optional middleware mounted after `express.json()` and `attachAuth` and before routes.
   * Used to attach `decoyShield(config)`.
   */
  shieldMiddleware?: express.RequestHandler;
}

export function createApp(store: DemoStore, options?: CreateAppOptions): express.Express {
  const app = express();
  app.use(express.json());
  app.use(attachAuth(store));
  if (options?.shieldMiddleware) {
    app.use(options.shieldMiddleware);
  }

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'decoy-shield-demo-app' });
  });

  app.post('/api/auth/login', async (req: Request, res: Response) => {
    const body = req.body as { email?: unknown; password?: unknown } | undefined;
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body?.password === 'string' ? body.password : '';

    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required' });
      return;
    }

    const user = await store.getUserByEmail(email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }

    const token = generateSessionToken();
    const tokenHash = hashToken(token);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await store.createSession({ userId: user.id, tokenHash, expiresAt });

    // Set HttpOnly SameSite=Lax cookie so the demo supports cookie-based sessions too.
    res.cookie(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: 'lax',
      expires: expiresAt,
      path: '/',
    });

    res.json({
      token,
      user: toPublicUser(user),
    });
  });

  app.post('/api/auth/logout', async (req: Request, res: Response) => {
    if (req.auth) {
      await store.revokeSessionById(req.auth.sessionId);
    }
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ status: 'logged_out' });
  });

  app.get('/api/auth/me', requireAuth, async (req: Request, res: Response) => {
    const auth = req.auth;
    if (!auth) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    const user = await store.getUserById(auth.userId);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    res.json({
      user: toPublicUser(user),
      authSource: auth.authSource,
    });
  });

  app.get('/api/users', async (req: Request, res: Response) => {
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const users = await store.listUsers(search);
    res.json({
      count: users.length,
      users: users.map(toPublicUser),
    });
  });

  app.get('/api/users/by-email', async (req: Request, res: Response) => {
    const email = typeof req.query.email === 'string' ? req.query.email.trim() : '';
    if (!email) {
      res.status(400).json({ error: 'Query parameter "email" is required' });
      return;
    }
    const user = await store.getUserByEmail(email);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    res.json({ user: toPublicUser(user) });
  });

  app.get('/api/users/:id', async (req: Request, res: Response) => {
    const id = req.params.id ?? '';
    const user = await store.getUserById(id);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    res.json({ user: toPublicUser(user) });
  });

  return app;
}
