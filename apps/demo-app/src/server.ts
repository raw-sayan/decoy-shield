import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ConsoleEmailSender,
  decoyShield,
  ResendEmailSender,
  SqliteShieldStore,
} from '@decoy-shield/sdk';
import dotenv from 'dotenv';
import { createApp } from './app.js';
import { buildSeedRows } from './seedData.js';
import { SqliteDemoStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '../../../..');
dotenv.config({ path: path.join(projectRoot, '.env') });

async function start(): Promise<void> {
  const port = Number(process.env.PORT ?? 3000);
  const configuredPath = process.env.SQLITE_DB_PATH ?? './data/decoy-shield.sqlite';
  const dbPath = path.isAbsolute(configuredPath)
    ? configuredPath
    : path.resolve(projectRoot, configuredPath);

  const store = new SqliteDemoStore(dbPath);
  const existing = await store.listUsers();
  if (existing.length === 0) {
    const rows = buildSeedRows(100);
    for (const row of rows) {
      await store.insertUser(row);
    }
    console.log(`Seeded ${rows.length} synthetic fake users into SQLite.`);
  }

  const hmacSecret = process.env.DECOY_SHIELD_HMAC_SECRET ?? '';
  const shieldStore = new SqliteShieldStore(store.db);

  // Decoy routes come ONLY from app config / env var (zero defaults in the SDK).
  const decoyRoutes = (process.env.DECOY_ROUTES ?? '')
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);

  const emailSender =
    process.env.RESEND_API_KEY && process.env.ALERT_EMAIL_FROM && process.env.ALERT_EMAIL_TO
      ? new ResendEmailSender({
          apiKey: process.env.RESEND_API_KEY,
          from: process.env.ALERT_EMAIL_FROM,
          to: process.env.ALERT_EMAIL_TO,
        })
      : new ConsoleEmailSender();

  const shieldMiddleware =
    hmacSecret.trim().length >= 16
      ? decoyShield({
          store: shieldStore,
          hmacSecret,
          decoyRoutes,
          emailSender,
        })
      : undefined;

  if (!shieldMiddleware) {
    console.warn(
      '[decoy-shield] WARNING: DECOY_SHIELD_HMAC_SECRET is not set (>=16 chars). Running demo app without shield middleware.'
    );
  }

  const app = createApp(store, { shieldMiddleware });
  const server = app.listen(port, () => {
    console.log(`Demo app listening on http://127.0.0.1:${port}`);
    console.log('Database mode: SQLite (file kept outside public routes and ignored by git).');
  });

  const shutdown = async () => {
    server.close();
    await shieldStore.close();
    await store.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

start().catch((err: unknown) => {
  console.error('Demo app failed to start:', err);
  process.exit(1);
});
