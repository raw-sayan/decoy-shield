# @decoy-shield/sdk

A small defensive security package for **Node.js (22.5+)** and **Express**. It plants decoy traps (decoy routes, a decoy API key, and optionally decoy user records). When an attacker touches one, it blocks them automatically and prints a privacy-safe alert.

> **One layer of defense:** Decoy Shield does **not** make an app "secure" or "unhackable". It only sees requests that pass through your Express backend.
> **Current status:** Uses local **SQLite** (`node:sqlite`). Emails currently **only print to the console**. Postgres/Supabase and the Rust cloud service are not built yet.

---

## Setup 1: Lite Mode (Recommended First — No `users` Table Needed)

Lite mode gives you **decoy routes** and **1 decoy API key** without touching your existing `users` table.

### 1. Install
```bash
npm install express @decoy-shield/sdk
```

### 2. Create `.env` (never commit it)
```bash
node -e "console.log('DECOY_SHIELD_HMAC_SECRET=' + require('crypto').randomBytes(32).toString('hex'))" > .env
```

### 3. Initialize tables and create 1 decoy API key
```bash
npx decoy-shield init --lite --key-prefix myapp_live_
```
Copy the decoy API key printed **once** (only its keyed HMAC hash is stored in `./data/decoy-shield.sqlite`). Running this command again will not create duplicates.

### 4. Add middleware to Express (`app.js`)
```js
import express from 'express';
import { decoyShield, SqliteShieldStore } from '@decoy-shield/sdk';

const app = express();
app.use(express.json());

// Only enable trust proxy if your app actually runs behind a reverse proxy.
// Example behind 1 proxy (Nginx, Caddy, Cloudflare, Render, Railway):
// app.set('trust proxy', 1);
// Leave it false when running directly on localhost or without a proxy —
// enabling it without a proxy lets attackers spoof X-Forwarded-For.

const shieldStore = new SqliteShieldStore('./data/decoy-shield.sqlite');
await shieldStore.ensureSchema(); // safe to call on startup

app.use(
  decoyShield({
    store: shieldStore,
    hmacSecret: process.env.DECOY_SHIELD_HMAC_SECRET, // throws loudly at startup if missing/short
    decoyRoutes: ['/api/internal/export-users'], // SDK has NO default decoy routes
  })
);

app.get('/api/hello', (_req, res) => res.json({ ok: true }));
app.listen(3000, () => console.log('Listening on http://127.0.0.1:3000'));
```

### 5. Start your app with `.env` loaded
```bash
node --env-file=.env app.js
```
*(Or install `dotenv` and put `import 'dotenv/config';` on line 1 of `app.js`.)*

---

## Setup 2: Full Mode (Adds 3 Decoy Users)

Full mode expects an existing SQLite `users` table in the same database (`./data/decoy-shield.sqlite` or `SQLITE_DB_PATH`) with these columns:
- `id` (integer primary key)
- `email` (text, unique)
- `full_name` (text)
- `role` (text, must allow `'member'`)
- `password_hash` (text)
- `created_at` (ISO-8601 text timestamp)

If the table or any column is missing, `init` stops with an explicit error listing what is missing.

```bash
npx decoy-shield init --key-prefix myapp_live_
```

**Exclude decoys from your own list and search queries** so honest users never see or click a decoy:
```sql
SELECT u.id, u.email, u.full_name, u.role, u.created_at
FROM users u
WHERE NOT EXISTS (
  SELECT 1 FROM shield_decoys d
  WHERE d.active = 1
    AND d.decoy_type = 'user_record'
    AND d.target_table = 'users'
    AND d.record_id = CAST(u.id AS TEXT)
)
ORDER BY u.id ASC;
```

---

## CLI Commands

```bash
npx decoy-shield init --lite [--key-prefix <prefix>]          # Lite mode: tables + 1 decoy key
npx decoy-shield init [--key-prefix <prefix>] [--table users] # Full mode: tables + 3 decoy users + 1 key
npx decoy-shield events [--limit 25]                          # List recent privacy-safe events
npx decoy-shield unblock <block-id | all>                     # Remove active block(s)
npx decoy-shield prune                                        # Clean old events, expired blocks, and outbox
```
`prune` **never** deletes active (unrevoked, unexpired) blocks.

---

## Known Limits
- **Requests bypassing Express are not protected** (e.g., direct database or direct-to-Supabase client calls).
- **Emails currently only print to the console.** The Rust cloud service is not built yet.
- **No Postgres/Supabase adapter yet** (SQLite only via `node:sqlite`).
- **Keep `data/` and `*.sqlite*` in `.gitignore` and never serve the database file over HTTP.**
- **Attackers can spoof `X-Forwarded-For` (if `trust proxy` is misconfigured) or `Sec-Fetch-Site: cross-site`** to skip 15-minute IP blocks on unauthenticated traps. Alerts still fire, and session, user, and decoy API key blocking remain active.
- **When `X-Forwarded-For` arrives while `trust proxy` is disabled**, IP blocking is skipped with a loud warning to avoid blocking everyone behind a proxy.
- **Rotating-IP decoy floods** grow the database (~5 KB per unique IP measured). Pair with proxy rate limiting and configure `retention` limits.
- **No-gap sequential user IDs** in Full mode append decoys after `max(id)` instead of renumbering real users.
