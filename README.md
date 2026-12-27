# Decoy Shield v0.2

Decoy Shield is a small defensive security package for a **Node.js (22.5+) + Express** backend. It plants realistic traps ("decoys" / honeytokens): developer-configured decoy routes, a decoy API key, and (in Full mode) decoy user records. When someone triggers one, your backend blocks them automatically and records a privacy-safe alert.

> **Honest framing:** Decoy Shield v0.2 is **one layer of security** (an early-warning tripwire and blocker). It does **not** make an app "secure" or "unhackable". Pair it with normal security basics (authentication, authorization, input validation, rate limiting, and backups).

> **Current status:**
> - **Email alerts:** Defaults to `ConsoleEmailSender`. Real **Resend** email alerts are built in (`ResendEmailSender`) — just add `RESEND_API_KEY`, `ALERT_EMAIL_FROM`, and `ALERT_EMAIL_TO` to `.env`.
> - **Database:** Uses **SQLite** locally (`node:sqlite`) by default. A **`PostgresShieldStore`** adapter + RLS migration (`db/migrations/postgres/002_decoy_shield.sql`) are included (unit-tested with a fake pool; not yet run against a live Postgres/Supabase server here).
> - **Rust cloud service (Phase 6):** Scaffolded and written in `services/cloud-service/` (`#![forbid(unsafe_code)]`, Axum + Tokio + SQLx). **Not compiled or tested locally yet** because Rust and C++ Build Tools are not installed on this machine.

---

## Path A: Lite Mode (Fastest — No `users` Table Needed)

Use this in any Express app when you want **decoy routes** and **1 decoy API key** without changing your `users` table.

### 1. Install
```powershell
npm install express @decoy-shield/sdk
```

### 2. Create `.env` (never commit it)
```powershell
node -e "console.log('DECOY_SHIELD_HMAC_SECRET=' + require('crypto').randomBytes(32).toString('hex'))" | Out-File -Encoding ascii .env
```

### 3. Create shield tables and 1 decoy API key
```powershell
npx decoy-shield init --lite --key-prefix myapp_live_
```
- Creates `./data/decoy-shield.sqlite` (override with `SQLITE_DB_PATH`).
- Prints the raw decoy API key **once**. Only its keyed HMAC-SHA256 hash is saved.
- Safe to run twice — it will **not** create duplicates.

### 4. Add the middleware to Express (`app.js`)
```js
import express from 'express';
import { decoyShield, SqliteShieldStore } from '@decoy-shield/sdk';

const app = express();
app.use(express.json());

// trust proxy MUST match your real deployment setup:
// - Behind 1 reverse proxy (Nginx, Caddy, Cloudflare, Render, Railway): app.set('trust proxy', 1);
// - Directly exposed / local testing with no proxy: leave it disabled (false).
//   Turning it on without a proxy lets attackers spoof X-Forwarded-For.

const shieldStore = new SqliteShieldStore('./data/decoy-shield.sqlite');
await shieldStore.ensureSchema(); // creates shield_* tables if not created yet

app.use(
  decoyShield({
    store: shieldStore,
    // Throws a clear error at startup if missing or shorter than 16 characters.
    hmacSecret: process.env.DECOY_SHIELD_HMAC_SECRET,
    // The SDK ships with NO default decoy route paths.
    decoyRoutes: ['/api/internal/export-users'],
    ipBlockMinutes: 15,
    retention: {
      eventRetentionDays: 30,
      maxEvents: 10_000,
      expiredBlockRetentionDays: 7,
      maxExpiredBlocks: 10_000,
      outboxRetentionDays: 14,
      maxOutbox: 10_000,
    },
  })
);

app.get('/api/hello', (_req, res) => res.json({ ok: true }));
app.listen(3000, () => console.log('Listening on http://127.0.0.1:3000'));
```

### 5. Start your app with `.env` loaded
```powershell
node --env-file=.env app.js
```
*(Or install `dotenv` and add `import 'dotenv/config';` at the top of `app.js`.)*

---

## Path B: Full Mode (Adds 3 Decoy User Records)

Full mode requires an existing SQLite `users` table in the same database with these columns:
- `id` (integer primary key)
- `email` (text, unique)
- `full_name` (text)
- `role` (text, allowing `'member'`)
- `password_hash` (text)
- `created_at` (ISO-8601 text timestamp)

If the table or any column is missing, `init` stops with a clear error listing what is missing (and reminds you about `--lite` mode).

```powershell
npx decoy-shield init --key-prefix myapp_live_
```

**Important — exclude decoys from your own list and search queries** so honest users never see or click a decoy:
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

## Running the Demo App in This Repo

```powershell
npm install
Copy-Item .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
# Paste that value after DECOY_SHIELD_HMAC_SECRET= in .env
# Optional: set DECOY_ROUTES=/api/internal/export-users in .env

npm run db:migrate
npm run seed:demo
npm run shield:init -- --key-prefix myapp_live_
npm run dev:demo
```
Run all automated tests:
```powershell
npm test
```

---

## CLI Commands (Standalone)

```powershell
npx decoy-shield init --lite [--key-prefix <prefix>]           # Lite mode: tables + 1 decoy key
npx decoy-shield init [--key-prefix <prefix>] [--table users]  # Full mode: tables + 3 decoy users + 1 key
npx decoy-shield events [--limit 25]                           # List recent privacy-safe events
npx decoy-shield unblock <block-id | all>                      # Remove active block(s)
npx decoy-shield prune                                         # Clean old events, expired blocks, and outbox
```
`prune` **never** deletes active (unrevoked, unexpired) blocks.

---

## Blocking Rules

| Situation | What gets blocked | Duration |
|---|---|---|
| Authenticated same-site cookie or Bearer token hits a decoy | **Session + user** (`block_scope = 'session+user'`) | Until manually unblocked |
| Cross-site cookie-authenticated hit (CSRF safety) | **That session only**, not the user (`block_scope = 'session'`) | Until manually unblocked |
| Unauthenticated decoy API key hit | **API key** + caller **IP** (`block_scope = 'api_key+ip'`) | Key: manual unblock · IP: 15 min |
| Unauthenticated decoy route, record, or login hit | Caller **IP** (`block_scope = 'ip'`) | 15 min |
| Unauthenticated cross-site hit (browser header) | **Alert only** (`block_scope = 'none'`) · Decoy API key still blocked permanently (`api_key`) | No IP block |
| `X-Forwarded-For` arrives while `trust proxy` is disabled | **No IP block** + loud warning · Session, user, and decoy API key still blocked | Key/session/user: manual unblock |

---

## Setting Up `trust proxy` (Must Match Your Real Setup)

- **Behind a reverse proxy** (Nginx, Caddy, Cloudflare, AWS ALB, Render, Railway): set `app.set('trust proxy', 1)` (or the real number of proxy hops). Otherwise Express sees the proxy's own IP for everyone.
- **No reverse proxy** (direct exposure or local testing): leave `trust proxy` disabled (`false`). If you enable `trust proxy` without a real proxy, any attacker can send a fake `X-Forwarded-For` header.
- **Safety fallback:** If `X-Forwarded-For` arrives while `trust proxy` is disabled, Decoy Shield logs a loud warning and **skips IP blocking** so innocent users behind a proxy aren't locked out. Session, user, and decoy API key blocking remain active.

---

## Known Limits (Please Read)

1. **Requests that bypass Express are NOT protected.**
   If anything talks directly to your database (for example, a frontend talking directly to Supabase REST/Auth/GraphQL in a future Supabase setup), the Express middleware never sees it.
2. **Emails only print to the console right now.**
   The swappable `EmailSender` interface currently uses `ConsoleEmailSender`. Real email delivery and cloud alerts belong to the **Rust cloud service (Phase 6)**, which is **not built yet**.
3. **No Postgres/Supabase adapter yet.**
   Only SQLite (`node:sqlite`, Node.js 22.5+) is implemented today behind the `ShieldStore` interface.
4. **Keep the SQLite file private.**
   Always ignore `data/`, `*.sqlite*`, `*.db`, and `.env` in git, and never serve them over HTTP.
5. **Attackers can fake `X-Forwarded-For` (when `trust proxy` is off) or `Sec-Fetch-Site: cross-site`.**
   A script/curl attacker talking directly to Express can spoof either header to skip the 15-minute IP block on unauthenticated traps. Alerts still fire, and session, user, and decoy API key blocking still apply.
6. **Rotating-IP decoy floods grow the database.**
   A single blocked IP flooding 10,000 hits added only 1 event (~40 KB). However, 1,000 hits from **1,000 distinct IPs** added 1,000 events, blocks, and outbox rows (~4.8 MB, ~5 KB per IP). Always pair Decoy Shield with rate limiting at your proxy/CDN and configure `retention` limits.
7. **No-gap sequential user IDs (Full mode).**
   If your existing `users` table has contiguous integer IDs (`1..100`) with no gaps, `init` refuses to renumber real users and appends decoy IDs after `max(id)` (`101, 102, 103`). Creation times, emails, names, and fields still blend.
8. **Edge cases in URL/email normalization.**
   Leading zeros, `+` prefixes, letter case, percent-encoded segments, double slashes, trailing slashes, and dot segments (`.`, `..`) are normalized. Remaining limits: double URL encoding (`%2531%2538`) if an upstream proxy decodes twice differently from Express, email plus-aliasing (`user+tag@demo.example`), and malformed `%` escapes (Express itself rejects with `400`).
9. **Other standard limits.**
   - Blocking slows down one session/account/IP; attackers with multiple stolen accounts or VPNs can retry.
   - Multi-instance Node deployments may have brief cache lag until each process refreshes from the shared database.
   - If the shield database errors, the app fails open loudly so honest users keep working; already-cached blocks stay enforced, while brand-new triggers only live in RAM until the DB recovers.

---

## Project Layout

- `packages/sdk/` — Open-source TypeScript SDK & CLI (`@decoy-shield/sdk`)
- `apps/demo-app/` — Express demo app with 100 synthetic `@demo.example` users (no real personal data)
- `db/migrations/` — SQLite schema migrations (`001_demo_app.sql`, `002_decoy_shield.sql`)
- `data/` — Local SQLite file location (git-ignored, never served over HTTP)
- `services/cloud-service/` — *(Planned for Phase 6 — not built yet)* Private Rust service (Axum, Tokio, SQLx)
