# Decoy Shield v0.2: An Open-Source Tripwire for Express Apps

**Author:** Sayan Biswas · **Date:** December 2026 · **License:** MIT · **Status:** Early prototype (**not security audited**)

## 1. Summary

Decoy Shield is an open-source tripwire for Node.js and Express backends. It plants fake routes, a fake API key, and optional fake user records; anyone who touches one gives themselves away and is blocked locally inside the app.

## 2. The Problem

Attackers often enter quietly with a stolen password, leaked key, or copied token, then explore endpoints before stealing data. Most apps notice only after the damage is done.

## 3. The Idea

Plant a few believable traps no honest user or UI link will ever touch. Honest traffic ignores them. The first request that hits one is treated as intrusion and blocked immediately.

## 4. How It Works

**Four triggers:**
1. **Decoy record lookup** by ID or email (normal list/search excludes decoys via `shield_decoys`).
2. **Decoy login** using a decoy email.
3. **Decoy API key** sent in `x-api-key` or `Authorization`.
4. **Decoy routes** set explicitly by the developer (**zero** default paths ship in the SDK).

**Blocking rules (server decides):**
- **Authenticated hit (Bearer or same-site cookie):** blocks **session + user** until manually unblocked (`session+user`).
- **Cross-site cookie hit:** blocks **that session only**, not the user (`session`), and alerts.
- **Unauthenticated decoy API key:** blocks the **key permanently** + **IP for 15 min** (`api_key+ip`).
- **Unauthenticated decoy route, record, or login:** blocks the **IP for 15 min** (`ip`).
- **Unauthenticated cross-site hit:** alerts only (`none`); decoy API keys are still blocked permanently (`api_key`).
- **`X-Forwarded-For` with `trust proxy` off:** warns loudly and skips IP blocking; auth and key blocks stay active.

**Local-first design:** Blocking runs in Express using an in-memory cache backed by SQLite (`node:sqlite`) behind a `ShieldStore` interface. Only keyed HMAC-SHA256 hashes of decoy emails, keys, and IPs are stored — never raw secrets or customer data. Alerts go out asynchronously via a swappable `EmailSender` (console default; Resend adapter included) and a durable `shield_outbox`, so blocking never waits for email or a cloud server. Retention limits prune old events, expired blocks, and outbox rows without ever deleting active blocks.

## 5. What It Does Not Do

Decoy Shield is **one layer of defense**. It does **not** make an app "secure" or "unhackable."
- It **only sees Express traffic**. Direct database or frontend-to-Supabase calls bypass it.
- It does **not** replace auth, authorization, validation, rate limiting, or backups.
- It does **not** stop an attacker who never touches a decoy, and never scans or attacks callers.

## 6. Test Results

*Transparency: All tests below were written and run by the author's own AI coding tools. No independent human security audit has occurred.*

| Check | Real Result |
|---|---|
| TypeScript SDK + demo tests (`npm test`) | **42 / 42 passed** (18 SDK, 24 demo app) |
| Rust cloud service tests (`cargo test --locked`, CI) | **5 / 5 passed** (`#![forbid(unsafe_code)]`) |
| 1,000 normal requests (enforce & detect) | **0 false blocks, 0 decoy markers exposed** |
| Localhost overhead (300 normal reqs, across runs) | **avg +0.55 to +1.73 ms** (p50 +0.09 to +0.35 ms) |
| Flood: 10,000 hits, **1 IP** (50 concurrent) | **10,000 × 403**, ~3,000 req/s, **1 event**, **~41 KB** growth |
| Flood: 1,000 hits, **1,000 unique IPs** | **1,000 events/blocks/outbox**, **~5.0 MB** (~5 KB/IP) |
| Fresh outside-app `npm pack` + `npx` (Lite mode) | **Passed** (shebang, `"files"` list, startup secret check) |
| Live Postgres, live Resend, live SDK→Rust E2E | **Not tested yet** against external services |

## 7. Threat Model: Bypasses & Limits

| Attack / Bypass | Status | Notes |
|---|---|---|
| Leading zeros, `+18`, `%31%38`, case, `//`, trailing `/`, `.`/`..` | **Fixed** | Canonicalized and tested with raw HTTP. |
| CSRF cookie framing (`Sec-Fetch-Site: cross-site` / `Origin`) | **Mitigated** | Blocks that session only, not the user. |
| `trust proxy` off with `X-Forwarded-For` | **Mitigated** | Loud warning; skips IP block. |
| Spoofed `Sec-Fetch-Site` or `X-Forwarded-For` | **Unfixed** | Scripts can fake headers to skip unauth IP blocks; alerts & key/auth blocks remain. |
| Rotating-IP decoy flood | **Unfixed** | ~5 KB/IP DB growth; add proxy rate limits and retention. |
| Direct DB / non-Express bypass | **Unfixed** | Invisible to Express middleware. |
| Double encoding / plus-aliasing / bad `%` | **Partial** | Proxy decoding differences possible; malformed `%` does not crash SDK. |
| Contiguous `users` IDs, no gaps (Full mode) | **Limit** | `init` never renumbers users; decoys append after `max(id)`. |
| Same-site / Bearer account lockout | **Tradeoff** | Stops stolen password reuse until `unblock`. |

## 8. Roadmap & Call for Reviewers

Built (unit-tested only): `PostgresShieldStore` + RLS SQL and the private Rust service (`Axum`, `Tokio`, `SQLx`, API key auth, rate limiting, `deny_unknown_fields`). Next: live cloud tests (Postgres, Resend, deployed Rust), multi-instance sync, and mobile SDKs (Kotlin, Swift). Security reviewers are invited to try breaking the triggers, test header spoofing, and open issues or PRs.

## 9. Try It in 10 Minutes (Lite Mode)

Requires Node.js 22.5+ and Express (no `users` table needed):

```bash
npm install express @decoy-shield/sdk
node -e "console.log('DECOY_SHIELD_HMAC_SECRET=' + require('crypto').randomBytes(32).toString('hex'))" > .env
npx decoy-shield init --lite --key-prefix myapp_live_
node --env-file=.env app.js
```

Mount `express.json()`, `decoyShield({ store, hmacSecret, decoyRoutes: ['/your-secret-trap'] })`, then your routes. Inspect hits with `npx decoy-shield events`; unblock with `npx decoy-shield unblock <id>`.

## 10. License & Contact

**MIT License.** Published by **Sayan Biswas**. Report bugs, bypasses, and security feedback via GitHub Issues.
