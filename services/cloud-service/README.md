# Decoy Shield Cloud Service (Phase 6 — Rust)

Private backend service written in **Rust** (`Axum`, `Tokio`, `SQLx`) with `#![forbid(unsafe_code)]` (zero `unsafe` blocks allowed).

## Installing Rust on Windows (Required to Compile Locally)
1. Install Rust via `winget`:
   ```powershell
   winget install Rustlang.Rustup
   ```
2. Install **Microsoft C++ Build Tools** (required by Rust's default Windows linker):
   - Download "Build Tools for Visual Studio" and check **"Desktop development with C++"**.
3. Reopen PowerShell, then verify:
   ```powershell
   rustc --version
   cargo --version
   ```

## Running Tests & Server
```powershell
cd services/cloud-service
cargo test
cargo run
```

## Plain-English Guide to Every Rust File
- **`src/main.rs`** — Starts the program, reads `.env`, connects to Postgres, picks Resend or Console email sender, and listens on port 8080.
- **`src/lib.rs`** — Connects all modules together and holds our automated tests (including Test #10: rejecting missing or wrong API keys).
- **`src/config.rs`** — Reads settings from environment variables (`CLOUD_DATABASE_URL`, `CLOUD_API_KEY_PEPPER`, optional `RESEND_API_KEY`, `ALERT_EMAIL_FROM`).
- **`src/state.rs`** — Holds shared objects (database pool, API key pepper, email sender) so every route can use them safely.
- **`src/auth.rs`** — Checks the `x-api-key` header on protected routes using a keyed HMAC hash and constant-time comparison (prevents timing guesses).
- **`src/rate_limit.rs`** — Limits how fast one IP can call the protected endpoints (burst of 10, then 1 request per second).
- **`src/decoy_gen.rs`** — Creates realistic fake users and a fake API key using your domain and key prefix (zero real personal data).
- **`src/email/mod.rs`** — Defines the small `EmailSender` interface and `FakeEmailSender` for tests.
- **`src/email/console.rs`** — Prints alerts to the server terminal when Resend is not configured.
- **`src/email/resend.rs`** — Sends real alert emails through Resend's API (metadata only — no passwords, tokens, raw IPs, or customer data).
- **`src/routes/mod.rs`** — Wires the URL paths together (`/health`, `/v1/decoys/generate`, `/v1/events`).
- **`src/routes/health.rs`** — Simple `GET /health` check confirming the server is alive.
- **`src/routes/decoys.rs`** — Protected `POST /v1/decoys/generate` endpoint returning fresh fake users and a fake key.
- **`src/routes/events.rs`** — Protected `POST /v1/events` endpoint that **rejects unexpected fields** (`deny_unknown_fields`), saves the event once (no duplicate emails on retry), and calls the email sender.
