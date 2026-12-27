/// Rate-limiting policy constants used by the Axum router (`src/routes/mod.rs`).
/// Keeping these in one place makes tuning simple without changing middleware wiring.
pub const REQUESTS_PER_SECOND: u64 = 1;
pub const BURST_SIZE: u32 = 10;
