use std::sync::Arc;
use axum::{routing::{get, post}, Router};
use tower_governor::{governor::GovernorConfigBuilder, GovernorLayer};

use crate::{
    rate_limit::{BURST_SIZE, REQUESTS_PER_SECOND},
    state::AppState,
};

pub mod decoys;
pub mod events;
pub mod health;

/// Builds the Axum router with rate limiting on the two protected `/v1/*` endpoints.
/// Uses `tower_governor` (burst 10, replenishes 1 request per second per peer IP).
pub fn build_router(state: AppState) -> Router {
    let rate_limit_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(REQUESTS_PER_SECOND)
            .burst_size(BURST_SIZE)
            .finish()
            .expect("valid rate limiter configuration"),
    );

    let protected = Router::new()
        .route("/v1/decoys/generate", post(decoys::generate))
        .route("/v1/events", post(events::ingest))
        .layer(GovernorLayer::new(rate_limit_conf));

    Router::new()
        .route("/health", get(health::health))
        .merge(protected)
        .with_state(state)
}
