use axum::Json;
use serde_json::{json, Value};

/// Simple unauthenticated health check endpoint.
pub async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "decoy-shield-cloud-service" }))
}
