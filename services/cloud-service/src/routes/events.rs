use std::collections::HashMap;
use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{auth::AuthenticatedProject, email::AlertEmail, state::AppState};

/// Strictly privacy-safe event payload.
/// `#[serde(deny_unknown_fields)]` rejects any extra fields such as passwords, tokens, or customer records.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncomingEventRequest {
    pub client_event_id: Uuid,
    pub event_type: String,
    pub block_scope: String,
    pub route_pattern: String,
    pub http_method: String,
    #[serde(default)]
    pub field_names: Vec<String>,
    #[serde(default)]
    pub field_types: HashMap<String, String>,
    pub ip_hash: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct IncomingEventResponse {
    pub accepted: bool,
    pub duplicate: bool,
    pub email_sent: bool,
}

const ALLOWED_EVENTS: &[&str] = &[
    "decoy_record_id",
    "decoy_record_email",
    "decoy_login",
    "decoy_api_key",
    "decoy_route",
];

const ALLOWED_SCOPES: &[&str] = &[
    "session+user",
    "session",
    "api_key+ip",
    "api_key",
    "ip",
    "none",
];

/// Protected endpoint (`x-api-key` required) receiving privacy-safe alert metadata.
/// Inserts idempotently on `(project_id, client_event_id)` so SDK retries never send duplicate emails.
pub async fn ingest(
    project: AuthenticatedProject,
    State(state): State<AppState>,
    Json(payload): Json<IncomingEventRequest>,
) -> Result<(StatusCode, Json<IncomingEventResponse>), (StatusCode, &'static str)> {
    if !ALLOWED_EVENTS.contains(&payload.event_type.as_str()) {
        return Err((StatusCode::BAD_REQUEST, "Invalid event_type"));
    }
    if !ALLOWED_SCOPES.contains(&payload.block_scope.as_str()) {
        return Err((StatusCode::BAD_REQUEST, "Invalid block_scope"));
    }

    let pool = state
        .db
        .as_ref()
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "Database unavailable"))?;

    let inserted: Option<(i64,)> = sqlx::query_as(
        r#"
        INSERT INTO cloud_alert_events (
            project_id, client_event_id, event_type, block_scope,
            route_pattern, http_method, field_names, field_types, ip_hash, occurred_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        ON CONFLICT (project_id, client_event_id) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(project.id)
    .bind(payload.client_event_id)
    .bind(&payload.event_type)
    .bind(&payload.block_scope)
    .bind(&payload.route_pattern)
    .bind(&payload.http_method)
    .bind(json!(payload.field_names))
    .bind(json!(payload.field_types))
    .bind(&payload.ip_hash)
    .bind(payload.occurred_at)
    .fetch_optional(pool)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to store alert event"))?;

    let Some((event_row_id,)) = inserted else {
        // Duplicate retry: already processed, do not send a second email.
        return Ok((
            StatusCode::OK,
            Json(IncomingEventResponse {
                accepted: true,
                duplicate: true,
                email_sent: false,
            }),
        ));
    };

    let alert = AlertEmail {
        to: project.alert_email,
        project_name: project.name,
        client_event_id: payload.client_event_id.to_string(),
        event_type: payload.event_type,
        block_scope: payload.block_scope,
        route_pattern: payload.route_pattern,
        http_method: payload.http_method,
        field_names: payload.field_names,
        ip_hash: payload.ip_hash,
        occurred_at: payload.occurred_at.to_rfc3339(),
    };

    let email_sent = state.email_sender.send(alert).await.is_ok();
    if email_sent {
        let _ = sqlx::query("UPDATE cloud_alert_events SET email_sent = true WHERE id = $1")
            .bind(event_row_id)
            .execute(pool)
            .await;
    }

    Ok((
        StatusCode::CREATED,
        Json(IncomingEventResponse {
            accepted: true,
            duplicate: false,
            email_sent,
        }),
    ))
}
