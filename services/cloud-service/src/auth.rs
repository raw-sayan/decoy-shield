use axum::{
    extract::{FromRequestParts},
    http::{request::Parts, StatusCode},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

use crate::state::AppState;

type HmacSha256 = Hmac<Sha256>;

/// Authenticated project loaded after verifying the per-project API key header.
#[derive(Clone, Debug)]
pub struct AuthenticatedProject {
    pub id: Uuid,
    pub name: String,
    pub alert_email: String,
}

/// Computes a keyed HMAC-SHA256 hex digest of a per-project API key.
pub fn hash_api_key(pepper: &str, raw_key: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(pepper.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(raw_key.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies a raw API key against a stored hex digest in constant time.
pub fn verify_api_key(pepper: &str, raw_key: &str, expected_hex: &str) -> bool {
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    let mut mac =
        HmacSha256::new_from_slice(pepper.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(raw_key.as_bytes());
    mac.verify_slice(&expected_bytes).is_ok()
}

impl FromRequestParts<AppState> for AuthenticatedProject {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let raw_key = parts
            .headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or((StatusCode::UNAUTHORIZED, "Missing x-api-key header"))?;

        let Some(pool) = state.db.as_ref() else {
            return Err((StatusCode::UNAUTHORIZED, "Invalid API key"));
        };

        let key_hash = hash_api_key(&state.api_key_pepper, raw_key);
        let row: Option<(Uuid, String, String, String)> = sqlx::query_as(
            "SELECT id, name, alert_email, api_key_hash FROM cloud_projects WHERE api_key_hash = $1 LIMIT 1",
        )
        .bind(&key_hash)
        .fetch_optional(pool)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Auth lookup failed"))?;

        let Some((id, name, alert_email, stored_hash)) = row else {
            return Err((StatusCode::UNAUTHORIZED, "Invalid API key"));
        };

        if !verify_api_key(&state.api_key_pepper, raw_key, &stored_hash) {
            return Err((StatusCode::UNAUTHORIZED, "Invalid API key"));
        }

        Ok(Self {
            id,
            name,
            alert_email,
        })
    }
}
