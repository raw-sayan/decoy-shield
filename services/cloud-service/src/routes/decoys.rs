use axum::Json;
use serde::Deserialize;

use crate::{
    auth::AuthenticatedProject,
    decoy_gen::{generate_decoys, GeneratedDecoys},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateDecoysRequest {
    #[serde(default)]
    pub email_domain: String,
    #[serde(default = "default_user_count")]
    pub user_count: usize,
    #[serde(default)]
    pub key_prefix: String,
}

fn default_user_count() -> usize {
    3
}

/// Protected endpoint (`x-api-key` required) that generates realistic synthetic decoys.
pub async fn generate(
    _project: AuthenticatedProject,
    Json(payload): Json<GenerateDecoysRequest>,
) -> Json<GeneratedDecoys> {
    Json(generate_decoys(
        &payload.email_domain,
        payload.user_count,
        &payload.key_prefix,
    ))
}
