use std::sync::Arc;
use sqlx::PgPool;
use crate::email::EmailSender;

/// Shared application state handed to Axum route handlers.
#[derive(Clone)]
pub struct AppState {
    pub db: Option<PgPool>,
    pub api_key_pepper: String,
    pub email_sender: Arc<dyn EmailSender>,
}
