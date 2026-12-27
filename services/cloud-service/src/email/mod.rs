pub mod console;
pub mod resend;

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

/// Privacy-safe alert data passed to any email provider (zero passwords, tokens, or PII).
#[derive(Clone, Debug)]
pub struct AlertEmail {
    pub to: String,
    pub project_name: String,
    pub client_event_id: String,
    pub event_type: String,
    pub block_scope: String,
    pub route_pattern: String,
    pub http_method: String,
    pub field_names: Vec<String>,
    pub ip_hash: Option<String>,
    pub occurred_at: String,
}

/// Small swappable email interface so providers can be swapped easily.
pub trait EmailSender: Send + Sync {
    fn send(&self, alert: AlertEmail) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// Fake sender used exclusively in automated tests to inspect sent alerts without sending real mail.
#[derive(Clone, Default)]
pub struct FakeEmailSender {
    pub sent: Arc<Mutex<Vec<AlertEmail>>>,
}

impl EmailSender for FakeEmailSender {
    fn send(&self, alert: AlertEmail) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        let sent = Arc::clone(&self.sent);
        Box::pin(async move {
            let mut list = sent.lock().map_err(|_| "lock poisoned".to_string())?;
            list.push(alert);
            Ok(())
        })
    }
}
