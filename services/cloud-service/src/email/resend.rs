use std::{future::Future, pin::Pin};
use serde_json::json;
use super::{AlertEmail, EmailSender};

/// Real email sender using Resend's REST API (`POST https://api.resend.com/emails`).
#[derive(Clone)]
pub struct ResendEmailSender {
    api_key: String,
    from: String,
    client: reqwest::Client,
}

impl ResendEmailSender {
    pub fn new(api_key: String, from: String) -> Self {
        Self {
            api_key,
            from,
            client: reqwest::Client::new(),
        }
    }
}

impl EmailSender for ResendEmailSender {
    fn send(&self, alert: AlertEmail) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        let api_key = self.api_key.clone();
        let from = self.from.clone();
        let client = self.client.clone();

        Box::pin(async move {
            let fields = if alert.field_names.is_empty() {
                "(none)".to_string()
            } else {
                alert.field_names.join(", ")
            };
            let subject = format!("[Decoy Shield] {} ({})", alert.event_type, alert.block_scope);
            let text = format!(
                "Project: {}\nEvent type: {}\nBlock scope: {}\nRoute pattern: {} {}\nFields: {}\nIP hash: {}\nOccurred at: {}\nEvent ID: {}\n\nNo passwords, tokens, raw IPs, or customer records are included.",
                alert.project_name,
                alert.event_type,
                alert.block_scope,
                alert.http_method,
                alert.route_pattern,
                fields,
                alert.ip_hash.unwrap_or_else(|| "unknown".to_string()),
                alert.occurred_at,
                alert.client_event_id,
            );

            let res = client
                .post("https://api.resend.com/emails")
                .bearer_auth(api_key)
                .json(&json!({
                    "from": from,
                    "to": [alert.to],
                    "subject": subject,
                    "text": text,
                }))
                .send()
                .await
                .map_err(|e| format!("Resend request failed: {e}"))?;

            if !res.status().is_success() {
                return Err(format!("Resend API error: HTTP {}", res.status()));
            }
            Ok(())
        })
    }
}
