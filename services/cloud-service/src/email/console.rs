use std::{future::Future, pin::Pin};
use super::{AlertEmail, EmailSender};

/// Default console email sender when no Resend key is configured.
#[derive(Clone, Default)]
pub struct ConsoleEmailSender;

impl EmailSender for ConsoleEmailSender {
    fn send(&self, alert: AlertEmail) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            let fields = if alert.field_names.is_empty() {
                "(none)".to_string()
            } else {
                alert.field_names.join(", ")
            };
            println!(
                "[decoy-shield-cloud] ALERT for project={}\n  to:            {}\n  event_type:    {}\n  block_scope:   {}\n  route_pattern: {} {}\n  fields:        {}\n  ip_hash:       {}\n  occurred_at:   {}\n  event_id:      {}",
                alert.project_name,
                alert.to,
                alert.event_type,
                alert.block_scope,
                alert.http_method,
                alert.route_pattern,
                fields,
                alert.ip_hash.unwrap_or_else(|| "unknown".to_string()),
                alert.occurred_at,
                alert.client_event_id,
            );
            Ok(())
        })
    }
}
