use std::env;

/// Runtime settings loaded strictly from environment variables (never hardcoded secrets).
#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    pub api_key_pepper: String,
    pub resend_api_key: Option<String>,
    pub alert_email_from: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let database_url =
            env::var("CLOUD_DATABASE_URL").map_err(|_| "CLOUD_DATABASE_URL must be set")?;
        let api_key_pepper = env::var("CLOUD_API_KEY_PEPPER")
            .map_err(|_| "CLOUD_API_KEY_PEPPER must be set (min 16 chars)")?;
        if api_key_pepper.trim().len() < 16 {
            return Err("CLOUD_API_KEY_PEPPER must be at least 16 characters".to_string());
        }

        let port = env::var("CLOUD_PORT").unwrap_or_else(|_| "8080".to_string());
        let bind_addr = format!("127.0.0.1:{port}");
        let resend_api_key = env::var("RESEND_API_KEY").ok().filter(|s| !s.trim().is_empty());
        let alert_email_from = env::var("ALERT_EMAIL_FROM").ok().filter(|s| !s.trim().is_empty());

        Ok(Self {
            database_url,
            bind_addr,
            api_key_pepper,
            resend_api_key,
            alert_email_from,
        })
    }
}
