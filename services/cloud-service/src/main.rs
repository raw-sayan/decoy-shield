#![forbid(unsafe_code)]

use std::{net::SocketAddr, sync::Arc};
use decoy_shield_cloud_service::{
    config::Config,
    email::{console::ConsoleEmailSender, resend::ResendEmailSender, EmailSender},
    routes::build_router,
    state::AppState,
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    let cfg = Config::from_env().unwrap_or_else(|msg| {
        eprintln!("Configuration error: {msg}");
        std::process::exit(1);
    });

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&cfg.database_url)
        .await
        .unwrap_or_else(|err| {
            eprintln!("Database connection failed: {err}");
            std::process::exit(1);
        });

    let email_sender: Arc<dyn EmailSender> =
        match (cfg.resend_api_key.clone(), cfg.alert_email_from.clone()) {
            (Some(api_key), Some(from)) => Arc::new(ResendEmailSender::new(api_key, from)),
            _ => Arc::new(ConsoleEmailSender),
        };

    let state = AppState {
        db: Some(pool),
        api_key_pepper: cfg.api_key_pepper,
        email_sender,
    };

    let app = build_router(state);
    let addr: SocketAddr = cfg.bind_addr.parse().expect("valid bind address");
    let listener = TcpListener::bind(addr).await.expect("failed to bind port");
    println!("Decoy Shield cloud service listening on http://{addr}");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("server crashed");
}
