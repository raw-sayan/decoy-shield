#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod decoy_gen;
pub mod email;
pub mod rate_limit;
pub mod routes;
pub mod state;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::{
        auth::{hash_api_key, verify_api_key},
        decoy_gen::generate_decoys,
        email::FakeEmailSender,
        routes::build_router,
        state::AppState,
    };

    fn test_state() -> AppState {
        AppState {
            db: None,
            api_key_pepper: "test-pepper-at-least-16-chars".to_string(),
            email_sender: Arc::new(FakeEmailSender::default()),
        }
    }

    #[tokio::test]
    async fn health_endpoint_works() {
        let app = build_router(test_state());
        let res = app
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_api_key_test_10() {
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;

        let app = build_router(test_state());
        let peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345)));

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/decoys/generate")
                    .header("content-type", "application/json")
                    .extension(peer)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let invalid = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/events")
                    .header("content-type", "application/json")
                    .header("x-api-key", "wrong-key")
                    .extension(peer)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn api_key_hashing_and_constant_time_verify() {
        let pepper = "test-pepper-at-least-16-chars";
        let hash = hash_api_key(pepper, "proj_key_123");
        assert!(verify_api_key(pepper, "proj_key_123", &hash));
        assert!(!verify_api_key(pepper, "proj_key_999", &hash));
        assert!(!verify_api_key(pepper, "proj_key_123", "not-hex"));
    }

    #[test]
    fn decoy_generator_uses_custom_prefix_and_domain() {
        let generated = generate_decoys("demo.example", 3, "acme_");
        assert_eq!(generated.users.len(), 3);
        assert!(generated.api_key.starts_with("acme_"));
        for user in generated.users {
            assert!(user.email.ends_with("@demo.example"));
            assert_eq!(user.role, "member");
        }
    }

    #[test]
    fn incoming_event_rejects_unknown_pii_fields() {
        let raw = r#"{
            "client_event_id": "11111111-1111-4111-8111-111111111111",
            "event_type": "decoy_route",
            "block_scope": "ip",
            "route_pattern": "/api/internal/export-users",
            "http_method": "GET",
            "occurred_at": "2026-12-27T07:00:00Z",
            "customer_email": "should-be-rejected@example.com"
        }"#;
        let parsed: Result<crate::routes::events::IncomingEventRequest, _> =
            serde_json::from_str(raw);
        assert!(parsed.is_err());
    }
}
