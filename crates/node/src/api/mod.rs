//! HTTP API: enrollment listener (server-TLS) and agent listener (mTLS).

pub mod checkin;
pub mod enroll;
pub mod renew;
pub mod results;
pub mod web;

pub use web::web_router;

use crate::state::AppState;
use ainguard_common::protocol as proto;
use axum::Router;
use axum::response::IntoResponse;
use axum::routing::post;
use tower_http::limit::RequestBodyLimitLayer;

#[derive(Debug)]
pub struct ApiError {
    pub status: axum::http::StatusCode,
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(status: axum::http::StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn internal(e: impl std::fmt::Display) -> Self {
        Self::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            e.to_string(),
        )
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            axum::Json(proto::ErrorEnvelope::new(self.code, self.message)),
        )
            .into_response()
    }
}

/// Extractor for the peer address injected by the accept loop.
pub struct PeerAddrExt(pub std::net::SocketAddr);

impl axum::extract::FromRequestParts<AppState> for PeerAddrExt {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<crate::auth::PeerAddr>()
            .map(|p| PeerAddrExt(p.0))
            .ok_or_else(|| {
                ApiError::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "no_peer_addr",
                    "peer address missing (accept loop misconfiguration)",
                )
            })
    }
}

/// mTLS listener router (client cert required at the TLS layer).
pub fn agent_router(state: AppState) -> Router {
    Router::new()
        .route(proto::CHECKIN_PATH, post(checkin::checkin))
        .route(proto::RESULTS_PATH, post(results::submit_result))
        .route(proto::RENEW_PATH, post(renew::renew))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .with_state(state)
}

/// Server-TLS-only listener router (binding key is the credential).
pub fn enroll_router(state: AppState) -> Router {
    Router::new()
        .route(proto::ENROLL_PATH, post(enroll::enroll))
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .with_state(state)
}
