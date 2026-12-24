//! Request auth: peer-cert extraction + agent identity by cert fingerprint.

use crate::db::{AgentRow, Pool};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

/// Injected into request extensions by the accept loop after the TLS
/// handshake. Absent on the enrollment listener.
#[derive(Debug, Clone)]
pub struct PeerCerts(pub Vec<CertificateDer<'static>>);

/// Remote address, injected by the accept loop (ConnectInfo needs
/// into_make_service_with_connect_info, which our manual loop bypasses).
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug)]
pub enum AuthError {
    NoPeerCert,
    UnknownCert,
    NotActive { status: String },
    Db(sqlx::Error),
}

impl axum::response::IntoResponse for AuthError {
    fn into_response(self) -> axum::response::Response {
        use ainguard_common::protocol::ErrorEnvelope;
        let (status, code, msg) = match &self {
            AuthError::NoPeerCert => (
                axum::http::StatusCode::UNAUTHORIZED,
                "no_client_cert",
                "client certificate required".to_string(),
            ),
            AuthError::UnknownCert => (
                axum::http::StatusCode::FORBIDDEN,
                "unknown_cert",
                "certificate not enrolled".to_string(),
            ),
            AuthError::NotActive { status } => (
                axum::http::StatusCode::FORBIDDEN,
                "agent_not_active",
                format!("agent status is {status}"),
            ),
            AuthError::Db(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                e.to_string(),
            ),
        };
        (status, axum::Json(ErrorEnvelope::new(code, msg))).into_response()
    }
}

/// Authenticated agent identity, extracted from the mTLS peer cert.
/// The DB lookup doubles as revocation: suspended/revoked rows fail closed.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub agent: AgentRow,
}

impl AgentIdentity {
    pub async fn lookup(pool: &Pool, certs: &[CertificateDer<'static>]) -> Result<Self, AuthError> {
        let leaf = certs.first().ok_or(AuthError::NoPeerCert)?;
        let fp = Sha256::digest(leaf.as_ref()).to_vec();
        let agent: AgentRow = sqlx::query_as("SELECT * FROM agents WHERE cert_fingerprint = $1")
            .bind(&fp)
            .fetch_optional(pool)
            .await
            .map_err(AuthError::Db)?
            .ok_or(AuthError::UnknownCert)?;
        if agent.status != "active" {
            return Err(AuthError::NotActive {
                status: agent.status.clone(),
            });
        }
        Ok(Self { agent })
    }
}

impl FromRequestParts<crate::state::AppState> for AgentIdentity {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::state::AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<PeerCerts>().cloned();
        let certs = peer.ok_or(AuthError::NoPeerCert)?.0;
        let identity = Self::lookup(&state.pool, &certs).await?;
        if let Some(meter) = parts.extensions.get::<crate::traffic::Attribution>() {
            meter.bind(identity.agent.id);
        }
        Ok(identity)
    }
}
