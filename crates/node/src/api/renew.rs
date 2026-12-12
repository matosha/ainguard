//! POST /v1/renew — mTLS-authenticated cert renewal (rotate before expiry).

use super::ApiError;
use crate::auth::AgentIdentity;
use crate::db::audit;
use crate::state::AppState;
use ainguard_common::protocol::{RenewRequest, RenewResponse};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;

pub async fn renew(
    State(state): State<AppState>,
    ident: AgentIdentity,
    Json(req): Json<RenewRequest>,
) -> Result<Json<RenewResponse>, ApiError> {
    let agent = ident.agent;
    let (cert_pem, fingerprint, not_after) = state
        .ca
        .renew_agent_cert(&req.csr_pem, agent.id)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "bad_csr", e.to_string()))?;

    sqlx::query("UPDATE agents SET cert_fingerprint = $2, cert_not_after = $3 WHERE id = $1")
        .bind(agent.id)
        .bind(&fingerprint)
        .bind(not_after)
        .execute(&state.pool)
        .await?;

    audit(
        &state.pool,
        "node",
        Some(agent.id),
        None,
        None,
        "agent.cert_renewed",
        serde_json::json!({"cert_not_after": not_after}),
    )
    .await;

    Ok(Json(RenewResponse {
        agent_cert_pem: cert_pem,
        ca_cert_pem: state.ca.cert_pem.clone(),
        // Same contract as enroll: the renewed cert's own expiry, so the agent
        // never has to guess the node's validity period.
        cert_not_after: Some(not_after),
    }))
}
