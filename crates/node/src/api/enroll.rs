//! POST /v1/enroll — the only route on the server-TLS-only listener.
//!
//! The binding key is the sole credential. On success the key is consumed
//! atomically (single-use), an agent row + empty context frame are created,
//! and the freshly signed client cert is returned.

use super::{ApiError, PeerAddrExt};
use crate::auth::sha256_hex;
use crate::db::audit_tx;
use crate::state::AppState;
use ainguard_common::protocol::{
    EnrollRequest, EnrollResponse, MIN_SUPPORTED_PROTOCOL_VERSION, protocol_supported,
    unsupported_protocol_message,
};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub async fn enroll(
    State(state): State<AppState>,
    PeerAddrExt(peer): PeerAddrExt,
    Json(req): Json<EnrollRequest>,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let ip = peer.ip();

    // Protocol version gate, deliberately above the rate limiter and before
    // the binding key is touched. A build predating versioning sends no
    // `protocol_version` at all, which serde defaults to 0 and which means the
    // same thing: too old for this node. The check is a comparison, not an
    // attempt at authentication, so it must not spend the per-IP failure
    // budget — a fleet of stale agents behind one NAT would otherwise trip the
    // limiter and every host would report `rate_limited` instead of the real
    // reason. It is audited because one stale host is a routine upgrade and a
    // hundred is a rollout that went wrong; without the audit row the only
    // evidence is on the hosts themselves.
    if !protocol_supported(req.protocol_version) {
        let message = unsupported_protocol_message(req.protocol_version);
        crate::db::audit(
            &state.pool,
            "node",
            None,
            None,
            None,
            "enroll.protocol_rejected",
            serde_json::json!({
                "protocol_version": req.protocol_version,
                "required": MIN_SUPPORTED_PROTOCOL_VERSION,
                "agent_version": req.agent_version,
                "hostname": req.hostname,
                "ip": ip.to_string(),
            }),
        )
        .await;
        tracing::warn!(
            version = req.protocol_version,
            hostname = %req.hostname,
            agent_version = %req.agent_version,
            "enrollment refused: agent protocol too old"
        );
        return Err(ApiError::new(
            StatusCode::UPGRADE_REQUIRED,
            "unsupported_protocol",
            message,
        ));
    }

    if !state.enroll_allowed(ip) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many failed enrollments from this address",
        ));
    }

    let key_hash = Sha256::digest(req.binding_key.trim().as_bytes()).to_vec();

    let mut tx = state.pool.begin().await?;

    // Atomic single-use consume.
    let consumed: Option<(Uuid, String)> = sqlx::query_as(
        "UPDATE binding_keys SET used_at = now()
         WHERE key_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING id, mode",
    )
    .bind(&key_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((binding_key_id, mode)) = consumed else {
        state.enroll_failed(ip);
        crate::db::audit_tx(
            &mut tx,
            "node",
            None,
            None,
            None,
            "enroll.failure",
            serde_json::json!({"reason": "bad_or_expired_key", "ip": ip.to_string()}),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_binding_key",
            "binding key is invalid, expired, or already used",
        ));
    };

    // Node-assigned identity: the CN in the CSR is ignored.
    let agent_id = Uuid::new_v4();
    // The agent's word about its own OS, normalized for stable matching. This
    // is the ground truth the planner prompt is fed: the model gets a
    // Windows host and must stop planning for Linux.
    let os = req.os.trim().to_ascii_lowercase();
    let (cert_pem, fingerprint, not_after) = state
        .ca
        .sign_agent_csr(&req.csr_pem, agent_id)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "bad_csr", e.to_string()))?;

    sqlx::query(
        "INSERT INTO agents (id, hostname, os, agent_version, cert_fingerprint, cert_not_after,
                             mode, status, last_seen_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'active', now())",
    )
    .bind(agent_id)
    .bind(&req.hostname)
    .bind(&os)
    .bind(&req.agent_version)
    .bind(&fingerprint)
    .bind(not_after)
    .bind(&mode)
    .execute(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO asset_context (agent_id) VALUES ($1)")
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query("UPDATE binding_keys SET used_by_agent = $1 WHERE id = $2")
        .bind(agent_id)
        .bind(binding_key_id)
        .execute(&mut *tx)
        .await?;

    audit_tx(
        &mut tx,
        "node",
        Some(agent_id),
        None,
        None,
        "enroll.success",
        serde_json::json!({
            "hostname": req.hostname,
            "os": os,
            "mode": mode,
            "ip": ip.to_string(),
            "cert_fingerprint": sha256_hex(&fingerprint),
        }),
    )
    .await?;

    tx.commit().await?;

    tracing::info!(%agent_id, hostname = %req.hostname, %os, %mode, "agent enrolled");

    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            agent_id: agent_id.into(),
            agent_cert_pem: cert_pem,
            ca_cert_pem: state.ca.cert_pem.clone(),
            mode: ainguard_common::policy::Mode::parse(&mode)
                .expect("mode CHECK constraint guarantees a valid mode"),
            poll_interval_secs: state.config.poll_interval_secs,
            // The real expiry of the cert just signed, so the agent schedules
            // renewal from it rather than from a lifetime constant duplicated
            // on both sides of the wire (they had already drifted: an agent
            // renewing at 300 days against a 365-day cert).
            cert_not_after: Some(not_after),
        }),
    ))
}
