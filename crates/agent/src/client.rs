//! The mTLS client for the node's agent API (port 8443).
//!
//! Trust: the node CA cert written at enrollment is the ONLY root
//! (`tls_certs_only`); identity is the node-signed client
//! cert + its PKCS#8 key. reqwest uses the process-global AWS-LC crypto
//! provider installed in `main` (the `rustls-no-provider` feature does
//! not bundle one).

use ainguard_common::protocol::{
    CHECKIN_PATH, CheckinRequest, CheckinResponse, ErrorEnvelope, RENEW_PATH, RESULTS_PATH,
    RenewRequest, RenewResponse, ResultAck, ResultSubmission,
};
use anyhow::{Context, Result, bail};
use reqwest::{Certificate, Client, Identity};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{ca_path, cert_path, key_path};

pub struct MtlsClient {
    dir: PathBuf,
    base_url: String,
    client: Client,
}

impl MtlsClient {
    pub fn new(dir: &Path, node_url: &str) -> Result<Self> {
        Ok(Self {
            dir: dir.to_path_buf(),
            base_url: node_url.trim_end_matches('/').to_string(),
            client: build_client(dir)?,
        })
    }

    /// Re-read certs from disk and rebuild the HTTP client. Used after a
    /// cert renewal replaced agent.key / agent.crt / ca.crt.
    pub fn reload(&mut self) -> Result<()> {
        self.client = build_client(&self.dir)?;
        Ok(())
    }

    pub async fn checkin(&self, req: &CheckinRequest) -> Result<CheckinResponse> {
        self.post(CHECKIN_PATH, req).await
    }

    pub async fn submit_result(&self, req: &ResultSubmission) -> Result<ResultAck> {
        self.post(RESULTS_PATH, req).await
    }

    pub async fn renew(&self, req: &RenewRequest) -> Result<RenewResponse> {
        self.post(RENEW_PATH, req).await
    }

    async fn post<B: Serialize, R: DeserializeOwned>(&self, path: &str, body: &B) -> Result<R> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .client
            .post(&url)
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let body = resp.bytes().await.context("reading response body")?;
        if !status.is_success() {
            // The node speaks ErrorEnvelope on failure; fall back to the raw
            // body (proxy errors, etc.) when it doesn't parse.
            let detail = serde_json::from_slice::<ErrorEnvelope>(&body)
                .map(|e| format!("{}: {}", e.error, e.message))
                .unwrap_or_else(|_| {
                    let raw = String::from_utf8_lossy(&body);
                    raw.chars().take(300).collect()
                });
            bail!("POST {url} -> {status}: {detail}");
        }
        serde_json::from_slice(&body).with_context(|| format!("decoding {url} response"))
    }
}

fn build_client(dir: &Path) -> Result<Client> {
    let cert_pem =
        std::fs::read(cert_path(dir)).context("reading agent.crt — is the agent enrolled?")?;
    let key_pem = std::fs::read(key_path(dir)).context("reading agent.key")?;
    let ca_pem = std::fs::read(ca_path(dir)).context("reading ca.crt")?;

    let mut combined_pem = Vec::new();
    combined_pem.extend_from_slice(&cert_pem);
    if !combined_pem.ends_with(b"\n") {
        combined_pem.push(b'\n');
    }
    combined_pem.extend_from_slice(&key_pem);

    let identity = Identity::from_pem(&combined_pem).context("parsing agent cert/key pair")?;
    let ca = Certificate::from_pem(&ca_pem).context("parsing ca.crt")?;

    Client::builder()
        .identity(identity)
        .tls_certs_only([ca])
        .tls_version_min(reqwest::tls::Version::TLS_1_2)
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("ainguard-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building mTLS HTTP client")
}
