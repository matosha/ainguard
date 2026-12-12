//! One-time enrollment against the node's server-TLS listener (port 8444).
//!
//! # TLS design
//!
//! The node CA is self-signed, so ordinary WebPKI validation cannot work
//! pre-enrollment. Instead:
//!
//! 1. The TLS handshake runs with a [`RecordingVerifier`] that accepts ANY
//!    server certificate and records the presented chain. The `--ca-pin
//!    sha256:<hex>` argument is the trust anchor.
//! 2. After the enroll response arrives, sha256 over the DER of the CA cert
//!    PEM *returned in the response* must equal the pin, or we abort before
//!    writing anything.
//! 3. As a defense-in-depth pass we additionally run full WebPki path
//!    validation of the recorded peer chain against the (now pinned) CA and
//!    WARN on failure — only the holder of the pinned CA key can pass, so a
//!    failure here means an impostor relayed public CA material; the
//!    operator should abort. (Not a hard failure: the node may legitimately
//!    serve a name the operator did not use in --node, e.g. connecting by
//!    IP with a DNS-only SAN.)
//!
//! Post-enrollment, the mTLS channel (client cert + pinned CA root, see
//! client.rs) is the real channel security.
//!
//! The HTTP request itself is a hand-rolled HTTP/1.1 POST over tokio-rustls
//! rather than reqwest's `use_preconfigured_tls` — fully deterministic, no
//! cross-crate rustls version coupling.

use ainguard_common::policy::PolicyEngine;
use ainguard_common::protocol::{
    ENROLL_PATH, EnrollRequest, EnrollResponse, ErrorEnvelope, PROTOCOL_VERSION,
};
use anyhow::{Context, Result, bail};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::warn;

use crate::config::{
    AgentConfig, ca_path, cert_path, key_path, prepare_enroll_dir, write_private, write_public,
};
use crate::state::AgentState;

const ENROLL_TIMEOUT: Duration = Duration::from_secs(30);
/// Default enrollment listener port when --node carries none.
const DEFAULT_ENROLL_PORT: u16 = 8444;
/// The node's mTLS agent-API port; paired with 8444 in standard deployments.
const DEFAULT_AGENT_PORT: u16 = 8443;

pub async fn enroll(
    node: &str,
    binding_key: &str,
    ca_pin: &str,
    dir: &Path,
    hostname_override: Option<String>,
) -> Result<()> {
    prepare_enroll_dir(dir)?;
    let pin = parse_ca_pin(ca_pin)?;
    let hostname = crate::run::detect_hostname(hostname_override);

    // Fresh P-256 keypair + CSR. The CN is a courtesy — the node overrides
    // it with the node-assigned agent UUID.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generating keypair")?;
    let mut params = CertificateParams::new(vec![hostname.clone()]).context("CSR params")?;
    params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, hostname.clone());
        dn
    };
    let csr_pem = params
        .serialize_request(&key)
        .context("serializing CSR")?
        .pem()
        .context("CSR to PEM")?;

    let (host, port) = parse_node_url(node, DEFAULT_ENROLL_PORT)?;
    let request = EnrollRequest {
        binding_key: binding_key.to_string(),
        csr_pem,
        hostname,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        // The node stores this as ground truth and feeds it to the planner
        // prompt, so a Windows host stops getting Linux commands.
        os: std::env::consts::OS.to_string(),
        // What this build can parse. The node refuses anything below its
        // minimum with a message naming both versions, which beats the
        // agent discovering an incompatible field on its first checkin.
        protocol_version: PROTOCOL_VERSION,
    };
    let body = serde_json::to_string(&request).context("encoding enroll request")?;

    let (tls, verifier) = enroll_tls_config();
    let resp = http_post_json(&host, port, ENROLL_PATH, &body, tls).await?;

    if resp.status != 201 {
        let detail = serde_json::from_slice::<ErrorEnvelope>(&resp.body)
            .map(|e| format!("{}: {}", e.error, e.message))
            .unwrap_or_else(|_| {
                String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(300)
                    .collect()
            });
        bail!("enrollment rejected (HTTP {}): {detail}", resp.status);
    }
    let enrolled: EnrollResponse =
        serde_json::from_slice(&resp.body).context("decoding enroll response")?;

    // --- trust establishment (see module docs) -----------------------------
    let ca_der = CertificateDer::from_pem_slice(enrolled.ca_cert_pem.as_bytes())
        .context("parsing CA cert PEM returned by the node")?;
    let ca_fp = sha256_hex(&Sha256::digest(&ca_der));
    if ca_fp != pin {
        bail!(
            "CA PIN MISMATCH: the node presented CA cert sha256:{ca_fp} but \
             --ca-pin says sha256:{pin}. Aborting; nothing was written. \
             (Get the pin from `ainguard-node ca fingerprint` on the node.)"
        );
    }
    if let Err(e) = verify_recorded_chain(&verifier, &ca_der, &host) {
        warn!(
            error = %e,
            "TLS peer chain did not validate against the pinned CA — if this \
             enrollment was not run in a controlled network window, ABORT and \
             re-check for a man-in-the-middle"
        );
    }

    // --- persist identity ---------------------------------------------------
    write_private(&key_path(dir), key.serialize_pem().as_bytes())?;
    write_public(&cert_path(dir), enrolled.agent_cert_pem.as_bytes())?;
    write_public(&ca_path(dir), enrolled.ca_cert_pem.as_bytes())?;

    // Standard deployments pair enroll(:8444) with the agent API(:8443).
    // Non-standard ports: operator edits config.toml.
    let run_port = if port == DEFAULT_ENROLL_PORT {
        DEFAULT_AGENT_PORT
    } else {
        port
    };
    let config = AgentConfig {
        node_url: format!("https://{host}:{run_port}"),
        enroll_url: format!("https://{host}:{port}"),
        agent_id: Some(enrolled.agent_id.0),
        mode: Some(enrolled.mode.as_str().to_string()),
        poll_interval_secs: enrolled.poll_interval_secs,
        policy_hash: PolicyEngine::from_default()
            .map(|p| p.hash().to_string())
            .unwrap_or_default(),
        ca_pin_sha256: format!("sha256:{pin}"),
        enrolled_at: Some(chrono::Utc::now()),
    };
    config.save(dir)?;

    // Seed state.json with the expiry of the cert we were just issued. run.rs
    // schedules renewal from it, and this is the only moment the node tells us
    // — a renewal is most of a year away, and without it the first cert would
    // fall back to the age heuristic the field exists to retire.
    let mut state = AgentState::new(
        enrolled.agent_id.0,
        enrolled.poll_interval_secs,
        config.policy_hash.clone(),
    );
    state.cert_not_after = enrolled.cert_not_after;
    state.save(dir)?;

    println!("enrolled successfully");
    println!("  agent_id:        {}", enrolled.agent_id);
    println!("  mode:            {}", enrolled.mode);
    println!("  poll interval:   {}s", enrolled.poll_interval_secs);
    println!("  node (mTLS):     {}", config.node_url);
    println!("  CA fingerprint:  sha256:{ca_fp}  (verified against pin)");
    println!("  state dir:       {}", dir.display());
    Ok(())
}

/// `sha256:<64 hex chars>` -> normalized lowercase hex.
fn parse_ca_pin(pin: &str) -> Result<String> {
    let hex_part = pin
        .strip_prefix("sha256:")
        .context("--ca-pin must look like sha256:<hex>")?;
    let hex_part = hex_part.trim().to_ascii_lowercase();
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("--ca-pin must be sha256:<64 hex chars>, got {pin:?}");
    }
    Ok(hex_part)
}

fn sha256_hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Full WebPki path validation of the recorded TLS peer chain against the
/// pinned CA (defense in depth on top of the pin check; see module docs).
fn verify_recorded_chain(
    verifier: &RecordingVerifier,
    ca_der: &CertificateDer<'static>,
    host: &str,
) -> Result<()> {
    let chain = verifier.recorded();
    let (leaf, intermediates) = chain
        .split_first()
        .context("TLS peer presented no certificates")?;
    let mut roots = RootCertStore::empty();
    roots
        .add(ca_der.clone())
        .context("adding CA to root store")?;
    let webpki = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .build()
    .context("building chain verifier")?;
    let server_name = ServerName::try_from(host.to_string()).context("invalid server name")?;
    webpki
        .verify_server_cert(leaf, intermediates, &server_name, &[], UnixTime::now())
        .context("peer chain validation against pinned CA")?;
    Ok(())
}

/// Accepts ANY server certificate during the enrollment handshake and
/// records the presented chain for post-hoc validation against the CA pin.
/// Only ever used for enrollment; see the module-level security discussion.
#[derive(Debug, Default)]
struct RecordingVerifier {
    chain: Mutex<Vec<CertificateDer<'static>>>,
}

impl RecordingVerifier {
    fn recorded(&self) -> Vec<CertificateDer<'static>> {
        self.chain.lock().expect("verifier mutex").clone()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.clone().into_owned()];
        chain.extend(intermediates.iter().map(|c| c.clone().into_owned()));
        *self.chain.lock().expect("verifier mutex") = chain;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn enroll_tls_config() -> (Arc<rustls::ClientConfig>, Arc<RecordingVerifier>) {
    let verifier = Arc::new(RecordingVerifier::default());
    let mut config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .expect("TLS protocol versions")
    .dangerous()
    .with_custom_certificate_verifier(verifier.clone())
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(config), verifier)
}

/// Split `https://host[:port]` (or bare `host[:port]`) into (host, port).
/// IPv6 literals are not supported in v1.
fn parse_node_url(url: &str, default_port: u16) -> Result<(String, u16)> {
    let u = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url)
        .trim_end_matches('/');
    let u = u.split('/').next().unwrap_or(u);
    match u.split_once(':') {
        Some((host, port)) => Ok((
            host.to_string(),
            port.parse()
                .with_context(|| format!("invalid port in {url:?}"))?,
        )),
        None => Ok((u.to_string(), default_port)),
    }
}

// ------------------------------------------------------------ minimal HTTP/1.1

#[derive(Debug)]
struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

/// One blocking-free HTTP/1.1 POST over TLS with `Connection: close`;
/// reads the response to EOF. Handles Content-Length and chunked bodies.
async fn http_post_json(
    host: &str,
    port: u16,
    path: &str,
    json: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<RawResponse> {
    tokio::time::timeout(
        ENROLL_TIMEOUT,
        http_post_json_inner(host, port, path, json, tls),
    )
    .await
    .context("enroll request timed out")?
}

async fn http_post_json_inner(
    host: &str,
    port: u16,
    path: &str,
    json: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<RawResponse> {
    let tcp = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("connecting to {host}:{port}"))?;
    let server_name =
        ServerName::try_from(host.to_string()).with_context(|| format!("invalid host {host:?}"))?;
    let mut stream = TlsConnector::from(tls)
        .connect(server_name, tcp)
        .await
        .context("TLS handshake")?;

    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         User-Agent: ainguard-agent/{}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        env!("CARGO_PKG_VERSION"),
        json.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(json.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .context("reading response")?;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<RawResponse> {
    let head_end = find_subsequence(raw, b"\r\n\r\n")
        .context("malformed HTTP response: no header terminator")?;
    let head = std::str::from_utf8(&raw[..head_end]).context("response head is not UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("empty response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed status line {status_line:?}"))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let rest = &raw[head_end + 4..];
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        dechunk(rest)?
    } else if let Some((_, v)) = headers.iter().find(|(k, _)| k == "content-length") {
        let n: usize = v.parse().context("bad Content-Length")?;
        if rest.len() < n {
            bail!("truncated body: got {} bytes, want {n}", rest.len());
        }
        rest[..n].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(RawResponse { status, body })
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end =
            find_subsequence(data, b"\r\n").context("chunked body: missing chunk-size line")?;
        let size_line =
            std::str::from_utf8(&data[..line_end]).context("chunk size is not UTF-8")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("bad chunk size {size_line:?}"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break; // trailers ignored; Connection: close ends the message
        }
        if data.len() < size + 2 {
            bail!("chunked body truncated mid-chunk");
        }
        out.extend_from_slice(&data[..size]);
        if data[size..].starts_with(b"\r\n") {
            data = &data[size + 2..];
        } else {
            bail!("chunked body: missing CRLF after chunk data");
        }
    }
    Ok(out)
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_parsing() {
        let good = format!("sha256:{}", "ab".repeat(32));
        assert_eq!(parse_ca_pin(&good).unwrap(), "ab".repeat(32));
        assert!(parse_ca_pin("md5:abcd").is_err());
        assert!(parse_ca_pin("sha256:xyz").is_err());
        assert!(parse_ca_pin("sha256:abcd").is_err());
    }

    #[test]
    fn url_parsing() {
        assert_eq!(
            parse_node_url("https://node.example:8444", 8444).unwrap(),
            ("node.example".to_string(), 8444)
        );
        assert_eq!(
            parse_node_url("node.example", 8444).unwrap(),
            ("node.example".to_string(), 8444)
        );
        assert_eq!(
            parse_node_url("https://10.0.0.5:9443/", 8444).unwrap(),
            ("10.0.0.5".to_string(), 9443)
        );
        assert!(parse_node_url("https://node:notaport", 8444).is_err());
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}EXTRA";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, b"{\"ok\":true}");
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"wikipedia");
    }

    #[test]
    fn rejects_truncated_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert!(parse_http_response(raw).is_err());
    }
}
