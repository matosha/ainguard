//! rustls ServerConfig builders for the two listeners.

use crate::ca::Ca;
use anyhow::{Context, Result};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use std::path::Path;
use std::sync::Arc;

/// Must be called before any rustls config is built (process-global provider).
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn load_server_cred(dir: &Path) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cred = Ca::server_credentials(dir)?;
    let cert_der = pem_first_cert(&cred.cert_pem).context("server.crt")?;
    let key_der = pem_first_key(&cred.key_pem).context("server.key")?;
    Ok((vec![cert_der], key_der))
}

fn load_ca_der(dir: &Path) -> Result<CertificateDer<'static>> {
    let ca_pem =
        std::fs::read_to_string(dir.join("ca.crt")).context("reading ca.crt for trust roots")?;
    pem_first_cert(&ca_pem).context("ca.crt")
}

/// Agent API listener: client certificate REQUIRED, verified against our CA.
pub fn agent_server_config(dir: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(load_ca_der(dir)?)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .build()
    .context("building client-cert verifier")?;
    let (certs, key) = load_server_cred(dir)?;
    let cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)
    .context("server cert/key")?;
    Ok(Arc::new(cfg))
}

/// Enrollment listener: server-auth TLS only (binding key is the credential).
pub fn enroll_server_config(dir: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let (certs, key) = load_server_cred(dir)?;
    let cfg = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .context("server cert/key")?;
    Ok(Arc::new(cfg))
}

fn pem_blocks(pem_text: &str) -> Result<Vec<pem::Pem>> {
    let blocks: Vec<pem::Pem> =
        pem::parse_many(pem_text).map_err(|e| anyhow::anyhow!("pem parse: {e}"))?;
    Ok(blocks)
}

fn pem_first_cert(pem_text: &str) -> Result<CertificateDer<'static>> {
    for block in pem_blocks(pem_text)? {
        if block.tag() == "CERTIFICATE" {
            return Ok(CertificateDer::from(block.into_contents()));
        }
    }
    anyhow::bail!("no CERTIFICATE block in PEM")
}

fn pem_first_key(pem_text: &str) -> Result<PrivateKeyDer<'static>> {
    for block in pem_blocks(pem_text)? {
        match block.tag() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    block.into_contents(),
                )));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(
                    rustls::pki_types::PrivateSec1KeyDer::from(block.into_contents()),
                ));
            }
            _ => continue,
        }
    }
    anyhow::bail!("no private key block in PEM")
}
