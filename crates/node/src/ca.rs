//! The node's certificate authority and cert issuance (rcgen, ECDSA P-256).
//!
//! On-disk layout under `ca_dir`:
//!   ca.key     0600  CA private key (PKCS#8 PEM) — offline backup required
//!   ca.crt     0644  CA certificate (PEM), 10y
//!   server.key 0600  server private key
//!   server.crt 0644  server certificate (PEM), 2y, SANs chosen at init

use anyhow::{Context, Result, anyhow, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pub cert_pem: String,
}

pub struct ServerCredentials {
    pub cert_pem: String,
    pub key_pem: String,
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

impl Ca {
    /// Create a brand-new CA + server cert under `dir`. Refuses to overwrite.
    pub fn init(dir: &Path, sans: &[String]) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let paths = [dir.join("ca.key"), dir.join("ca.crt")];
        if paths.iter().any(|p| p.exists()) {
            bail!(
                "{} already contains a CA; refusing to overwrite (delete it first if you \
                 really mean it — this invalidates every enrolled agent)",
                dir.display()
            );
        }

        // CA
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "AInguard node CA");
            dn.push(DnType::OrganizationName, "AInguard");
            dn
        };
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params.not_before = now() - Duration::days(1);
        ca_params.not_after = now() + Duration::days(3650);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca = Ca {
            issuer: Issuer::new(ca_params, ca_key),
            cert_pem: ca_cert.pem(),
        };

        // Server cert
        let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut server_params = CertificateParams::new(Vec::<String>::new())?;
        server_params.subject_alt_names = parse_sans(sans)?;
        server_params.is_ca = IsCa::NoCa;
        server_params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "AInguard node server");
            dn
        };
        server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server_params.not_before = now() - Duration::days(1);
        server_params.not_after = now() + Duration::days(730);
        let server_cert = server_params.signed_by(&server_key, &ca.issuer)?;

        write_private(
            &dir.join("ca.key"),
            ca.issuer.key().serialize_pem().as_bytes(),
        )?;
        write_pub(&dir.join("ca.crt"), ca.cert_pem.as_bytes())?;
        write_private(
            &dir.join("server.key"),
            server_key.serialize_pem().as_bytes(),
        )?;
        write_pub(&dir.join("server.crt"), server_cert.pem().as_bytes())?;
        Ok(())
    }

    /// Load an existing CA from `dir`.
    pub fn load(dir: &Path) -> Result<Ca> {
        let cert_pem = fs::read_to_string(dir.join("ca.crt")).context("reading ca.crt")?;
        let key_pem = fs::read_to_string(dir.join("ca.key")).context("reading ca.key")?;
        let key = KeyPair::from_pem(&key_pem).context("parsing ca.key")?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).context("parsing ca.crt")?;
        Ok(Ca { issuer, cert_pem })
    }

    pub fn server_credentials(dir: &Path) -> Result<ServerCredentials> {
        Ok(ServerCredentials {
            cert_pem: fs::read_to_string(dir.join("server.crt")).context("reading server.crt")?,
            key_pem: fs::read_to_string(dir.join("server.key")).context("reading server.key")?,
        })
    }

    /// sha256 of the CA cert DER — the value operators pass to
    /// `agent enroll --ca-pin sha256:<hex>`.
    /// Computed from the actual `ca.crt` PEM stored on disk / in self.cert_pem.
    pub fn fingerprint(&self) -> Result<String> {
        let blocks = pem::parse_many(&self.cert_pem).context("parsing CA cert PEM")?;
        for block in blocks {
            if block.tag() == "CERTIFICATE" {
                return Ok(hex(&Sha256::digest(block.contents())));
            }
        }
        anyhow::bail!("no CERTIFICATE block found in CA cert PEM")
    }

    /// Sign an agent CSR: CN is overridden to the node-assigned agent UUID,
    /// validity 1 year, not_before backdated 24h (assets may lack RTCs).
    /// Returns (cert PEM, sha256 of cert DER, not_after).
    pub fn sign_agent_csr(
        &self,
        csr_pem: &str,
        agent_id: uuid::Uuid,
    ) -> Result<(String, Vec<u8>, chrono::DateTime<chrono::Utc>)> {
        let mut csr =
            CertificateSigningRequestParams::from_pem(csr_pem).context("parsing agent CSR")?;
        csr.params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, agent_id.to_string());
            dn
        };
        csr.params.is_ca = IsCa::NoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.not_before = now() - Duration::days(1);
        let not_after = now() + Duration::days(365);
        csr.params.not_after = not_after;
        let cert = csr.signed_by(&self.issuer).context("signing agent cert")?;
        let fingerprint = Sha256::digest(cert.der()).to_vec();
        let pem = cert.pem();
        let not_after_chrono =
            chrono::DateTime::<chrono::Utc>::from_timestamp(not_after.unix_timestamp(), 0)
                .context("not_after conversion")?;
        Ok((pem, fingerprint, not_after_chrono))
    }

    /// Re-sign for renewal: same flow, the caller persists the new fingerprint.
    pub fn renew_agent_cert(
        &self,
        csr_pem: &str,
        agent_id: uuid::Uuid,
    ) -> Result<(String, Vec<u8>, chrono::DateTime<chrono::Utc>)> {
        self.sign_agent_csr(csr_pem, agent_id)
    }
}

/// Parse `--san` values into rcgen SAN types. `IP:1.2.3.4` and bare IPs
/// become `SanType::IpAddress` (rustls validates IP URLs against these);
/// everything else becomes a DNS name.
///
/// Values are checked here, not by rcgen: rcgen refuses only a name it cannot
/// *encode*, so `--san DNS:not a hostname`, `--san DNS:..` or `--san DNS:*`
/// would be signed into the server certificate behind a cheerful "CA
/// initialized", and the operator would learn about it much later — as every
/// agent's TLS handshake failing against a name no client can match. See
/// `validate_dns_san` for what is accepted.
pub fn parse_sans(sans: &[String]) -> Result<Vec<SanType>> {
    let mut out = Vec::with_capacity(sans.len());
    for san in sans {
        if let Some(rest) = san.strip_prefix("IP:") {
            // An explicit `IP:` promises an address. Falling through to a DNS
            // name — as this once did — turns a typo like `IP:10.0.0.256` into
            // a certificate that looks fine and cannot be validated.
            let ip = rest.parse::<std::net::IpAddr>().map_err(|_| {
                anyhow!(
                    "`--san {san}` is not an IP address — the `IP:` prefix wants a literal \
                     address; write `IP:10.0.0.1` or `IP:fd00::1`, or `DNS:{rest}` for a hostname"
                )
            })?;
            out.push(SanType::IpAddress(ip));
            continue;
        }
        let clean = san.strip_prefix("DNS:").unwrap_or(san);
        if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
            out.push(SanType::IpAddress(ip));
        } else {
            validate_dns_san(san, clean)?;
            out.push(SanType::DnsName(clean.try_into()?));
        }
    }
    Ok(out)
}

/// Appended to every SAN refusal: the operator has to be told what to type
/// instead, or the error just moves the failure to the next attempt.
const SAN_HINT: &str =
    "pass `--san DNS:node.internal`, `--san DNS:*.example.com` or `--san IP:10.0.0.1`";

/// Refuse a DNS name that could never match in a TLS handshake.
///
/// Deliberately permissive. This runs on the path that mints the certificate
/// every agent pins, so a wrongly refused name stops an operator from bringing
/// a node up at all — a worse failure than the bad certificate it prevents.
/// Unusual-but-real internal names (a single label, underscores, uppercase,
/// digits, hyphens, punycode) are therefore accepted; only names that no
/// client could ever match are rejected. `raw` is the operator's original
/// `--san` value, quoted back so the offending argument is identifiable.
fn validate_dns_san(raw: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("`--san {raw}` is empty — {SAN_HINT}");
    }
    if let Some(c) = name.chars().find(|c| !c.is_ascii()) {
        bail!(
            "`--san {raw}` contains a non-ASCII character (U+{:04X}) — an X.509 dNSName is \
             ASCII, so use the punycode form (`xn--…`); {SAN_HINT}",
            c as u32
        );
    }
    if let Some(c) = name
        .chars()
        .find(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        let shown = if c == ' ' {
            "a space".to_string()
        } else {
            format!("U+{:04X}", c as u32)
        };
        bail!(
            "`--san {raw}` contains {shown} — a DNS name cannot contain whitespace or control \
             characters; {SAN_HINT}"
        );
    }
    if name.len() > 253 {
        bail!(
            "`--san {raw}` is {} bytes long — a DNS name is at most 253 octets, labels and dots \
             included; {SAN_HINT}",
            name.len()
        );
    }

    let labels: Vec<&str> = name.split('.').collect();
    for (i, label) in labels.iter().enumerate() {
        if label.is_empty() {
            let what = if i == 0 {
                "a leading dot"
            } else if i + 1 == labels.len() {
                "a trailing dot"
            } else {
                "two dots in a row"
            };
            bail!(
                "`--san {raw}` has an empty label ({what}) — a dot must join two non-empty \
                 labels; {SAN_HINT}"
            );
        }
        if label.len() > 63 {
            bail!(
                "`--san {raw}` has a label of {} bytes — a DNS label is at most 63 octets; \
                 {SAN_HINT}",
                label.len()
            );
        }
        if let Some(bad) = label
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '*'))
        {
            bail!(
                "`--san {raw}` contains `{bad}`, which cannot appear in a DNS name — a label \
                 holds letters, digits, `-`, `_` and a leading `*`; {SAN_HINT}"
            );
        }
        if label.contains('*') && !(i == 0 && *label == "*") {
            bail!(
                "`--san {raw}` uses `*` as something other than a whole leftmost label — only \
                 `*.<domain>` (e.g. `*.example.com`) is ever matched by a client; {SAN_HINT}"
            );
        }
    }
    if labels.len() == 1 && labels[0] == "*" {
        bail!(
            "`--san {raw}` is a lone `*` — a wildcard needs a domain to sit on, as in \
             `*.example.com`; {SAN_HINT}"
        );
    }
    Ok(())
}

/// Re-issue just the server certificate with the given SANs, using the
/// existing CA. Does not touch the CA key/cert, so enrolled agents stay
/// valid — this is the server-cert rotation path after `ca init`.
pub fn reissue_server(dir: &Path, sans: &[String]) -> Result<()> {
    let ca = Ca::load(dir)?;
    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut server_params = CertificateParams::new(Vec::<String>::new())?;
    server_params.subject_alt_names = parse_sans(sans)?;
    server_params.is_ca = IsCa::NoCa;
    server_params.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "AInguard node server");
        dn
    };
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.not_before = now() - Duration::days(1);
    server_params.not_after = now() + Duration::days(730);
    let server_cert = server_params.signed_by(&server_key, &ca.issuer)?;
    write_private(
        &dir.join("server.key"),
        server_key.serialize_pem().as_bytes(),
    )?;
    write_pub(&dir.join("server.crt"), server_cert.pem().as_bytes())?;
    Ok(())
}

fn write_private(path: &PathBuf, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn write_pub(path: &PathBuf, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn parsed(sans: &[&str]) -> Vec<SanType> {
        let owned: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
        parse_sans(&owned).unwrap_or_else(|e| panic!("expected {sans:?} to parse, got: {e}"))
    }

    fn dns_names(sans: &[&str]) -> Vec<String> {
        parsed(sans)
            .into_iter()
            .filter_map(|s| match s {
                SanType::DnsName(n) => Some(n.as_str().to_string()),
                _ => None,
            })
            .collect()
    }

    fn ip_addrs(sans: &[&str]) -> Vec<IpAddr> {
        parsed(sans)
            .into_iter()
            .filter_map(|s| match s {
                SanType::IpAddress(ip) => Some(ip),
                _ => None,
            })
            .collect()
    }

    /// The error message for a value that must be refused, or a panic if it
    /// was accepted.
    fn refusal(san: &str) -> String {
        match parse_sans(&[san.to_string()]) {
            Ok(_) => panic!("`{san}` must be refused, but parse_sans accepted it"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn parses_the_forms_operators_already_use() {
        // Behaviour that predates the validation, and that CI and the runbook
        // depend on: bare names, prefixed names, and the multi-SAN form.
        assert_eq!(dns_names(&["DNS:localhost"]), vec!["localhost"]);
        assert_eq!(dns_names(&["localhost"]), vec!["localhost"]);
        assert_eq!(dns_names(&["DNS:node.internal"]), vec!["node.internal"]);
        assert_eq!(
            dns_names(&["DNS:localhost", "IP:127.0.0.1"]),
            vec!["localhost"]
        );
        assert_eq!(
            ip_addrs(&["IP:127.0.0.1", "127.0.0.1", "IP:fd00::1"]),
            vec![
                IpAddr::from([127, 0, 0, 1]),
                IpAddr::from([127, 0, 0, 1]),
                "fd00::1".parse::<IpAddr>().unwrap(),
            ]
        );
        // A bare address stays an address even under a `DNS:` prefix — that
        // fall-through predates this check and is left alone.
        assert_eq!(
            ip_addrs(&["DNS:10.0.0.1"]),
            vec![IpAddr::from([10, 0, 0, 1])]
        );
        assert!(dns_names(&["DNS:10.0.0.1"]).is_empty());
    }

    #[test]
    fn accepts_unusual_but_legitimate_internal_names() {
        // Every one of these is a real name somewhere. Refusing one would stop
        // an operator from bringing a node up, which is the worse outcome.
        for name in [
            "node1", // single label: the common fleet case
            "localhost",
            "NODE-01.Internal",       // uppercase and hyphens
            "123.example.com",        // leading digits
            "-hyphen-first.internal", // RFC 1123 allows it
            "hyphen-last-.internal",
            "_service._tcp.internal",  // internal DNS is full of underscores
            "xn--hst-9ja.example.com", // punycode for a non-ASCII name
            "*.example.com",           // wildcard
            "*.internal",
            "*.sub.example.com",
            "a.b.c.d.e.f",
        ] {
            assert_eq!(
                dns_names(&[name]),
                vec![name.to_string()],
                "`{name}` is legitimate and must stay usable"
            );
        }

        // Boundaries: 63 octets is the longest label, 253 the longest name.
        let long_label = format!("{}.internal", "a".repeat(63));
        assert_eq!(dns_names(&[&long_label]), vec![long_label.clone()]);
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(61)
        );
        assert_eq!(longest.len(), 253);
        assert_eq!(dns_names(&[&longest]), vec![longest.clone()]);
    }

    #[test]
    fn rejects_sans_that_could_never_validate() {
        let mut cases: Vec<(String, &str)> = vec![
            // Nothing at all.
            ("".into(), "is empty"),
            ("DNS:".into(), "is empty"),
            // Whitespace: never matches, and rcgen would encode it happily.
            ("   ".into(), "a space"),
            ("\tDNS:node.internal".into(), "U+0009"),
            ("not a hostname".into(), "a space"),
            ("DNS:not a hostname".into(), "a space"),
            // Characters no DNS name can contain.
            ("DNS:host/name".into(), "contains `/`"),
            ("DNS:a:b.example.com".into(), "contains `:`"),
            ("DNS:172.16.0.1:8444".into(), "contains `:`"),
            // Empty labels.
            ("DNS:..".into(), "empty label"),
            ("DNS:.".into(), "leading dot"),
            ("DNS:.a".into(), "leading dot"),
            ("DNS:a.".into(), "trailing dot"),
            ("DNS:a..b".into(), "empty label"),
            ("DNS:*.".into(), "trailing dot"),
            // Wildcards outside the one position a client matches.
            ("DNS:*".into(), "lone `*`"),
            ("DNS:*a.example.com".into(), "leftmost"),
            ("DNS:a*b.example.com".into(), "leftmost"),
            ("DNS:a.*.example.com".into(), "leftmost"),
            ("DNS:*.*.example.com".into(), "leftmost"),
            // Non-ASCII cannot even be encoded as a dNSName.
            ("DNS:höst.example".into(), "non-ASCII"),
            // `IP:` is a promise that an address follows.
            ("IP:".into(), "is not an IP address"),
            ("IP:not.an.ip".into(), "is not an IP address"),
            ("IP:10.0.0.256".into(), "is not an IP address"),
        ];
        // One octet over each limit, and one octet inside it is accepted above.
        cases.push((format!("{}.example.com", "a".repeat(64)), "at most 63"));
        cases.push((format!("{}.example.com", "a".repeat(250)), "at most 253"));

        for (san, expected) in &cases {
            let msg = refusal(san);
            assert!(
                msg.contains(expected),
                "`{san}` was refused without saying {expected:?}:\n{msg}"
            );
            // Whatever the reason, the message points at the argument and at
            // values that would have worked.
            assert!(
                msg.contains("--san"),
                "the refusal for `{san}` must name the flag:\n{msg}"
            );
        }
    }
}
