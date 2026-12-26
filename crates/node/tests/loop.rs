//! End-to-end control-loop integration tests for `ainguard-node`.
//!
//! These drive a real node process over real TLS and a real Postgres —
//! enroll → checkin → dispatch → result → operator view. They are gated on
//! `AINGUARD_TEST_DATABASE_URL`; without it every test prints a skip notice and
//! returns green, so CI without a database service still passes.
//!
//! Run with:
//!     AINGUARD_TEST_DATABASE_URL=postgres://ainguard:ainguard@127.0.0.1:5432/ainguard \
//!         cargo test --release -p ainguard-node --test loop
//!
//! The database is assumed to be the operator's test database: the suite only
//! ever creates agents it then deletes, and never truncates anything.

mod common;

use common::*;

use ainguard_common::protocol::{
    CHECKIN_PATH, CheckinRequest, CheckinResponse, ENROLL_PATH, EnrollRequest, EnrollResponse,
    PROTOCOL_VERSION, RESULTS_PATH, ResultAck, ResultSubmission,
};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, ServerName,
};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// --------------------------------------------------------------- server guard

/// A `ainguard-node serve` child that is killed when the test ends, panic or not.
struct Server {
    child: Child,
    log: PathBuf,
}

impl Server {
    fn spawn(config: &Path, log: PathBuf) -> Self {
        let bin = assert_cmd::cargo::cargo_bin("ainguard-node");
        let out = std::fs::File::create(&log).expect("create serve log");
        let err = out.try_clone().expect("clone serve log handle");
        let child = StdCommand::new(bin)
            .arg("--config")
            .arg(config)
            .arg("serve")
            .stdout(out)
            .stderr(err)
            .spawn()
            .expect("spawn ainguard-node serve");
        Self { child, log }
    }

    fn log_tail(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ------------------------------------------------------------------ TLS glue

fn pem_first_cert(pem_text: &str) -> CertificateDer<'static> {
    for block in pem::parse_many(pem_text).expect("parse PEM") {
        if block.tag() == "CERTIFICATE" {
            return CertificateDer::from(block.into_contents());
        }
    }
    panic!("no CERTIFICATE block in PEM");
}

fn pem_first_key(pem_text: &str) -> PrivateKeyDer<'static> {
    for block in pem::parse_many(pem_text).expect("parse PEM") {
        match block.tag() {
            "PRIVATE KEY" => {
                return PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(block.into_contents()));
            }
            "EC PRIVATE KEY" => {
                return PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(block.into_contents()));
            }
            _ => {}
        }
    }
    panic!("no private key block in PEM");
}

fn roots(ca_pem: &str) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    store.add(pem_first_cert(ca_pem)).expect("add CA root");
    store
}

/// Server-authenticated client config (the enrollment listener).
fn server_tls(ca_pem: &str) -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(roots(ca_pem))
        .with_no_client_auth(),
    )
}

/// mTLS client config pinned to the node CA (the agent API listener).
fn client_tls(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Arc<rustls::ClientConfig> {
    Arc::new(
        rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(roots(ca_pem))
        .with_client_auth_cert(vec![pem_first_cert(cert_pem)], pem_first_key(key_pem))
        .expect("client cert/key"),
    )
}

/// Minimal HTTP/1.1 POST over TLS. The response is read to EOF (`Connection:
/// close`), which keeps this to a socket, a handshake and a string split —
/// no HTTP client stack is needed to exercise the wire protocol.
async fn https_post(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    sni: &str,
    path: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let name = ServerName::try_from(sni.to_string()).map_err(|e| format!("bad sni: {e}"))?;
    let mut tls = tokio_rustls::TlsConnector::from(tls)
        .connect(name, stream)
        .await
        .map_err(|e| format!("tls handshake: {e}"))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {sni}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response: {text:?}"))?;
    let status = head
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("no status line in {head:?}"))?
        .parse::<u16>()
        .map_err(|e| format!("bad status: {e}"))?;
    Ok((status, body.to_string()))
}

// -------------------------------------------------------------------- helpers

fn free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

async fn wait_for_port(addr: SocketAddr, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A fresh ECDSA P-256 keypair plus a PKCS#10 CSR for it, exactly what the
/// agent presents at enrollment.
fn make_csr() -> (rcgen::KeyPair, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate key");
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("csr params");
    let csr = params.serialize_request(&key).expect("build CSR");
    (key, csr.pem().expect("CSR PEM"))
}

fn checkin_request(boot_id: &str) -> CheckinRequest {
    CheckinRequest {
        refreshed: None,
        software: None,
        hostname: "itest-host".into(),
        boot_id: boot_id.into(),
        uptime_secs: 42,
        agent_uptime_secs: Some(12),
        system_profile: Some(ainguard_common::protocol::SystemProfile {
            architecture: "test-arch".into(),
            memory_bytes: Some(1024),
            available_memory_bytes: Some(256),
            ..Default::default()
        }),
        pkg_manager: None,
        container: None,
        agent_version: "itest".into(),
        os: "linux".into(),
        protocol_version: PROTOCOL_VERSION,
    }
}

/// Everything the loop needs, torn down (or not) by the caller.
struct Fixture {
    dsn: String,
    tmp: TempDir,
    config: PathBuf,
    ca_pem: String,
    agent_addr: SocketAddr,
    enroll_addr: SocketAddr,
    label: String,
    server: Option<Server>,
    agent_id: Option<uuid::Uuid>,
}

impl Fixture {
    async fn start(tag: &str, dsn: String) -> Self {
        let tmp = TempDir::new(tag);
        let ca_dir = tmp.join("ca");
        let agent_port = free_port();
        let enroll_port = free_port();
        let extra = format!(
            "listen_agent = \"127.0.0.1:{agent_port}\"\n\
             listen_enroll = \"127.0.0.1:{enroll_port}\"\n\
             poll_interval_secs = 2\n\
             planning_poll_secs = 1\n\
             session_interval_secs = 604800\n\
             [llm]\n\
             provider = \"llama\"\n\
             base_url = \"http://127.0.0.1:1\"\n\
             timeout_secs = 2\n"
        );
        let config = write_node_config_with_dsn(tmp.path(), &ca_dir, &dsn, &extra);

        let r = run(node_cmd(&config).arg("migrate"));
        assert_eq!(r.code, 0, "migrate failed:\n{}", r.all());

        let r = run(node_cmd(&config).args([
            "ca",
            "init",
            "--san",
            "DNS:localhost",
            "--san",
            "IP:127.0.0.1",
        ]));
        assert_eq!(r.code, 0, "ca init failed:\n{}", r.all());
        let ca_pem = std::fs::read_to_string(ca_dir.join("ca.crt")).expect("read ca.crt");

        let agent_addr = format!("127.0.0.1:{agent_port}").parse().unwrap();
        let enroll_addr = format!("127.0.0.1:{enroll_port}").parse().unwrap();
        let server = Server::spawn(&config, tmp.join("serve.log"));
        assert!(
            wait_for_port(enroll_addr, Duration::from_secs(20)).await,
            "node never accepted a connection on {enroll_addr}; log:\n{}",
            server.log_tail()
        );

        Self {
            dsn,
            tmp,
            config,
            ca_pem,
            agent_addr,
            enroll_addr,
            label: format!("itest-{tag}-{}", uuid::Uuid::new_v4()),
            server: Some(server),
            agent_id: None,
        }
    }

    /// Delete everything this test created. `agents` cascades to sessions,
    /// instructions and results.
    async fn cleanup(&self) {
        let Ok(pool) = sqlx::PgPool::connect(&self.dsn).await else {
            return;
        };
        if let Some(id) = self.agent_id {
            let _ = sqlx::query("DELETE FROM agents WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await;
        }
        let _ = sqlx::query("DELETE FROM binding_keys WHERE label = $1")
            .bind(&self.label)
            .execute(&pool)
            .await;
        pool.close().await;
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // The server must die before the scratch directory it was told to use.
        self.server = None;
        let _ = &self.tmp;
    }
}

// ----------------------------------------------------------------- the tests

/// enroll → checkin (idle) → dispatch → result → duplicate result → operator
/// view. This is the whole control loop, minus the LLM.
#[tokio::test(flavor = "multi_thread")]
async fn enroll_checkin_dispatch_result_round_trip() {
    const NAME: &str = "enroll_checkin_dispatch_result_round_trip";
    let Some(dsn) = test_dsn(NAME) else { return };

    let mut fx = Fixture::start("loop", dsn).await;

    // --- 1. issue a binding key the way an operator does -------------------
    let r =
        run(node_cmd(&fx.config)
            .args(["key", "create", "--mode", "moderate", "--label", &fx.label]));
    assert_eq!(r.code, 0, "key create failed:\n{}", r.all());
    let binding_key = r
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("binding key (shown once): "))
        .map(|s| s.trim().to_string())
        .expect("key create must print the one-time binding key");
    assert!(binding_key.starts_with("ainguard_"), "got {binding_key:?}");

    // --- 2. enroll over server-TLS ----------------------------------------
    let (client_key, csr_pem) = make_csr();
    let enroll_body = serde_json::to_string(&EnrollRequest {
        binding_key: binding_key.clone(),
        csr_pem,
        hostname: "itest-host".into(),
        agent_version: "itest".into(),
        os: "linux".into(),
        protocol_version: PROTOCOL_VERSION,
    })
    .unwrap();
    let (status, body) = https_post(
        fx.enroll_addr,
        server_tls(&fx.ca_pem),
        "localhost",
        ENROLL_PATH,
        &enroll_body,
    )
    .await
    .expect("enroll request");
    assert_eq!(status, 201, "enroll failed: {body}");
    let enrolled: EnrollResponse = serde_json::from_str(&body).expect("enroll response");
    let agent_id = enrolled.agent_id;
    fx.agent_id = Some(agent_id.0);

    let key_pem = client_key.serialize_pem();
    let tls = client_tls(&fx.ca_pem, &enrolled.agent_cert_pem, &key_pem);

    // --- 3. a fresh agent has no work --------------------------------------
    use ainguard_common::software::{Inventory, Listener, Origin, Report};
    let mut first = checkin_request("itest-boot-1");
    first.software = Some(Report::Snapshot(Inventory {
        listeners: vec![Listener {
            process: "nginx".into(),
            tcp_port: 80,
            origin: Origin::SystemPackage,
            package: Some("nginx".into()),
        }],
        ..Inventory::default()
    }));
    let (status, body) = https_post(
        fx.agent_addr,
        tls.clone(),
        "localhost",
        CHECKIN_PATH,
        &serde_json::to_string(&first).unwrap(),
    )
    .await
    .expect("checkin");
    assert_eq!(status, 200, "checkin failed: {body}");
    assert!(
        matches!(
            serde_json::from_str::<CheckinResponse>(&body).expect("checkin response"),
            CheckinResponse::Idle(_)
        ),
        "a newly enrolled agent must be idle, got: {body}"
    );

    // Process uptime must not be confused with the reported host uptime (42).
    let pool = sqlx::PgPool::connect(&fx.dsn).await.unwrap();
    let uptime: Option<i64> =
        sqlx::query_scalar("SELECT agent_uptime_secs FROM agents WHERE id=$1")
            .bind(agent_id.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(uptime, Some(12));
    let snapshot: (i64, String) = sqlx::query_as(
        "SELECT host_uptime_secs,system_profile->>'architecture' FROM agents WHERE id=$1",
    )
    .bind(agent_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(snapshot, (42, "test-arch".into()));
    for (report, expected) in [
        (Some(Report::Unchanged), Some("nginx".to_owned())),
        (None, None),
    ] {
        first.software = report;
        let (status, _) = https_post(
            fx.agent_addr,
            tls.clone(),
            "localhost",
            CHECKIN_PATH,
            &serde_json::to_string(&first).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        let name: Option<String> = sqlx::query_scalar(
            "SELECT software_inventory #>> '{listeners,0,process}' FROM agents WHERE id=$1",
        )
        .bind(agent_id.0)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(name, expected);
    }
    pool.close().await;

    // --- 4. operator enqueues a command (LLM-free path) --------------------
    let r = run(node_cmd(&fx.config).args([
        "instructions",
        "enqueue",
        &agent_id.to_string(),
        "--cmd",
        "echo itest-ok",
    ]));
    assert_eq!(r.code, 0, "instructions enqueue failed:\n{}", r.all());
    assert!(r.stdout.contains("enqueued"), "got:\n{}", r.stdout);

    // --- 5. the agent's next checkin is handed that command ----------------
    let (status, body) = https_post(
        fx.agent_addr,
        tls.clone(),
        "localhost",
        CHECKIN_PATH,
        &serde_json::to_string(&checkin_request("itest-boot-1")).unwrap(),
    )
    .await
    .expect("checkin");
    assert_eq!(status, 200, "checkin failed: {body}");
    let (instruction_id, idempotency_key, command) =
        match serde_json::from_str::<CheckinResponse>(&body).expect("checkin response") {
            CheckinResponse::Instruction(p) => (p.instruction_id, p.idempotency_key, p.command),
            other => panic!("expected the enqueued instruction, got {other:?}"),
        };
    assert_eq!(command, "echo itest-ok");

    // --- 6. the agent reports the result -----------------------------------
    let submission = ResultSubmission {
        instruction_id,
        idempotency_key,
        exit_code: Some(0),
        timed_out: false,
        stdout: "itest-ok\n".into(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 3,
        reboot_initiated: false,
        agent_boot_id: "itest-boot-1".into(),
        policy_rejected: None,
    };
    let body = serde_json::to_string(&submission).unwrap();
    let (status, resp) = https_post(fx.agent_addr, tls.clone(), "localhost", RESULTS_PATH, &body)
        .await
        .expect("result submission");
    assert_eq!(status, 200, "result submission failed: {resp}");
    let ack: ResultAck = serde_json::from_str(&resp).expect("result ack");
    assert!(ack.ack, "the node must ack a first result: {resp}");
    assert!(!ack.duplicate, "a first result is not a duplicate: {resp}");

    // --- 7. a retried submission is deduplicated, not double-counted -------
    let (status, resp) = https_post(fx.agent_addr, tls.clone(), "localhost", RESULTS_PATH, &body)
        .await
        .expect("duplicate result submission");
    assert_eq!(status, 200, "{resp}");
    let ack: ResultAck = serde_json::from_str(&resp).expect("result ack");
    assert!(
        ack.ack && ack.duplicate,
        "a retried result must be acked as a duplicate: {resp}"
    );

    // --- 8. the operator can see what happened -----------------------------
    let r = run(node_cmd(&fx.config).args(["session", "status", &agent_id.to_string()]));
    assert_eq!(r.code, 0, "session status failed:\n{}", r.all());
    assert!(
        r.stdout.contains("echo itest-ok"),
        "session status must show the executed command:\n{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("completed"),
        "session status must show the instruction completed:\n{}",
        r.stdout
    );

    // --- 9. a binding key is single-use ------------------------------------
    let replay = serde_json::to_string(&EnrollRequest {
        binding_key,
        csr_pem: make_csr().1,
        hostname: "itest-host-2".into(),
        agent_version: "itest".into(),
        os: "windows".into(),
        protocol_version: PROTOCOL_VERSION,
    })
    .unwrap();
    let (status, body) = https_post(
        fx.enroll_addr,
        server_tls(&fx.ca_pem),
        "localhost",
        ENROLL_PATH,
        &replay,
    )
    .await
    .expect("replayed enroll");
    assert_eq!(
        status, 403,
        "a consumed binding key must be refused, got {status}: {body}"
    );

    fx.cleanup().await;
}

/// The agent API is mTLS: a client with no certificate must not get in.
#[tokio::test(flavor = "multi_thread")]
async fn agent_api_refuses_a_client_without_a_certificate() {
    const NAME: &str = "agent_api_refuses_a_client_without_a_certificate";
    let Some(dsn) = test_dsn(NAME) else { return };

    let fx = Fixture::start("mtls", dsn).await;

    let result = https_post(
        fx.agent_addr,
        server_tls(&fx.ca_pem),
        "localhost",
        CHECKIN_PATH,
        &serde_json::to_string(&checkin_request("itest-boot-1")).unwrap(),
    )
    .await;

    match result {
        // Preferred: rustls refuses the handshake outright.
        Err(_) => {}
        // Acceptable if the node ever gains a TLS-level fallback: it must
        // still refuse to treat the caller as an agent.
        Ok((status, body)) => assert!(
            status >= 400,
            "an unauthenticated caller must not reach the agent API, got {status}: {body}"
        ),
    }

    fx.cleanup().await;
}

/// The CA surface must work with the database down — that is exactly when an
/// operator reaches for `ca fingerprint` after a restore.
#[tokio::test(flavor = "multi_thread")]
async fn ca_surface_is_independent_of_the_database() {
    const NAME: &str = "ca_surface_is_independent_of_the_database";
    let Some(dsn) = test_dsn(NAME) else { return };

    // Same fixture (a live database) but the CA commands are run against a
    // config whose database_url points nowhere.
    let fx = Fixture::start("cafree", dsn).await;
    let dead_config = write_node_config_with_dsn(fx.tmp.path(), &fx.tmp.join("ca"), DEAD_DSN, "");

    let r = run(node_cmd(&dead_config).args(["ca", "fingerprint"]));
    assert_eq!(
        r.code,
        0,
        "ca fingerprint must not need the database:\n{}",
        r.all()
    );
    assert!(
        parse_pin(&r.stdout).is_some(),
        "ca fingerprint must still print a pin:\n{}",
        r.stdout
    );

    fx.cleanup().await;
}
