//! Operator-CLI integration tests for `ainguard-node`.
//!
//! Everything here runs the real binary against a scratch directory and needs
//! no database and no network. The tests that do need Postgres live in
//! `loop.rs` and skip themselves unless `AINGUARD_TEST_DATABASE_URL` is set.
//!
//! Run with:
//!     cargo test --release -p ainguard-node --test cli

mod common;

use common::*;

// ------------------------------------------------------------- argument handling

#[test]
fn help_lists_the_whole_operator_surface() {
    let tmp = TempDir::new("help");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).arg("--help"));

    assert_eq!(r.code, 0, "`--help` should exit 0; stderr:\n{}", r.stderr);
    for sub in [
        "serve",
        "migrate",
        "ca",
        "key",
        "agents",
        "approvals",
        "approve",
        "reject",
        "session",
        "context",
        "audit",
        "instructions",
    ] {
        assert!(
            r.stdout.contains(sub),
            "`--help` never mentions `{sub}`; output was:\n{}",
            r.stdout
        );
    }
}

#[test]
fn running_with_no_subcommand_is_a_usage_error() {
    let tmp = TempDir::new("noargs");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(&mut node_cmd(&cfg));

    assert_ne!(r.code, 0, "a bare invocation must not succeed");
    assert!(
        r.stderr.contains("Usage"),
        "expected clap usage on stderr, got:\n{}",
        r.stderr
    );
}

#[test]
fn an_unknown_subcommand_is_rejected() {
    let tmp = TempDir::new("unknown");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).arg("frobnicate"));

    assert_ne!(r.code, 0);
    assert!(
        r.stderr.contains("frobnicate"),
        "the error should name the bad subcommand, got:\n{}",
        r.stderr
    );
}

#[test]
fn version_is_reported() {
    let tmp = TempDir::new("version");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).arg("--version"));

    assert_eq!(r.code, 0, "stderr:\n{}", r.stderr);
    assert!(r.stdout.contains("ainguard-node"), "got:\n{}", r.stdout);
}

#[test]
fn ca_help_lists_its_subcommands() {
    let tmp = TempDir::new("cahelp");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).args(["ca", "--help"]));

    assert_eq!(r.code, 0, "stderr:\n{}", r.stderr);
    for sub in ["init", "fingerprint", "reissue-server"] {
        assert!(
            r.stdout.contains(sub),
            "`ca --help` omits {sub}:\n{}",
            r.stdout
        );
    }
}

#[test]
fn a_missing_config_file_is_reported_with_its_path() {
    let tmp = TempDir::new("badcfg");
    let missing = tmp.join("does-not-exist.toml");
    let r = run(node_cmd(&missing).args(["ca", "fingerprint"]));

    assert_ne!(r.code, 0);
    assert!(
        r.all().contains("does-not-exist.toml"),
        "the error must name the file it could not read, got:\n{}",
        r.all()
    );
}

#[test]
fn ca_init_demands_at_least_one_san() {
    let tmp = TempDir::new("nosan");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).args(["ca", "init"]));

    assert_ne!(r.code, 0, "`ca init` without --san must not run");
    assert!(
        r.stderr.contains("--san"),
        "the error should point at --san, got:\n{}",
        r.stderr
    );
}

#[test]
fn ca_reissue_server_demands_at_least_one_san() {
    let tmp = TempDir::new("rsnosan");
    let cfg = write_node_config(tmp.path(), &tmp.join("ca"), "");
    let r = run(node_cmd(&cfg).args(["ca", "reissue-server"]));

    assert_ne!(r.code, 0);
    assert!(r.stderr.contains("--san"), "got:\n{}", r.stderr);
}

// -------------------------------------------------------------- CA round trip

#[test]
fn ca_init_writes_a_locked_down_ca_and_prints_the_pin() {
    let tmp = TempDir::new("cainit");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let r = run(node_cmd(&cfg).args([
        "ca",
        "init",
        "--san",
        "DNS:localhost",
        "--san",
        "IP:127.0.0.1",
    ]));
    assert_eq!(r.code, 0, "ca init failed:\n{}", r.all());

    for f in ["ca.key", "ca.crt", "server.key", "server.crt"] {
        assert!(ca_dir.join(f).is_file(), "ca init did not write {f}");
    }

    #[cfg(unix)]
    {
        // Private material must be owner-only: these are the fleet's trust root
        // and the node's identity.
        assert_eq!(
            mode_of(&ca_dir.join("ca.key")),
            0o600,
            "ca.key must be 0600"
        );
        assert_eq!(
            mode_of(&ca_dir.join("server.key")),
            0o600,
            "server.key must be 0600"
        );
        assert_eq!(mode_of(&ca_dir.join("ca.crt")), 0o644);
        assert_eq!(mode_of(&ca_dir.join("server.crt")), 0o644);
    }

    let pin = parse_pin(&r.stdout).expect("ca init must print a ca-pin");
    assert!(
        r.stdout.contains("BACK UP"),
        "ca init must tell the operator to take the key offline:\n{}",
        r.stdout
    );

    // `fingerprint` must agree with the pin printed at init — agents pin this
    // value, so a mismatch means every enrollment fails.
    let f = run(node_cmd(&cfg).args(["ca", "fingerprint"]));
    assert_eq!(f.code, 0, "ca fingerprint failed:\n{}", f.all());
    assert_eq!(
        f.stdout.trim(),
        pin,
        "ca fingerprint must print exactly the pin from ca init"
    );
}

#[test]
fn ca_init_accepts_bare_dns_and_bare_ip_sans() {
    let tmp = TempDir::new("bareSan");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let r = run(node_cmd(&cfg).args(["ca", "init", "--san", "localhost", "--san", "127.0.0.1"]));
    assert_eq!(r.code, 0, "bare SANs should be accepted:\n{}", r.all());
    assert!(ca_dir.join("server.crt").is_file());
}

#[test]
fn ca_init_refuses_to_overwrite_an_existing_ca() {
    let tmp = TempDir::new("caoverwrite");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let first = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:localhost"]));
    assert_eq!(first.code, 0, "{}", first.all());
    let key_before = std::fs::read(ca_dir.join("ca.key")).unwrap();

    let second = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:localhost"]));
    assert_ne!(
        second.code, 0,
        "a second ca init must not silently re-key the fleet"
    );
    assert!(
        second.all().contains("refusing to overwrite"),
        "expected a refusal, got:\n{}",
        second.all()
    );
    assert_eq!(
        std::fs::read(ca_dir.join("ca.key")).unwrap(),
        key_before,
        "the refusal must leave the existing CA untouched"
    );
}

#[test]
fn ca_init_with_an_invalid_san_leaves_no_half_built_ca() {
    let tmp = TempDir::new("badsan");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    // A SAN that cannot be encoded as an X.509 dNSName. (Note that rcgen is
    // permissive about DNS syntax — only the encoding itself is rejected.)
    let r = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:höst.example"]));
    assert_ne!(r.code, 0, "an unencodable SAN must fail:\n{}", r.all());
    assert!(
        !ca_dir.join("ca.key").exists() && !ca_dir.join("ca.crt").exists(),
        "a failed ca init must not leave CA material behind — a half-written CA \
         is indistinguishable from a good one to the next operator"
    );
}

/// The SANs above must not be the only ones that survive: a value no client
/// could ever match has to be refused *while the operator is still looking at
/// the command*, not discovered later as every agent's TLS handshake fails.
#[test]
fn ca_init_rejects_sans_that_could_never_validate() {
    for (i, san) in [
        "",
        "DNS:",
        "DNS:not a hostname",
        "DNS:host/name",
        "DNS:..",
        "DNS:*",
        "DNS:a.",
        "DNS:*.*.example.com",
        "IP:not-an-address",
    ]
    .into_iter()
    .enumerate()
    {
        let tmp = TempDir::new(&format!("badsan{i}"));
        let ca_dir = tmp.join("ca");
        let cfg = write_node_config(tmp.path(), &ca_dir, "");

        let r = run(node_cmd(&cfg).args(["ca", "init", "--san", san]));
        assert_ne!(r.code, 0, "`--san {san}` must be refused:\n{}", r.all());
        assert!(
            r.all().contains("--san"),
            "the refusal of `{san}` must name the flag and show a value that works:\n{}",
            r.all()
        );
        assert!(
            !ca_dir.join("ca.key").exists() && !ca_dir.join("ca.crt").exists(),
            "`--san {san}` was refused only after CA material was already on disk"
        );
    }
}

/// The other half of the contract: names a fleet really uses must go through
/// untouched. Refusing one of these blocks `ca init` for an operator who has
/// done nothing wrong — a worse failure than the bad certificate this
/// validation exists to prevent.
#[test]
fn ca_init_accepts_internal_names_and_wildcards() {
    for (i, san) in [
        "DNS:node1", // a single label, the ordinary fleet case
        "DNS:_service._tcp.internal",
        "DNS:*.internal", // wildcards are legitimate on a server cert
        "DNS:NODE-01.Internal",
        "IP:fd00::1",
    ]
    .into_iter()
    .enumerate()
    {
        let tmp = TempDir::new(&format!("goodsan{i}"));
        let ca_dir = tmp.join("ca");
        let cfg = write_node_config(tmp.path(), &ca_dir, "");

        let r = run(node_cmd(&cfg).args(["ca", "init", "--san", san]));
        assert_eq!(
            r.code,
            0,
            "`--san {san}` is legitimate but was refused:\n{}",
            r.all()
        );
        assert!(
            ca_dir.join("server.crt").is_file(),
            "no server cert for `{san}`"
        );
    }
}

/// `parse_sans` sits on the re-issue path too, where a bad SAN costs more: the
/// new certificate replaces a working one, so a refusal must leave the servers
/// that are already up serving what they served before.
#[test]
fn ca_reissue_server_refuses_a_bad_san_and_keeps_the_old_cert() {
    let tmp = TempDir::new("badreissue");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let init = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:localhost"]));
    assert_eq!(init.code, 0, "{}", init.all());
    let cert_before = std::fs::read(ca_dir.join("server.crt")).unwrap();

    let r = run(node_cmd(&cfg).args(["ca", "reissue-server", "--san", "DNS:not a hostname"]));
    assert_ne!(
        r.code,
        0,
        "a SAN no client can match must not be signed:\n{}",
        r.all()
    );
    assert!(
        r.all().contains("not a hostname") && r.all().contains("--san"),
        "the refusal must quote the bad value and point at --san:\n{}",
        r.all()
    );
    assert_eq!(
        std::fs::read(ca_dir.join("server.crt")).unwrap(),
        cert_before,
        "a refused re-issue must leave the previous server certificate serving"
    );
}

#[test]
fn ca_reissue_server_rotates_the_server_cert_and_spares_the_ca() {
    let tmp = TempDir::new("reissue");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let init = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:localhost"]));
    assert_eq!(init.code, 0, "{}", init.all());
    let pin = parse_pin(&init.stdout).expect("pin");

    let ca_crt_before = std::fs::read(ca_dir.join("ca.crt")).unwrap();
    let ca_key_before = std::fs::read(ca_dir.join("ca.key")).unwrap();
    let server_crt_before = std::fs::read(ca_dir.join("server.crt")).unwrap();

    let re = run(node_cmd(&cfg).args([
        "ca",
        "reissue-server",
        "--san",
        "DNS:node.internal",
        "--san",
        "IP:10.0.0.9",
    ]));
    assert_eq!(re.code, 0, "reissue-server failed:\n{}", re.all());
    assert!(
        re.stdout.contains("re-issued"),
        "expected a re-issue confirmation, got:\n{}",
        re.stdout
    );

    assert_eq!(
        std::fs::read(ca_dir.join("ca.crt")).unwrap(),
        ca_crt_before,
        "reissue-server must not touch the CA certificate"
    );
    assert_eq!(
        std::fs::read(ca_dir.join("ca.key")).unwrap(),
        ca_key_before,
        "reissue-server must not touch the CA private key — enrolled agents stay valid"
    );
    assert_ne!(
        std::fs::read(ca_dir.join("server.crt")).unwrap(),
        server_crt_before,
        "reissue-server must actually produce a new server certificate"
    );

    // The pin agents hold must survive the re-issue.
    let f = run(node_cmd(&cfg).args(["ca", "fingerprint"]));
    assert_eq!(f.code, 0, "{}", f.all());
    assert_eq!(
        f.stdout.trim(),
        pin,
        "the CA pin must be stable across a server-cert re-issue"
    );
}

// ------------------------------------------------------------------ error paths

#[test]
fn fingerprint_without_a_ca_fails_instead_of_inventing_one() {
    let tmp = TempDir::new("noca");
    let ca_dir = tmp.join("ca");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let r = run(node_cmd(&cfg).args(["ca", "fingerprint"]));
    assert_ne!(r.code, 0);
    assert!(
        r.all().contains("ca.crt"),
        "the error should name the missing file, got:\n{}",
        r.all()
    );
}

#[test]
fn reissue_server_without_a_ca_fails() {
    let tmp = TempDir::new("rsnoca");
    let ca_dir = tmp.join("ca");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let r = run(node_cmd(&cfg).args(["ca", "reissue-server", "--san", "DNS:localhost"]));
    assert_ne!(r.code, 0, "there is no CA to re-issue from");
    assert!(!r.all().trim().is_empty(), "the failure must be explained");
}

#[test]
fn a_command_that_needs_the_database_fails_loudly_without_one() {
    // `write_node_config` normally points at a dead port; here the DSN is
    // unusable outright, which fails instantly. (A *reachable-looking* but
    // dead DSN — e.g. a stopped Postgres — takes sqlx's 30s acquire timeout
    // before it errors; the runbook calls that out, and paying 30s here on
    // every CI run buys nothing the fast path does not already prove.)
    let tmp = TempDir::new("nodb");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config_with_dsn(tmp.path(), &ca_dir, "not-a-postgres-dsn", "");

    let r = run(node_cmd(&cfg).args(["agents", "list"]));
    assert_ne!(
        r.code, 0,
        "a DB-backed command must not exit 0 without a database"
    );
    assert!(
        !r.stderr.trim().is_empty(),
        "the failure must say something useful on stderr"
    );
}

#[test]
fn ca_commands_never_touch_the_database() {
    // The CA surface is deliberately DB-free; if that ever changes, `ca init`
    // would stop working during a database outage — exactly when you need it.
    let tmp = TempDir::new("cadb");
    let ca_dir = tmp.join("ca");
    let cfg = write_node_config(tmp.path(), &ca_dir, "");

    let r = run(node_cmd(&cfg).args(["ca", "init", "--san", "DNS:localhost"]));
    assert_eq!(
        r.code,
        0,
        "ca init must work with an unreachable database:\n{}",
        r.all()
    );
}
