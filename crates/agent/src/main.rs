//! ainguard-agent: the root daemon on a managed asset.
//!
//! `enroll` exchanges a one-time binding key for an mTLS client cert;
//! `run` executes the check-in loop (see run.rs); `status` prints the
//! local enrollment/liveness summary.

mod client;
mod config;
mod echo;
mod enroll;
mod executor;
mod inventory;
mod run;
mod software;
mod state;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "ainguard-agent",
    version,
    about = "AInguard managed-asset agent: enroll once, then serve node-issued instructions over mTLS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// One-time enrollment: swap a binding key for a client certificate.
    Enroll {
        /// Node enrollment URL (server-TLS listener), e.g. https://node:8444
        #[arg(long)]
        node: String,
        /// One-time binding key (ainguard_...)
        #[arg(long)]
        key: String,
        /// Trust anchor: sha256:<hex> of the node CA certificate
        #[arg(long, value_name = "sha256:HEX")]
        ca_pin: String,
        /// State directory
        #[arg(long, default_value = "/etc/ainguard-agent")]
        dir: PathBuf,
        /// Report this hostname instead of the detected one
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Run the check-in loop.
    Run {
        /// State directory
        #[arg(long, default_value = "/etc/ainguard-agent")]
        dir: PathBuf,
        /// Answer instructions from this JSON map instead of executing
        #[arg(long, value_name = "map.json")]
        echo: Option<PathBuf>,
        /// Log commands and report synthetic success without executing
        #[arg(long)]
        dry_run: bool,
        /// Run exactly one check-in iteration, then exit
        #[arg(long)]
        once: bool,
        /// Override the enrolled poll interval (seconds)
        #[arg(long, value_name = "secs")]
        poll_interval: Option<u64>,
    },
    /// Print enrollment + liveness status.
    Status {
        /// State directory
        #[arg(long, default_value = "/etc/ainguard-agent")]
        dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    // Process-global crypto provider: reqwest (rustls-no-provider)
    // panics without one, and rustls config builders default to it.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Enroll {
            node,
            key,
            ca_pin,
            dir,
            hostname,
        } => enroll::enroll(&node, &key, &ca_pin, &dir, hostname).await,
        Commands::Run {
            dir,
            echo,
            dry_run,
            once,
            poll_interval,
        } => {
            run::run_cmd(run::RunOptions {
                dir,
                echo,
                dry_run,
                once,
                poll_interval_override: poll_interval,
            })
            .await
        }
        Commands::Status { dir } => run::status_cmd(&dir),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Install the tracing subscriber.
///
/// `AINGUARD_LOG_FORMAT=json` switches to one JSON object per line, so agent
/// lines can be shipped into a collector that also ingests the node's (the
/// node build compiles the same `json` feature in). Anything else — including
/// an unset variable — keeps the human-readable format: this binary is run by
/// hand during enrollment and on assets where an operator may be reading a
/// terminal, and JSON there is strictly worse.
///
/// Filtering mirrors the node: `RUST_LOG` (via `EnvFilter::try_from_default_env`)
/// when set, otherwise a crate-scoped default so the agent does not drown in
/// hyper/rustls debug output.
fn init_tracing() {
    let json = std::env::var("AINGUARD_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("ainguard_agent=info"));
    if json {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}
