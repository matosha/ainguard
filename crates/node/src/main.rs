mod api;
mod ask_translate;
mod auth;
mod blast;
mod ca;
mod cli;
mod config;
mod db;
mod dispatch;
mod health;
mod intelligence;
mod mitigation;
mod monitoring;
mod planner;
mod prompts;
mod resources;
mod serve;
mod session;
mod software;
mod state;
mod tls;
mod traffic;
mod verification;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ainguard-node", version, about = "AInguard central node")]
struct Cli {
    /// Path to node.toml (defaults to /etc/ainguard-node/node.toml if present).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (agent API + enrollment API + scheduler + sweeper).
    Serve,

    /// Apply database migrations.
    Migrate,

    /// Certificate-authority operations.
    Ca {
        #[command(subcommand)]
        cmd: CaCmd,
    },

    /// Binding-key operations.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },

    /// Agent inventory and lifecycle.
    Agents {
        #[command(subcommand)]
        cmd: AgentsCmd,
    },

    /// List instructions awaiting operator approval.
    Approvals,

    /// Approve a held instruction.
    Approve {
        id: uuid::Uuid,
        #[arg(long)]
        note: Option<String>,
    },

    /// Reject a held instruction; the planner replans with your note.
    Reject {
        id: uuid::Uuid,
        #[arg(long)]
        note: String,
    },

    /// Session inspection and control.
    Session {
        #[command(subcommand)]
        cmd: SessionCmd,
    },

    /// Show an agent's LLM-built context frame.
    Context { agent: String },

    /// Show the audit log.
    Audit {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, default_value = "50")]
        limit: i64,
    },

    /// Enqueue a manual one-shot instruction (LLM-free loop testing).
    Instructions {
        #[command(subcommand)]
        cmd: InstructionsCmd,
    },
}

#[derive(Subcommand)]
enum CaCmd {
    /// Create a new CA + server cert in the ca_dir. Refuses to overwrite.
    Init {
        /// Subject-Alternative-Name for the server cert (repeatable).
        /// Agents must dial one of these names/IPs.
        #[arg(long = "san", required = true)]
        sans: Vec<String>,
    },
    /// Print the CA fingerprint agents pin with --ca-pin sha256:<hex>.
    Fingerprint,
    /// Re-issue the server cert (e.g. after adding a SAN) without touching
    /// the CA; enrolled agents stay valid.
    ReissueServer {
        #[arg(long = "san", required = true)]
        sans: Vec<String>,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a one-time binding key. Moderate permits package changes. Use monitor for inventory only.
    Create {
        #[arg(long, default_value = "moderate")]
        mode: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, default_value = "72")]
        ttl_hours: i64,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    List,
    Show {
        agent: String,
    },
    Suspend {
        agent: String,
    },
    Resume {
        agent: String,
    },
    Revoke {
        agent: String,
    },
    SetMode {
        agent: String,
        #[arg(long)]
        mode: String,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    Status {
        agent: String,
    },
    Start {
        agent: String,
        #[arg(long)]
        recon: bool,
    },
    Abort {
        agent: String,
    },
}

#[derive(Subcommand)]
enum InstructionsCmd {
    Enqueue {
        agent: String,
        #[arg(long)]
        cmd: String,
        #[arg(long, default_value = "300")]
        timeout_secs: i32,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ainguard_node=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let config = config::NodeConfig::load(cli.config)?;
    if !matches!(&cli.cmd, Cmd::Ca { .. }) {
        anyhow::ensure!(
            !config.database_url.trim().is_empty(),
            "Set database_url or AINGUARD_DATABASE_URL explicitly"
        );
    }
    tls::install_crypto_provider();

    match cli.cmd {
        Cmd::Ca {
            cmd: CaCmd::Init { sans },
        } => {
            ca::Ca::init(&config.ca_dir, &sans)?;
            let ca = ca::Ca::load(&config.ca_dir)?;
            println!("CA initialized in {}", config.ca_dir.display());
            println!("ca-pin for agents: sha256:{}", ca.fingerprint()?);
            println!(
                "BACK UP {} OFFLINE NOW — CA key compromise = fleet compromise.",
                config.ca_dir.join("ca.key").display()
            );
            Ok(())
        }
        Cmd::Ca {
            cmd: CaCmd::Fingerprint,
        } => {
            let ca = ca::Ca::load(&config.ca_dir)?;
            println!("sha256:{}", ca.fingerprint()?);
            Ok(())
        }

        Cmd::Ca {
            cmd: CaCmd::ReissueServer { sans },
        } => {
            ca::reissue_server(&config.ca_dir, &sans)?;
            println!("server cert re-issued in {}", config.ca_dir.display());
            Ok(())
        }

        Cmd::Migrate => {
            let pool = db::connect(&config.database_url).await?;
            db::migrate(&pool).await?;
            println!("migrations applied");
            Ok(())
        }

        Cmd::Serve => {
            config.validate_service()?;
            let pool = db::connect(&config.database_url).await?;
            db::migrate(&pool).await?;
            let state = dispatch::build_state(&config, pool).await?;
            if state.config.probe.interval_secs > 0 {
                session::spawn_probe_scheduler(state.clone());
            }
            mitigation::reconcile(&state).await?;
            intelligence::spawn(state.clone());
            mitigation::spawn(state.clone());
            session::spawn_scheduler(state.clone());
            session::spawn_expiry_sweeper(state.clone());
            session::spawn_procedure_scheduler(state.clone());
            // Silence + certificate expiry share one tick; each half is gated
            // by its own config inside the task.
            session::spawn_silence(state.clone());
            // Pruning is destructive and off by default, so the task is only
            // spawned when an operator has opted in.
            if state.config.retention.enabled {
                session::spawn_retention(state.clone());
            }
            serve::run(state).await
        }

        Cmd::Key {
            cmd:
                KeyCmd::Create {
                    mode,
                    label,
                    ttl_hours,
                },
        } => {
            let pool = db::connect(&config.database_url).await?;
            cli::key_create(&pool, &mode, &label, ttl_hours).await
        }

        Cmd::Agents { cmd } => {
            let pool = db::connect(&config.database_url).await?;
            match cmd {
                AgentsCmd::List => cli::agents_list(&pool).await,
                AgentsCmd::Show { agent } => cli::agents_show(&pool, &agent).await,
                AgentsCmd::Suspend { agent } => {
                    cli::agents_set_status(&pool, &agent, "suspended").await
                }
                AgentsCmd::Resume { agent } => {
                    cli::agents_set_status(&pool, &agent, "active").await
                }
                AgentsCmd::Revoke { agent } => {
                    cli::agents_set_status(&pool, &agent, "revoked").await
                }
                AgentsCmd::SetMode { agent, mode } => {
                    cli::agents_set_mode(&pool, &agent, &mode).await
                }
            }
        }

        Cmd::Approvals => {
            let pool = db::connect(&config.database_url).await?;
            cli::approvals_list(&pool).await
        }
        Cmd::Approve { id, note } => {
            let pool = db::connect(&config.database_url).await?;
            cli::approve(&pool, id, note).await
        }
        Cmd::Reject { id, note } => {
            let pool = db::connect(&config.database_url).await?;
            let planner = state::PlannerCtx::build(&config, pool.clone()).await?;
            cli::reject(&pool, &planner, id, note).await
        }

        Cmd::Session { cmd } => {
            let pool = db::connect(&config.database_url).await?;
            match cmd {
                SessionCmd::Status { agent } => cli::session_status(&pool, &agent).await,
                SessionCmd::Start { agent, recon } => {
                    let planner = state::PlannerCtx::build(&config, pool.clone()).await?;
                    cli::session_start(&pool, &planner, &agent, recon).await
                }
                SessionCmd::Abort { agent } => cli::session_abort(&pool, &agent).await,
            }
        }

        Cmd::Context { agent } => {
            let pool = db::connect(&config.database_url).await?;
            cli::context_show(&pool, &agent).await
        }

        Cmd::Audit { agent, limit } => {
            let pool = db::connect(&config.database_url).await?;
            cli::audit_show(&pool, agent.as_deref(), limit).await
        }

        Cmd::Instructions {
            cmd:
                InstructionsCmd::Enqueue {
                    agent,
                    cmd,
                    timeout_secs,
                },
        } => {
            let pool = db::connect(&config.database_url).await?;
            let planner = state::PlannerCtx::build(&config, pool.clone()).await?;
            cli::instructions_enqueue(&pool, &planner, &agent, &cmd, timeout_secs).await
        }
    }
}
