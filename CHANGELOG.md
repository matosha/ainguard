# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the project is pre-1.0, a minor version bump (`0.1` → `0.2`) may contain
breaking changes; they will be listed here under `### Changed` or
`### Removed` rather than left for you to discover.

## [Unreleased]

- Target PostgreSQL 19 for the node, client tools and database-backed CI. Refresh Rust dependencies, including SQLx 0.9, reqwest 0.13 and rcgen 0.14.

- New keys default to inventory-only Monitor. New schedules start paused and tasks require explicit scope.
- Console authentication, database configuration and external processing consent are now required where applicable. The default change concurrency is one. See [upgrade notes](docs/upgrade.md).

- Added the operations dashboard, approval review, saved selections, bookmarkable tasks and seven-day reports.
- Added scheduled tasks, update review scopes and persistent operator findings (migrations 0009–0011).

## [0.1.0] - 2026-09-10

The first public release. Everything below is new: AInguard has no earlier
release history, and this entry describes the system as it stands rather than
a set of changes against a prior version.

### Added

#### Central node (`ainguard-node`)

- Axum 0.8 service with a custom mTLS accept loop (tokio-rustls 0.26) over a
  dedicated agent port, alongside a separate one-time enrollment listener for
  new agents.
- Built-in ECDSA P-256 certificate authority (`rcgen`), issuing one-year
  client certificates, with a single-use, time-limited binding key per
  enrollment and certificate renewal for existing agents.
- PostgreSQL-backed state (migrations in `crates/node/migrations/`) holding
  the agent inventory, binding keys, sessions, instruction and result history,
  asset context frames, and an audit log.
- Autonomous background scheduler: session reaper for stalled or abandoned
  sessions, plus periodic recon triggers.
- LLM planner integration with prompt compaction, a turn-window token budget,
  correction-retry and rejection caps, and a backoff circuit breaker.
- Direct-to-Postgres operator CLI: `key create`, `agents list|suspend|resume|revoke`,
  `approvals`, `approve`, `reject`, `session status|start|abort`, `instructions enqueue`,
  `context`, `audit`, `migrate`, and the database-free `ca init|fingerprint|reissue-server`
  surface, which keeps working during a database outage.
- Loopback-only operator web console (embedded SPA, no CDN and no JS build
  step) for fleet liveness, "ask the fleet" command fan-out, and the
  fleet-wide command/response history, with an optional bearer token on the
  `/api/*` routes. The node refuses to start if the web listener is bound to
  anything other than a loopback address.

#### Managed agent (`ainguard-agent`)

- Single-binary daemon for managed hosts, running as root by design because it
  patches the system it runs on (see `SECURITY.md` and the argument recorded
  in `deploy/ainguard-agent.service`).
- Pull-based control loop: the agent checks in on its own schedule and picks
  up pending instructions, so a node that is down stalls dispatch rather than
  leaving work half-applied.
- mTLS client pinned strictly to the node's CA certificate, with enrollment
  over a separate server-TLS port using a single-use binding key and a
  locally-generated keypair.
- Subshell command executor (`tokio::process`) with 256 KiB output caps,
  configurable execution timeouts, and process-group kill on timeout.
- Idempotent execution cache that suppresses duplicate runs when a network
  retry would otherwise re-deliver an instruction.
- `--dry-run` and `--echo <rules.json>` simulation modes for staging a change
  or exercising the policy engine without touching the host.

#### Policy and safety

- Dual-side policy engine (`ainguard-common`) compiled into both binaries: a
  denylist evaluated first, then tiered risk classification, then the
  per-agent enforcement-mode matrix, with client-side defence in depth so the
  agent refuses a catastrophic command even if the node instructs it.
- Per-agent enforcement modes — `passive`, `moderate`, `aggressive` — that
  decide which risk classes execute automatically and which halt for explicit
  operator approval.
- Denylist covering filesystem destruction, fork bombs, pipe-to-shell
  patterns, and credential or account tampering, with operator approval as
  the fallback for anything left unclassified.

#### Operations

- Automated, self-verifying backup (`deploy/backup.sh`, installed with
  `deploy/ainguard-backup.service` and `deploy/ainguard-backup.timer`): one
  timestamped archive containing both the GPG-encrypted CA material and a
  `pg_dump` of the database, verified before the run reports success by
  decrypting the CA archive, checking the restored `ca.crt` against the
  manifest digest, and reading the dump back with `pg_restore --list`. A run
  that cannot verify its own output deletes the archive and exits non-zero.
- systemd units and a resource-bounded slice for both the node and the agent.
- Operator runbook (`RUNBOOK.md`) covering CA key handling and rotation,
  high-risk approvals, stalled-session triage, agent suspension and
  revocation, database-outage behaviour, and a restore drill to rehearse.

#### Tooling

See [Contributing](CONTRIBUTING.md#local-checks) for current CI coverage and local checks.

### Licensing

- Released under the dual MIT OR Apache-2.0 licence, the Rust convention; see
  [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

[Unreleased]: https://github.com/matosha/ainguard/commits/main
[0.1.0]: https://github.com/matosha/ainguard/blob/main/CHANGELOG.md#010---2026-09-10
