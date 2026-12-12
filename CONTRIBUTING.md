# Contributing to AInguard

Thanks for considering a contribution. AInguard is an autonomous patch-management
system that runs as root on managed hosts, so the review bar is a little
higher than for a typical Rust project: a change that is merely convenient is
not automatically a change we should take. Bug reports, documentation fixes,
and clearly-argued design challenges are as welcome as code.

If you have found a **security** problem, stop here and read
[SECURITY.md](SECURITY.md) instead — please do not open a public issue for it.

## Before you start

The [community roadmap](ROADMAP.md) lists proposed milestones and [starter contributions](ROADMAP.md#how-to-help). For a larger change, discuss the operator need and scope in a feature request before starting implementation.

For anything larger than a bug fix or a documentation change, open an issue
first and describe what you intend to do. AInguard has a small surface area and
several parts of it (the wire protocol, the policy engine, the
planner contract) are load-bearing for compatibility, so a short conversation
before writing code saves you from a rejected pull request. Say what the
problem is and how you propose to solve it; a design that argues *why* the
change is right will get a faster answer than a description of the diff.

## Toolchain

- **Stable Rust.** Use current stable Rust for the edition 2024 workspace. `rust-toolchain.toml` pins the stable channel and installs the
  `rustfmt` and `clippy` components, so a plain `rustup` install is enough —
  `cargo fmt` and `cargo clippy` work without extra setup.
- **PostgreSQL 19**, only if you intend to run the database-gated tests or
  work on the node. `cargo build --workspace` and `cargo test --workspace`
  need neither a database nor a network.
- An OpenAI-compatible LLM endpoint (a local `llama.cpp`, say) or an
  authenticated `claude` CLI, only if you are working on the planner.

## Building

```bash
cargo build --workspace            # debug
cargo build --workspace --release  # release
cargo run -p ainguard-node -- --help
cargo run -p ainguard-agent -- --help
```

The node and agent are both binaries. `crates/common` is the shared library:
wire-protocol DTOs, the LLM response contract, JSON Merge Patch, and the
policy engine.

## Testing

There are three commands worth knowing, and they test different things.

**1. The workspace suite — no database required.**

```bash
cargo test --workspace
```

**2. The same suite with the database-gated tests actually running.** The
end-to-end control-loop tests in `crates/node/tests/loop.rs` (enroll →
check-in → dispatch → result → operator view, over real TLS and real Postgres)
are gated on `AINGUARD_TEST_DATABASE_URL`. **When that variable is unset each
test prints a `SKIP` notice and passes** — which means a green
`cargo test` proves nothing at all about the database paths. Run them for
real:

```bash
export AINGUARD_TEST_DATABASE_URL=postgres://ainguard:ainguard@127.0.0.1:5432/ainguard
cargo test --workspace -- --nocapture
```

`--nocapture` is there so the `SKIP` notices are visible in the log; without
it libtest swallows them and a suite that skipped everything looks identical
to one that ran everything.

The suite assumes the database you point it at is a test database — it only
creates agents it then deletes, and never truncates anything — but it will run
migrations against it. To keep a run out of a shared schema, point the DSN at
a scratch schema with a `search_path` option rather than a scratch database:

```bash
psql "$ADMIN_DSN" -c 'CREATE SCHEMA ainguard_test'
export AINGUARD_TEST_DATABASE_URL="postgres://ainguard:ainguard@127.0.0.1:5432/ainguard?options=-csearch_path%3Dainguard_test"
cargo test --workspace -- --nocapture
```

This matters when your role cannot `CREATE DATABASE` (the project's own `ainguard`
role cannot), which would otherwise leave the DSN below pointing at a database
that does not exist.

**3. The release-mode run**, the way `loop.rs` documents it at the top of the
file — closer to how the binary is actually built and, on a slow machine,
several times faster than the debug-profile TLS handshakes:

```bash
AINGUARD_TEST_DATABASE_URL=postgres://ainguard:ainguard@127.0.0.1:5432/ainguard \
    cargo test --release -p ainguard-node -- --nocapture
```

`crates/node/tests/cli.rs` needs no database and no network — it exercises
operator CLI argument handling and the `ca init` → `fingerprint` →
`reissue-server` round trip against a scratch directory. It runs in the
command-1 suite.

## Local checks

Run these checks locally before opening a pull request. [CI](.github/workflows/ci.yml) runs on pushes to main, pull requests targeting main and manual dispatches. Both jobs require a **public** repository. Private repositories skip the jobs rather than using billable minutes.

The Linux job runs formatting, Clippy, JavaScript syntax, internal documentation links, dependency notice checks and workspace tests against a disposable PostgreSQL 19 service. The Windows job builds and tests without PostgreSQL. Neither job needs project secrets, a hosted AI provider, a paid runner or an external deployment. CI does not publish packages or upload build artefacts.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
node --check crates/node/web/app.js
node --check crates/node/web/console.js
python3 .github/scripts/check_repository.py  # Python 3.11+
```

Database-backed tests require an isolated PostgreSQL database as described above. For web changes, test the [operations console](docs/operations-console.md) on narrow and wide screens; use a release build to verify embedded assets. For backup changes, verify a test archive and restore using the [runbook](RUNBOOK.md).

## Commit and pull-request conventions

- **One logical change per pull request.** Refactors, formatting sweeps, and
  behaviour changes in the same PR are hard to review and hard to revert.
- **Commit subject in the imperative mood**, 72 characters or fewer, no
  trailing full stop: `gate reboots behind operator approval`, not
  `Gated reboots` or `gating reboots.`. Prefix with the component when it
  helps a reader scanning the log (`node:`, `agent:`, `common:`, `ci:`,
  `docs:`), but do not invent an elaborate taxonomy.
- **Explain why in the body.** The subject says what changed; the body says
  what was wrong with the old behaviour, why this approach was chosen over the
  alternatives you considered, and what it costs. That is the part future
  readers need, and it is the part that is lost if you skip it.
- **Describe the change in the pull request** as well — what it does, how you
  tested it, and which of the three test commands you ran. If you could not
  run the database-gated tests, say so; that is a normal and acceptable state,
  but the reviewer needs to know.
- **Keep the diff focused.** Do not reformat unrelated files, reorder imports
  across the tree, or upgrade dependencies inside a feature PR. Unrelated
  cleanups should be their own pull request, or a leading commit the reviewer
  can read separately.
- **Sign off that you have the right to contribute the code.** By opening a
  pull request you agree that your contribution is licensed under the
  project's dual MIT OR Apache-2.0 terms (see [LICENSE-MIT](LICENSE-MIT) and
  [LICENSE-APACHE](LICENSE-APACHE)).
- **New dependencies need justification.** AInguard deliberately keeps its
  dependency tree small, and a new crate in a root-running daemon is a new
  supply-chain risk. Say in the pull request what the crate is for and why the
  standard library or an existing dependency will not do.

## AI-generated contributions

AI-generated and AI-assisted contributions are welcome. You are responsible for understanding what you submit, checking that you have the right to share it, and reviewing it for correctness and privacy. Test the change and describe what you verified and what remains untested. Do not include private fleet data, credentials or unredacted logs in prompts or submissions.

## Code style

`rustfmt` decides layout, and `cargo fmt --all -- --check` enforces it — do
not argue with it and do not hand-format around it.

Beyond formatting, **match the code that is already there**, and in particular
read the comments. This codebase uses long explanatory comments that justify
*why* a thing is done, not *what* the line does; the *what* is usually visible
from the code. A few examples worth reading before you write your first
comment, because they are the register to aim for:

- `deploy/ainguard-agent.service` carries a full argument for why the agent runs
  as root and why the usual systemd hardening directives are deliberately
  absent. That reasoning lives next to the directives it explains, where the
  person about to "fix" it will find it.
- `config/policy.toml` opens by stating that the policy engine is triage, not
  a sandbox, and that its shell regexes are evadable — so nobody mistakes it
  for a boundary it was never meant to be.
- The `#[allow(clippy::too_many_arguments)]` sites explain why the signature
  is genuinely the right shape.

The rule that follows from those: **when a line is surprising, a non-obvious
choice, a deliberate absence, or a cost you accepted, say why in a comment at
that line — and if the reason is "we tried the obvious thing and it was
wrong", say what went wrong.** Comments that restate the code (`// increment
the counter`) add nothing and will be asked for in review.

Otherwise: follow standard Rust practice and the idioms of the surrounding
module. Public items in `crates/common` get doc comments, because they define
the wire protocol and the planner contract that a reader meets from the
outside. Match British spelling in prose and comments (`licence`,
`behaviour`, `serialise`), which is what the rest of the repository uses.

## Reporting bugs

**Suspected security issue?** Follow [SECURITY.md](SECURITY.md) before sharing details. Do not open a public bug report or pull request for it.

For ordinary bugs, describe the expected and actual behaviour, the version or commit, and a minimal example using synthetic data. Do not attach raw logs, full configuration files, command histories or screenshots containing real fleet data. Review any short excerpt for credentials, identifying information and internal addresses before posting.

## Code of conduct

Participation in this project is covered by
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). By taking part — issues, pull
requests, discussions — you agree to abide by it.
