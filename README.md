![AInguard — On guard for your fleet](docs/assets/ainguard-banner.png)

# AInguard

[![Community Preview](docs/assets/badge-preview.svg)](ROADMAP.md) [![Rust 2024 edition](docs/assets/badge-rust.svg)](Cargo.toml) [![MIT or Apache-2.0](docs/assets/badge-licence.svg)](#licence) [![CI](https://github.com/matosha/ainguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/matosha/ainguard/actions/workflows/ci.yml)

**A self-hosted fleet maintenance and security console for homelabs and infrastructure teams.** AInguard uses an AI planner to turn maintenance questions into tasks. You choose the hosts, set the operating mode and review the results in one place.

**[▶ Watch the 64-second demo · MP4, 1080p](docs/assets/ainguard-demo.mp4)** · [Illustrated walkthrough](docs/console-tour.md) · [Quick start](#start-a-local-node) · [Operator manual](docs/user-manual.md) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md)

> [!WARNING]
> **Experimental software — Community Preview**
>
> AInguard can perform privileged operations on managed hosts. Use it only on systems you own or are explicitly authorized to administer. **New CLI enrollment keys default to Moderate.** Package changes and recognized service restarts can run automatically. Passive also permits package changes. Use `--mode monitor` for inventory only.
>
> AI recommendations can be wrong. Test in an isolated environment, verify that you can restore your backups, and review scheduled work before enrolling hosts. AInguard is provided without warranty and does not replace professional security oversight. See the [disclaimer and operator responsibilities](DISCLAIMER.md).

## Community Preview · current development branch

- **Fleet → Details → Refresh Context** requests new measurements without dispatching a shell command. Hardware, software and package paths have separate [local opt-ins](docs/operations-console.md#asset-profiles).
- **Software usage** starts empty. Search by package, asset name or version prefix to compare observations across Windows and Linux.
- **Threat intelligence** puts the feed, package rules and per-asset evidence side by side. [Research a public ID](docs/operations-console.md#additional-context-and-research) or [draft an assessment with a local model](docs/operations-console.md#convert-an-advisory-to-a-task). Drafting selects no targets and runs no commands.
- **Task details** groups steps by asset. Compare the command's exit status with the separate assessment of whether it achieved the goal.

This is a **source-only prerelease**. The current branch includes changes since v0.2.0-alpha. Read the [migration and backup instructions](docs/upgrade.md) before starting a new node binary.

## From a question to a maintenance decision

Which hosts still have an affected SQLite package? Which build machines have Node.js below 26? The [console tour](docs/console-tour.md) follows both questions from a fleet of 384 agents to individual package builds.

![AInguard overview showing a fictional fleet, connectivity, pending decisions and recent activity](docs/assets/console-overview.png)

*The video and screenshots use simulated assets and task responses. The SQLite comparison uses a published Ubuntu fix.*

| In the [demo](docs/assets/ainguard-demo.mp4) | What to look for |
| --- | --- |
| 00:00 · Fleet | Follow a connected-agent count to an individual Ubuntu host. |
| 00:14 · Schedules | See why a verified firewall check can still require attention. |
| 00:27 · Threat intelligence | Compare two builds of `libsqlite3-0` against the fix for [CVE-2025-6965](https://ubuntu.com/security/CVE-2025-6965). |
| 00:44.5 · Custom task | Find two build hosts below Node.js 26 and exclude the one at 26.0.0. |

<details>
<summary>Compare software, refresh an asset and group work by label</summary>

![Software usage filtered to apt, with installed versions, paths and observation times on six Linux hosts](docs/assets/console-usage.png)

![An opt-in asset profile with memory, disk space, uptime and agent identity](docs/assets/console-profile.png)

![The lab label groups five assets, a schedule and a task](docs/assets/console-labels.png)

</details>

<details>
<summary>Review an advisory before running approved checks</summary>

![Mitigation assurance lets operators start an inventory review without an approved check set](docs/assets/console-mitigations.png)

![SQLite advisory with a reviewed Ubuntu 22.04 threshold and two different package verdicts](docs/assets/console-advisory.png)

</details>

<details>
<summary>Inspect node traffic and AI settings</summary>

![Node health showing traffic by channel, a 24-hour chart, resource readings and inference usage](docs/assets/console-health.png)

![AI provider settings showing a local profile and successful diagnostic test](docs/assets/console-settings.png)

</details>

<details>
<summary>See scheduled security checks and custom task results</summary>

![Hourly firewall checks, daily security update reviews and weekday OpenSSL checks](docs/assets/console-schedules.png)

![Recent manual and scheduled tasks with one run expanded](docs/assets/console-tasks.png)

![Both API servers completed the check, but only one reports an active firewall](docs/assets/console-result.png)

![Three build hosts report Node.js versions, two below 26 and one at the cutoff](docs/assets/console-node.png)

</details>

## Choose how much to automate

New CLI enrollment keys default to **Moderate**, which allows package changes and recognized service restarts without a separate approval. Use `key create --mode monitor` for inventory and connectivity only.

| Operation | Monitor | Passive | Moderate | Aggressive |
| --- | --- | --- | --- | --- |
| Basic inventory and check-ins | Yes | Yes | Yes | Yes |
| Recognized read-only tasks and package queries | No | Auto | Auto | Auto |
| Package changes | No | Auto | Auto | Auto |
| Service restarts | No | Approval | Auto | Auto |
| System reboots | No | Approval | Approval | Auto |
| Unclassified operations | No | Approval | Approval | Approval |

“Auto” means the mode does not require a separate approval for that risk class. Other policy restrictions still apply. See the [mode matrix](docs/user-manual.md#the-mode-matrix) and [threat model](docs/threat-model.md) before enabling changes.

## How it fits together

```mermaid
flowchart LR
    Console[Operator console] -->|Loopback API| Node[AInguard node]
    CLI[Operator CLI] --> DB[(PostgreSQL)]
    Node <--> DB
    Node <-->|Requests and proposals| Model[AI planner backend]
    Agents[Managed agents] <-->|Check-ins and results over mTLS| Node
```

The Rust workspace contains `ainguard-node`, `ainguard-agent` and `ainguard-common`. The node coordinates schedules, approvals and planning. Agents initiate connections and return results. The shared crate defines the protocol and policy engine. The model proposes work; it does not execute it directly.

## Platform status

| Environment | Community Preview status |
| --- | --- |
| Linux with systemd | Documented service deployment. CI is configured for Ubuntu and PostgreSQL 19. |
| Windows | Local builds and workspace tests exercised with PostgreSQL 19. Windows CI runs without a database; the Linux service units do not apply. |
| Other platforms | Not verified. Contributions with reproducible compatibility reports are welcome. |

CI configuration is not a guarantee that every operating system, package manager or maintenance action has been tested. See [workflow runs](https://github.com/matosha/ainguard/actions/workflows/ci.yml).

## Start a local node

These commands use a POSIX shell. Install current stable Rust and PostgreSQL 19, then create a **fresh database** and a dedicated role. Do not reuse a database from a development build. See [installation and upgrade notes](docs/upgrade.md).

**1. Build and prepare a configuration.**

```sh
git clone https://github.com/matosha/ainguard.git
cd ainguard
cargo build --release --locked --workspace
cp -n config/node.example.toml node.toml
```

**2. Edit `node.toml` before starting.** Set `database_url`, a private writable `ca_dir` and a unique random `web_token` of at least 32 printable ASCII characters without spaces. Alternatively, set `AINGUARD_DATABASE_URL` and `AINGUARD_WEB_TOKEN` in the service environment. Keep these values and CA material out of version control.

For this local example, set all three listeners to loopback in the top-level section of the file:

```toml
listen_agent = "127.0.0.1:8443"
listen_enroll = "127.0.0.1:8444"
listen_web = "127.0.0.1:8445"
```

**3. Initialise a new local node.** Run `ca init` only for a new installation. Never replace the CA of an enrolled fleet.

```sh
./target/release/ainguard-node --config node.toml migrate
./target/release/ainguard-node --config node.toml ca init --san DNS:localhost --san IP:127.0.0.1
./target/release/ainguard-node --config node.toml serve
```

Open **[http://127.0.0.1:8445](http://127.0.0.1:8445)** and enter the operator token. The console is embedded in the node; no frontend build is needed. For remote agents, follow the [deployment guide](docs/deployment.md) instead of using the local-only addresses and certificate above.

New schedules, the initial hourly review, periodic probes and autonomous reassessment start disabled. Tasks require explicit targets. The default limit is one concurrent change. [Backups](docs/deployment.md#10-backups) require separate configuration.

### Windows shortcuts for an existing development installation

For a dedicated local test environment, run `python -I deploy/windows-local.py install` from the checkout in Windows with Python 3.11+. This copies the controller into `%LOCALAPPDATA%\AInguard\quick-test` and creates three desktop shortcuts. Repeat after updating the controller. Use `--root "C:\path\to\test"` for a different runtime directory.

This helper does **not** install prerequisites, initialize databases or enroll agents. It expects `bin/ainguard-node.exe`, `bin/ainguard-agent.exe`, `node.toml`, `console-token.txt`, enrolled `agent-data/`, PostgreSQL tools under `pgsql/bin/` and a dedicated initialized `pg-data/` cluster. Keep this private directory outside Git. Use explicit `127.0.0.1` addresses and ports, with the enrolled agent pointing to the configured agent listener.

- **Start** brings up PostgreSQL, the node and the agent, checks the local agent connection and opens the console. It reuses matching running processes. The LLM server is separate.
- **Status** shows process state and, when available, console health and the last check-in. Logs are under `logs/` in the runtime directory.
- **Stop** terminates the agent and node, then requests a fast PostgreSQL shutdown. **Let active tasks finish first.** Do not use this helper with production services or a shared database. If startup fails, some processes may remain running; check Status before retrying.

The same commands work from a terminal: replace `install` with `start`, `status` or `stop`. Add `--open` to `start` to launch the browser. The controller checks saved PIDs against executable paths and refuses conflicting processes rather than taking them over.

## AI and privacy

The default planner expects a local OpenAI-compatible endpoint such as llama.cpp at `http://127.0.0.1:8080`. Start a compatible model service before using AI-assisted tasks. Claude and non-loopback endpoints require `allow_external_processing = true` under `[llm]` after you review the provider’s data handling.

Project maintainers do not receive fleet data by default. A loopback endpoint can still forward requests, and the console saves its token in browser storage. See [Privacy in AInguard](PRIVACY.md) for what is stored and how to remove it.

## Documentation

| Guide | Contents |
| --- | --- |
| [Console quick start](QUICK_START_UI.md) · [Operations console](docs/operations-console.md) | Navigation, dashboard, task results, labels and reports |
| [Privacy](PRIVACY.md) | Data flows, third-party services, retention and operator responsibilities |
| [Disclaimer](DISCLAIMER.md) | Authorized use, operational risks and operator responsibilities |
| [Operator manual](docs/user-manual.md) | Agent lifecycle, approvals and configuration |
| [Deployment](docs/deployment.md) · [Upgrade](docs/upgrade.md) | Installation, service units and existing state |
| [Runbook](RUNBOOK.md) | Backups, restore drills and incident response |
| [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) | Implementation and limitations |
| [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) | Development, reporting and release history |

## Reporting a security issue

Use [GitHub private vulnerability reporting](https://github.com/matosha/ainguard/security/advisories/new), not a public issue. If the form is unavailable, follow the [security policy](SECURITY.md#report-a-vulnerability) before sharing any details. AInguard has no separate reporting website or security email address.

## Testing

```sh
cargo test --workspace
```

Database-backed cases skip when `AINGUARD_TEST_DATABASE_URL` is unset. Use an isolated test database, never the one managing your fleet. See [Contributing](CONTRIBUTING.md) for local checks.

## Where the community can help

The [roadmap](ROADMAP.md) proposes deeper application inventory, advisory tracking before a patch is available, and firewall policy previews based on authorised logs. **These are proposals, not current features.**

Help shape them by [suggesting a feature](https://github.com/matosha/ainguard/issues/new?template=02-feature.yml), testing the setup guide on your platform or contributing synthetic examples. Read [Contributing](CONTRIBUTING.md) before opening a pull request.

## AI-generated contributions

AInguard includes AI-generated contributions to its source code, tests, documentation and design. The maintainer guides development through prompts, evaluation and revision. [The same review and testing expectations](CONTRIBUTING.md#ai-generated-contributions) apply regardless of how a contribution was created.

## Support the project

AInguard is free and open source. You can help by [contributing code or documentation](CONTRIBUTING.md), reporting bugs or sharing your experience with the community.

You can also [support the maintainer on Ko-fi](https://ko-fi.com/matosha). Donations are optional. They don’t unlock features, buy priority support or influence security decisions.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT licence ([LICENSE-MIT](LICENSE-MIT))

at your option. See [Third-party notices](THIRD_PARTY_NOTICES.md) for dependency licences and attribution.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 licence, shall
be dual licensed as above, without any additional terms or conditions.
