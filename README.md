![AInguard — On guard for your fleet](docs/assets/ainguard-banner.png)

# AInguard

[![Community Preview](docs/assets/badge-preview.svg)](ROADMAP.md) [![Rust 2024 edition](docs/assets/badge-rust.svg)](Cargo.toml) [![MIT or Apache-2.0](docs/assets/badge-licence.svg)](#licence) [![CI](https://github.com/matosha/ainguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/matosha/ainguard/actions/workflows/ci.yml)

**A self-hosted fleet maintenance and security console for homelabs and infrastructure teams.** AInguard uses an AI planner to turn maintenance questions into tasks. You choose the hosts, set the operating mode and review the results in one place.

**[▶ 26-second demo · MP4, 2.4 MB](docs/assets/ainguard-demo.mp4)** · [Quick start](#start-a-local-node) · [Operator manual](docs/user-manual.md) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md)

> [!WARNING]
> **Experimental software — Community Preview**
>
> AInguard can perform privileged operations on managed hosts. Use it only on systems you own or are explicitly authorized to administer. **Passive mode is not read-only:** it can permit package changes.
>
> AI recommendations can be wrong. Test in an isolated environment, verify that you can restore your backups, and review scheduled work before enrolling hosts. AInguard is provided without warranty and does not replace professional security oversight. See the [disclaimer and operator responsibilities](DISCLAIMER.md).

## From a question to a maintenance decision

“Which package updates are pending?” is a simple question until the answer is spread across a dozen machines. AInguard lets you review selected hosts together, see which ones returned results and record what still needs attention. You can run the console on your own infrastructure without a subscription.

![AInguard overview showing a fictional fleet, connectivity, pending decisions and recent activity](docs/assets/console-overview.png)

*The screenshots and [demo video](docs/assets/ainguard-demo.mp4) use fictional data. The video highlights 24 connected agents, different update commands for Ubuntu and Fedora, and daily versus weekly schedules. Critical, Standard and Lab are names given to browser-local saved selections, not enforced priority levels.*

1. **Check the fleet.** Review connectivity and active sessions. A connected agent is not necessarily a healthy host.
2. **Choose the scope.** Select eligible hosts and review the task before submitting it. Update review uses package metadata and does not install updates.
3. **Compare the results.** Open a run to see each host’s outcome. Use Approvals to review operations that need a decision.
4. **Record follow-up.** Track findings and supporting evidence separately from AI summaries. Export seven days of aggregate instruction counts from Node health.

<details>
<summary>See task runs and per-host results</summary>

![Recent manual and scheduled tasks with one run expanded](docs/assets/console-tasks.png)

![Two completed steps showing different package review results for two fictional hosts](docs/assets/console-result.png)

</details>

<details>
<summary>See how operators track findings</summary>

![Operator findings with evidence, review stages and follow-up actions](docs/assets/console-findings.png)

</details>

## Choose how much to automate

New enrollment keys default to **Monitor**. It reports connectivity and basic inventory without accepting remote instructions. Choose an execution mode only when you want a host to run tasks.

| Operation | Monitor | Passive | Moderate | Aggressive |
| --- | --- | --- | --- | --- |
| Basic inventory and check-ins | Yes | Yes | Yes | Yes |
| Read-only tasks and package queries | No | Auto | Auto | Auto |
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

## AI and privacy

The default planner expects a local OpenAI-compatible endpoint such as llama.cpp at `http://127.0.0.1:8080`. Start a compatible model service before using AI-assisted tasks. Claude and non-loopback endpoints require `allow_external_processing = true` under `[llm]` after you review the provider’s data handling.

Project maintainers do not receive fleet data by default. A loopback endpoint can still forward requests, and the console saves its token in browser storage. See [Privacy in AInguard](PRIVACY.md) for what is stored and how to remove it.

## Documentation

| Guide | Contents |
| --- | --- |
| [Console quick start](QUICK_START_UI.md) · [Operations console](docs/operations-console.md) | Navigation, dashboard, task results, findings and reports |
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

If you’d like to support the maintainer financially, [buy me a coffee ☕](https://buymeacoffee.com/taavu). Donations are optional. They don’t unlock features, buy priority support or influence security decisions.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT licence ([LICENSE-MIT](LICENSE-MIT))

at your option. See [Third-party notices](THIRD_PARTY_NOTICES.md) for dependency licences and attribution.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 licence, shall
be dual licensed as above, without any additional terms or conditions.
