# Privacy in AInguard

**AInguard is self-hosted software, not a hosted service.** The project maintainers publish the software on GitHub. They do not operate your installation, have access to it by default or receive routine reports from your fleet. The project has no separate website, hosted console or privacy inbox.

The person or organisation running an installation chooses the hosts, database, AI provider, logging and backup destinations. **For questions about data held by an installation, contact its operator, not the public GitHub repository.**

## What an installation processes

| Activity | Data that may be processed | Where it goes |
| --- | --- | --- |
| Enrollment and check-ins | Hostname, IP address observed by the node, agent and protocol versions, operating system, boot identifier, uptime, package manager, container status and certificate information | From the agent to the configured node; the node stores inventory and related records in PostgreSQL. Not every check-in field is retained. |
| Tasks and planner sessions | Operator requests, selected hosts, commands, host context, summaries, output, errors, exit status and timing | The node and its database, the relevant agents and, for AI-assisted work, the configured planner. |
| Approvals, schedules, labels and advisory context | Decisions, notes, recurring task text, target selections, labels and drafts you save | Operator database and console, shared by all operators. |
| Diagnostics and reports | Operational events, timestamps, identifiers, error messages, aggregate traffic and database sizes, node CPU and memory, host GPU usage, inference usage and agent process uptime | The node, its database, local logs, configured collectors and downloaded reports. Traffic counters do not capture packet contents. |

**Optional extended inventory:** An agent with `system-profile.enabled` in its private state directory reports OS version, CPU model and architecture, logical processor count, memory and system volume capacity and availability, and a reboot marker where supported. The node stores only the latest snapshot separately from the AI context. The snapshot is cleared at the next check-in without it. Audit events record changes by field name, not the hardware values. No additional application lists, file contents, serial numbers or user names are collected by this feature.

**Optional web research:** Clicking **Research** sends the public CVE or EUVD ID in fixed search queries from the node to `https://mcp.parallel.ai/mcp` without a provider key. No local notes, agent data or inventory are sent. See [Parallel's privacy policy](https://parallel.ai/privacy-policy) and [terms](https://parallel.ai/customer-terms). Following a source link visits that site in your browser. Excerpts are not saved unless you add them to context and save. Refresh Context requests new measurements without changing local opt-ins.

**Convert Entry to Task:** A local loopback model receives the advisory ID, selected feed text, saved notes, package mapping and applicable reviewed ranges. Drafting does not send fleet data, contact Parallel or run a command. After confirmation, each selected agent reports its installed package or registered program list (or OS release for unknown Linux package managers). This is an explicit task, separate from background inventory opt-in. Command output is stored with the task and local verification can include selected host context, inventory and sampled task output. A loopback model server can itself forward data; check its configuration.

**Optional software inventory:** The separate `software-inventory.enabled` marker opts an agent into local installed program names, versions, publishers, package sources, Debian/Ubuntu distribution ID and numeric release when available, and listening TCP process names, ports and package ownership. No process arguments, remote addresses or usernames are requested as fields. Paths are not sent by default. The agent can also report usage labels from visible processes, service configuration, scheduled jobs, Unix sockets, package dependencies and loaded libraries. The node stores the latest snapshot and per-version observation summaries (including removed versions, last activity and reactivation times) until opt-out or purge. Removing the marker and restarting clears them on the next check-in. A bounded selection can be sent to the configured model provider for planning and verification; previously generated tasks, provider logs and downloaded CSVs are not erased by opting out. This also applies when monitoring without accepting remote commands.

**Mitigation evidence:** Plans retain the reviewed recipe, targets and run history. Do not include secrets in commands, labels, expected values or results. Instruction retention can remove underlying evidence; missing evidence cannot pass. Exported JSON includes command definitions and output previews. Protect it like the console. Choosing Explain and confirming sends bounded evidence to the configured provider, which may be external. Automatic checks do not need a model verdict.

**Optional advisory feeds:** The node requests configured HTTPS URLs and operator-selected ENISA or CISA (GitHub-hosted) feeds from its own network without appending fleet identifiers or package names. Publishers see the node's outgoing network address. Parsed advisories, revision history, mappings and source names are retained locally until administratively removed. Do not import secrets. No automatic external subscription is enabled.

**Optional package paths:** With both `software-inventory.enabled` and `package-paths.enabled`, the agent may send one package path per program. Windows uses a machine-wide registry install location under Program Files, Program Files (x86), ProgramData or Windows, excluding user profile paths. Debian-based Linux uses a package-owned binary in a system bin directory. This is package metadata, not process paths, command arguments or proof the binary is running. It can reveal local directory names. The path is stored in the latest inventory and observation, visible to console operators, and omitted from model inventory summaries. Remove the path marker and restart the agent to clear this field on its next snapshot. Backups and prior exports are not erased.

**Monitor mode still reports inventory and connectivity.** It does not accept remote commands. Hostnames, addresses, file paths and output can identify people or reveal confidential information even when no personal details were deliberately requested. Avoid putting secrets or unnecessary personal information into tasks, labels, advisory notes and approvals.

## AI processing and other network traffic

The default planner endpoint is `http://127.0.0.1:8080`. Claude and non-loopback model endpoints require the operator to set `allow_external_processing = true` under `[llm]`. This is an installation setting, not consent from individual users of managed devices.

Depending on the operation, a model request may include a task description, host characteristics, session summaries, prior commands, output and error messages. Prompt size limits are not a privacy filter. A loopback endpoint may forward requests elsewhere. Before enabling inference, check the actual destination and the provider's logging, caching, retention, training and deletion terms. The project maintainers cannot delete provider-held copies.

The current node, agent and console do not include a built-in analytics or crash-reporting service that sends usage data to the project. The console serves its own scripts, styles and artwork. This does **not** mean an installation is offline: agents contact the node, the node can contact a remote database or planner, and maintenance work may contact package repositories or other services. The node also exposes local health and metrics endpoints. External monitoring and log forwarding are controlled by the operator.

## Console and browser storage

The console uses a shared operator token, not individual user accounts. Anyone with authorised console access can see shared records. An audit entry naming `operator` does not establish which person made a decision.

- **Persistent browser storage:** the console saves the bearer token, named agent selections and compact layout preference in `localStorage` for the console origin. Closing the tab does not remove these entries.
- **Tab storage:** connectivity and history filters use `sessionStorage`.
- **Downloads:** the Node health JSON report contains aggregate counts and status, not raw task output. Downloads, screenshots and clipboard copies are separate from browser site data.

Use a trusted browser profile. To remove saved console data, close other console tabs and clear site data for the console origin in that profile. Clearing saved selections alone does not remove the token. Clearing site data does not revoke the token, remove downloads or erase database records. If access needs to be revoked, the operator must rotate the shared token and restart the node.

## Retention and deletion

**Monitoring history:** The node retains minute-level traffic totals and database size in PostgreSQL for 35 days, independently of task retention. Per-agent traffic attribution, AI request counts and resource samples stay in memory until restart. The latest reported agent process uptime is saved with the agent record. No performance metrics are sent to project maintainers.

**Automatic task and audit pruning is off by default.** The following periods apply only after the operator enables `[retention]`. A value of `0` means no age-based expiry for that category.

| Category | Default when pruning is enabled |
| --- | --- |
| Instruction results, including output and errors | 90 days |
| Terminal instructions | 180 days; deleting an instruction also removes its result |
| Audit records | No automatic expiry |

Pruning runs in batches, not at an exact deletion deadline. It does not remove inventory, host context, sessions, task descriptions, schedules or advisory notes. Review the effective settings in **Settings** and the [operator manual](docs/user-manual.md).

Other copies have separate lifetimes:

- **Managed hosts:** the agent keeps enrollment files and local state, including up to four recent result submissions for retries. Removing an agent from the node does not erase those files.
- **Node:** retiring an agent preserves history. Purging removes its linked inventory, context, sessions, instructions and results, but does not guarantee removal of references in audit records, schedules, free-text notes or archived operator records.
- **Backups:** the bundled backup script encrypts the CA archive. **The separate PostgreSQL dump (`db.dump`) is not encrypted by the script.** Protect the entire backup destination and apply a separate retention policy. Restoring an older backup can reintroduce deleted records.
- **Other systems:** database replicas, service logs, exports, browser profiles and AI providers may retain copies after an operator removes a record from the console.

Operators should document who can access these records, what purposes justify collection, how long copies are kept and how people can request access, correction or deletion. Follow the requirements applicable to your deployment. See the [runbook](RUNBOOK.md) for backup and recovery procedures.

## Voluntary support

The README and GitHub Sponsor button link to [Ko-fi](https://ko-fi.com/matosha), an independent service. If you follow the link, that service and its payment providers handle your visit and any payment under their own policies. The AInguard application does not embed donation widgets or send fleet data to the funding platform.

## GitHub and project reports

Visiting the repository, opening an issue or submitting a contribution involves GitHub, separately from running AInguard. GitHub processes account and activity information under its [privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Public issues, comments and commit metadata can be copied or indexed.

For ordinary bugs, use synthetic examples and follow [Contributing](CONTRIBUTING.md). For suspected security issues, follow the [private reporting instructions](SECURITY.md). Never submit live credentials, unredacted logs, identifiable fleet records or full database exports, even in a private report.
