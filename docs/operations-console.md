# AInguard operations console

[Watch the 64-second demo](assets/ainguard-demo.mp4) or [follow the illustrated walkthrough](console-tour.md). It covers fleet links, scheduled checks, a SQLite version comparison and a custom Node.js task. All screenshots use simulated fleet data.

Build the node and run `cargo run -p ainguard-node -- migrate` with the same configuration used by the node before deploying the updated console. Apply all migrations through `0025_advisory_tasks.sql`, including `0015_task_verification.sql` for per-step goal checks and `0016_software_inventory.sql` for measured software. See the [upgrade guide](upgrade.md). Restart the updated node and reload the console. No frontend build or external font/icon service is required.

## Asset profiles

Choose **Fleet → Details** or drill into a group count on Overview. Summary shows the last observed system and agent uptime, certificate expiry, enrollment, per-agent traffic from the node’s perspective and instruction counts. Activity shows up to 25 audit events; Commands loads up to 40 entries only when selected. Planner context is a separate, unverified assessment. Viewing an asset does not create remote work or contact an AI service.

**Fleet → Details → Software & ports** displays the latest local TCP listeners, process names, package ownership and installed programs. Filter by program, publisher or port. **Download programs.csv** exports the reported list to the browser, not the managed machine. Create `software-inventory.enabled` in the agent state directory and restart it to opt in. Remove the file and restart to clear the snapshot on the next check-in. This setting is independent of hardware reporting. Collection runs in the background on startup and every ten minutes; delivery occurs at the next successful check-in. The model receives a bounded sample prioritizing task matches, not a complete list. See [privacy](../PRIVACY.md) before enabling it.

Windows reads both machine uninstall views and the agent account's HKCU, falling back to `Get-Package` (Programs and MSI) if no entries are returned. HKCU is **not** every signed-in user. WinGet update checks are separate. Linux uses dpkg or RPM and matches visible local TCP sockets to executables. **System package** means package ownership was found. **Non-OS** means a Linux package ownership lookup explicitly found no owner, or a Windows process matched a registered application's install directory. **Unknown** means attribution was inconclusive. An interpreter's package is not proof of the origin of the application it runs. UDP, inaccessible processes and software without a package or registry entry may not appear. Snapshots are bounded to 5,000 programs (1,000 on Windows), 256 listeners and 512 KiB, subject to the command output cap. Partial results do not prove absence.

### Refresh Context

In **Fleet → Details**, choose **Refresh Context**. The next check-in requests a new snapshot; the collector runs in the background and uploads on a later check-in. The request remains queued for offline agents. Upgrade older agents to support the request. System and software collection still require local opt-in (`system-profile.enabled` and `software-inventory.enabled` in the agent state directory, then restart). No command is dispatched and the planner's assessment is not rewritten.

![The asset drawer shows system and agent facts with the Refresh Context button](assets/console-profile.png)

## Software usage

**Software usage** starts empty. Choose Package (default), Asset name or Version, enter a case-insensitive prefix such as `apt` and click **Search**. The optional state filter narrows the matches. Clear resets the pane. No search runs automatically. Each row represents one asset, package source, name and version. Click the asset for details or the package for its fleet. First reported and Last observed are node receipt times, not install or launch times. Hover over the usage cell for its evidence.

![A package prefix search for apt shows one row per asset, source, package and version](assets/console-usage.png)

The console requests 100 rows at a time. `GET /api/usage?field=package&search=apt` accepts `field=package|asset|version`, `state` and the opaque `after` cursor from `next` with the original filters. Blank searches return no rows. This replaces offset paging and substring matching. Results are live, not a frozen export.

**Optional paths:** With software reporting already enabled, create `package-paths.enabled` alongside its marker and restart the agent. Windows reports selected machine-wide install roots only; dpkg reports a representative system binary, preferring the package name. “Not reported” is normal for libraries, missing metadata, unsupported package managers, older agents and disabled reporting. It does not imply the package is missing.

**Usage evidence.** With software inventory enabled, updated agents associate Windows install roots with processes, automatic/disabled services and enabled tasks. Debian-family agents also correlate dpkg file ownership with executables, loaded libraries, Unix listeners, systemd enablement/masking, package cron jobs, timers and declared dependencies. RPM-only and unmapped applications may have listener evidence only. These are associations, not proof of traffic, business use, or all possible scheduled jobs. No process command lines or runtime process paths are sent. An application can be in use without a TCP listener.

A removal **review** is suggested only for a tracked executable with no other signal for `usage_dormancy_days` (default 30; 1–365). Partial samples, version changes or gaps over 30 minutes break continuity. Observations older than 24 hours are unknown, not safe. Reactivations after the review threshold are highlighted for seven days. Missing entries in complete inventories are marked removed; the version history is retained until opt-out or purge. No classification removes software or clears a vulnerability.

## Hardware reporting

To enable extended hardware reporting, create an empty file named `system-profile.enabled` in the enrolled agent's private state directory (the directory passed to `run --dir`) and restart that agent. To disable, remove the file and restart. The next accepted check-in without the profile clears the stored snapshot. Do not edit the generated enrollment configuration. This option is independent of task permissions and can be used in Monitor mode.

The updated agent reads local OS version, architecture, processor name, available logical CPU count, physical memory, the system volume (Windows directory volume or Linux root filesystem) and a reboot hint where available. Hardware identification refreshes on restart; available capacity refreshes at check-in. Windows Update and Debian-family reboot markers are not definitive reboot checks. Unsupported measurements display as not reported. Capacity uses GiB; storage available to the agent may be quota-limited. Agent-reported facts are not attestation.

## Node traffic and AI diagnostics

**Overview** shows inbound and outbound traffic from the node’s perspective. **Node health** breaks it down by agents and enrollment, console, and OpenAI-compatible provider. Totals start at zero on node restart. The node samples every five seconds even with the browser closed, dividing the byte deltas by actual elapsed time. The visible console refreshes every 15 seconds unless a profile is open. Fleet totals are cached for up to 30 seconds; the summary time and live page may differ. MB means 1,000,000 bytes, not megabits. The first interval shows a collection message rather than a false zero.

These are application measurements, not an operating-system bandwidth or billing report. Listener counters measure TCP payloads, including agent TLS handshakes, browser assets, local polling, and health requests. AI HTTP counters measure chat request bodies when response headers arrive and response body chunks read during inference or model discovery. A request that times out before response headers can be undercounted. Database connections, CLI subprocess traffic, AI HTTP headers and transport overhead, and IP/TCP headers are excluded. Node health’s JSON export includes the sampled byte totals and bytes per second.

**Settings → AI provider → Test active model** sends one fixed JSON prompt to the saved provider. It does not submit a maintenance task, send fleet data, or reset the planner retry timer. External tests require confirmation and can consume provider quota. Settings and Node health show the last test and real inference separately, with latency, timestamps and any cooldown. These are observations, not continuous connectivity probes. Changing the active settings or restarting the node clears those observations.

**AI review capacity:** An HTTP test uses a synthetic JSON echo (up to 128 output tokens, never above the configured limit). The console measures provider-reported completion tokens divided by total wall time, including prompt processing and queuing. CLI providers, invalid responses, missing usage and samples shorter than 16 tokens do not yield a measured rate. Enter a manual rate to model those cases. An estimate is not a provider guarantee or an enrollment limit. Tests do not launch automatically on save.

For `T` output tokens per second, `B` total generated tokens per asset review (include planning, corrections and verification), `M` minutes between reviews and fraction `U` of inference time available, estimated capacity is `floor(T × 60 × M × U / B)`. Demand per asset is `B / (60 × M)` output tokens/s. At 9 TPS, 250 tokens per hourly review and 75% available time, that is **97 assets**, approximately 100. At 1,000 tokens per review the same model supports 24. These defaults are scenarios, not measurements of your workloads. Adjust for long prompts, cold starts, concurrent clients and provider limits. This does not enable or change the automatic session schedule. Check-ins, measured inventory and deterministic mitigation checks do not require a separate model call per asset.

### Monitoring history and resources

Migration `0013_monitoring.sql` stores aggregate traffic by minute and the most recently reported agent process uptime. The node records five-second byte deltas against the current UTC minute and removes buckets older than 35 days. **Today** and **This month** use UTC boundaries. The chart displays transferred MB in 1-minute, 15-minute, 2-hour or 12-hour intervals over 1 hour, 24 hours, 7 days or 30 days respectively. Hover, tap or use the arrow keys to inspect intervals. Missing measurements are not zeroes. The latest interval is partial; an abrupt stop can lose the last unsampled bytes. History starts when you install the update and survives restarts.

Per-agent traffic is tied to authenticated mTLS connections, including their handshake, not to IP addresses. These totals and AI counters reset on node restart. Agent uptime is process lifetime as of the last check-in, not host uptime. Older agents may not report it. Inference counts include manual tests and failed attempts, not model discovery or skipped cooldowns. Average duration is wall time for completed attempts. Providers may omit token usage; partial reports are not billing figures.

Node CPU uses the process share of available logical CPU capacity. RAM is the node working set (Windows) or resident set (Linux). GPU counters reflect the whole host, not just AI inference: Windows shows the busiest reported process-engine instance and summed adapter dedicated usage. Linux uses supported DRM device busy/VRAM counters. Missing counters show as unavailable. The node samples PostgreSQL database size approximately every minute; the 24-hour change requires a sample near that baseline. The JSON report includes the selected traffic history and aggregate usage, but omits individual agent monitoring records.

## AI provider settings

Migration `0012_provider_settings.sql` adds one revisioned settings row. Back up the database before upgrading the node. In **Settings → AI provider**, choose an approved profile and enter a model ID or use **List models**. Listing sends a GET to the configured OpenAI-compatible server's `/v1/models` endpoint using that profile's credentials, without prompts or fleet data. It does not test chat completion. Manual entry works even if listing is unavailable. Claude CLI profiles use their node-side sign-in and allow a blank model for the CLI default.

**Save and apply** affects subsequent calls, including those in existing sessions. In-flight calls finish with their original provider. Saved model, timeout and generation options override the selected profile's defaults across restarts; **Reload** discards edits, while **Restore node defaults** clears the override. The node records a profile-change audit event. The console does not store credentials in the preferences table or expose them to the browser.

The default profile is `[llm]` (including its environment overrides). Add optional named profiles in the [node configuration](../config/node.example.toml), then restart the node. Profiles are independent: configure each endpoint and credential separately. Keep the API root free of credentials, query parameters and the trailing `/v1`. Redirects are not followed. Additional external profiles require explicit permission in both `[llm]` and the named profile, plus console confirmation. Removing a selected profile causes the node to use its defaults at startup. Planner safety and history limits always come from `[llm]`. Avoid changing providers during sensitive workflows.

The operator token persists in browser storage after the tab closes. Use a trusted browser profile. See [Console and browser storage](../PRIVACY.md#console-and-browser-storage) for removal and token rotation guidance.

## Navigation

The console requires a bearer token. The header summarizes active modes and configured AI processing. Monitor agents report inventory and connectivity only; they cannot be selected for remote tasks.

Use **Ctrl+K** (macOS: **Cmd+K**) to find a page. Task details use `#task/<uuid>` URLs on the current console. The console polls every 15 seconds while visible unless an asset drawer is open. Software searches run only on submission or page changes; the last successful refresh is shown in the header. Refresh failures can leave old values visible.

- **Overview** counts connected agents, not healthy or compliant agents. The activity feed shows the seven most recent steps by creation time. The failure count covers up to twelve recent steps, not unique tasks. An unsuccessful attempt may belong to a recovered run.
- **Fleet** groups assets by OS platform, enrollment status, mode or software inventory quality. Click any populated count, filter by hostname prefix, exact IP, UUID, label or installed package, or use Ctrl/Cmd K for quick lookup and advisory searches. Missing, stale and partial inventory are distinct. Complete means a recent non-partial report, not security compliance. Use Details for individual sessions and evidence. Filters appear in the browser URL fragment; do not enter secrets. Saved **views** are local filter presets and grouping, not permission to act. Saved **selections** are ID lists local to this browser origin. A selection is not a live membership rule. Loading one with unavailable agents leaves the current selection unchanged. Check the target list before submitting tasks or saving schedules.
- **Tasks** requires explicit targets for new runs. Remote pickers keep selections across search pages. Console asks, process checks and scheduled procedure runs reject over 100 targets instead of truncating or silently dispatching more work; oversized scheduled probes are skipped. Review existing fleet-wide schedules before upgrading. Mitigations retain the 50-target cap. A fleet-wide selection is dynamic and excludes Monitor agents. The detail progress bar counts finished steps, including unsuccessful ones. The number of steps can change while work is in progress.
- **Approvals** counts all pending decisions and shows the oldest 100 first. It shows held work with its host, proposed operation, and policy context. Approval requires confirmation; rejection requires a note. Draft notes are not durable.
- **Schedules** starts new schedules paused unless explicitly enabled. It supports daily and weekday UTC presets with a preview. Use Custom for other five-field expressions. The preview is calculated from the browser clock, not an execution guarantee.
- **Activity** shows instruction history. The failure filter applies to the last 100 entries for the chosen scope.
- **Node health** shows observed API/database reads, configured planner, and enabled schedule count. These do not prove planner or scheduler availability. The JSON report includes aggregate counts by UTC creation date and current instruction status for today and the preceding six days. It excludes task text and output.
- **Settings** shows configured concurrency, AI processing and effective retention, and controls compact layout and saved selections. Policy is managed outside the console.

## Labels

**Labels** provides a shared directory for assets, tasks, schedules, advisories, mitigation plans, steps, sessions and enrollment keys. Click a label for exact matches across object types. Label edits accept up to 20 comma-separated names of up to 40 ASCII letters, digits or `-_.:`. Fleet, advisory and plan searches also accept a label. Labels never select task targets automatically.

![Selecting a label brings together matching assets, schedules and tasks](assets/console-labels.png)

## Task details

Each asset has its own heading with dispatch time, duration and exit code. Multiple attempts are grouped as numbered steps. Execution state and goal verification are separate: a command can succeed without meeting its goal. Review the reason, command, stdout and stderr together. Command text wraps without displacing the hostname.

For example, the scheduled question “Check whether UFW is active on both API servers” asks for a status report. Both agents can answer it successfully even if one reports an inactive firewall.

![Both firewall checks completed and verified, but api-02 reports inactive](assets/console-result.png)

## Fleet API migration

`GET /api/fleet` returns `{rows,next}` in case-insensitive hostname and UUID order. Pass the opaque `next` value back as `after` with unchanged filters. Default `limit=50`, maximum 100. The list is live, not a frozen membership snapshot. Use `q`, `package`, `os`, `mode`, `status`, `connection` (`Connected` or `Offline`), `coverage` and `eligible=true`. `/api/fleet/groups` returns counts for the same scope. `POST /api/fleet/resolve` accepts up to 100 explicit UUIDs in `ids`. Legacy `/api/agents` rejects fleets over 100 with HTTP 422 rather than returning an incomplete list. Per-host `/api/agents/{id}` remains available. Advisory assessments and labels use offset pages of 50, campaigns 10, each with a lookahead row. Health samples the first 100 active agents.

## Threat intelligence

No subscriptions are enabled by default. Configure `intelligence_sources = { vendor = "https://example.org/advisories.atom" }` at the top of node.toml, substitute an administrator-approved URL, and restart. Configured feeds default to hourly. **Sources & import** lets you enable, reschedule or pause approved endpoints. ENISA and the full CISA KEV catalog (via the official cisagov/kev-data GitHub repository) default to manual only. **Save schedule** persists the override by source name across restarts. The scheduler checks once a minute, fetching when due since the last attempt. **Sync now** works even while paused. Removing a custom URL from configuration stops further fetches. Keep source names unique and stable; a reused name inherits previous settings. No destination URL can be supplied through schedule controls. **Sync history** shows the last 50 completed attempts; 1,000 are retained. Failed downloads preserve prior data. Only configure trusted destinations; redirects are refused. Each source must fit in one page (8 MiB, 5,000 IDs, no pagination). **Sources & import** also accepts pasted documents up to 1 MiB. Loading a local file selects historical mode: new IDs enter the inbox, but existing cases receive history only, never an overwrite. Use a distinct snapshot label. Uncheck historical mode only for current data. The `manual:` and `archive:` prefixes are reserved. Do not put credentials in the feed name or content.

**ENISA EUVD exploited → Sync now** makes one request to `https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities`. It fetches the latest entries only, not the entire database. The import form also accepts this exact URL or the response JSON. CVE aliases link records to other sources; records without CVEs retain their EUVD ID. EUVD EPSS values are percentages. A populated `exploitedSince` marks known exploitation, not necessarily inclusion in CISA KEV. Review product mappings manually. For hourly refresh configure this URL under `intelligence_sources` with the name `"ENISA EUVD exploited"`.

Supported inputs: RSS items, Atom entries, CISA KEV JSON, NVD 2.0 vulnerability results (English text and CVSS), FIRST EPSS JSON and normalized records such as this fictional example:

```json
{"id":"ADV-DEMO","title":"Example configuration issue","product":"example","version":"1.0","patch":"unavailable","mitigation":"Review vendor instructions before deployment."}
```

Use a CVE or stable `ADV-` ID. Entries without CVEs get a source-scoped ID based on GUID, link or title. Imports keep the first item per ID per document. New revisions replace only that source's record; the console shows the latest 50 revisions. A missing patch field is **unknown**. CVSS uses the maximum current source score; EPSS uses the latest supplied score. The inbox prioritizes matched applications, known exploitation and active usage without changing published severity.

### Additional context and research

Enter an ID in **Mitigations → Review inventory**. Unknown IDs create unverified local worksheets. No recipe is required. In **Threat intelligence**, select an advisory in the left **Feed**. Review its history and edit the **Parameters** in the middle. The right **Assets** pane shows the saved comparison, including hosts with stale, incomplete or missing evidence. Searching the asset list does not save or reset the worksheet. On narrow screens the panes stack.

Click **Research** once to search public bulletins via Parallel's [MCP endpoint](https://mcp.parallel.ai/mcp). No Parallel account or API key is needed. The node sends only a public CVE or EUVD ID in fixed search queries. Local ADV identifiers cannot be searched. Results are unverified excerpts with source links, not automatic mappings. Use **Add to context** to copy a selected excerpt into your notes, then **Save context** to keep it. A search that finds nothing does not rule out exposure. If the public service is unavailable or rate-limited, retry later or enter context manually.

### Convert an advisory to a task

Choose **Convert Entry to Task** in **Parameters**. The selected local model drafts a question from the advisory ID, recent publisher descriptions, saved package mapping, current reviewed ranges and saved notes. Unsaved edits are not used. Research is optional; the draft does not contact Parallel or query any asset. If a cloud provider is selected, switch to a working loopback model under **Settings → AI provider**.

Review the question, correct any product or version assumptions, and select eligible assets. No hosts are preselected. **Review task** shows the scope; **Run task** is the only step that starts work. The original advisory is linked in task details. Each selected host starts with a fixed, policy-checked software inventory query rather than a model-generated script. Windows lists registered programs; Linux uses the reported package manager (dpkg, RPM, apk or pacman), or checks the OS release if the manager is unknown. The full command result is stored with the task, subject to normal output limits. The local model evaluates a bounded sample prioritizing matches to the question, plus available inventory evidence. Only recognized read-only or package queries are eligible as follow-ups. Monitor agents are ineligible.

Package lists may miss applications deployed as standalone archives, web services or containers. For example, a missing Nu Html Checker package does not rule out a deployed `vnu.war`. If the available evidence cannot establish applicability, treat the result as unknown.

Check the evidence on each host. **Affected**, **not affected** and **unknown** are model assessments, not proof of vulnerability or protection. A successful task is not a clean bill of health. The task does not change the saved mapping or automatically start mitigation.

### Compare inventory

Include a line such as `Package: php8.1-cli` and click **Use package in inventory check** to populate the package field. This does not save a mapping or run a command. Confirm the installed name, exact version or vendor release rules and choose **Save & compare inventory**. Neither research nor an inventory match verifies mitigation. For ongoing verification, configure a reviewed `mitigation_catalog` check set and select a first test host (canary) before promoting checks.

![SQLite CVE-2025-6965 with the Ubuntu package rule and per-host assessments](assets/console-advisory.png)

### Review package applicability

See the [SQLite walkthrough](console-tour.md#0027--review-the-sqlite-advisory) for examples just below and exactly at Ubuntu’s first fixed build.

Map the advisory to the installed binary package name, not necessarily the vendor’s source package name. Matching ignores case and accepts Debian multiarch suffixes (for example `example` matches `example:amd64`). Use a literal version for candidate matching or expand **Vendor version ranges** and choose **Add release rule**. Check the original vendor notice before confirming. Enter a public HTTPS bulletin URL without secrets; it is recorded in the audit log, not fetched or independently validated. **Reassess inventory** reads the latest observations without running commands.

- Debian and Ubuntu: record the exact numeric OS release and its first fixed package build including epoch and downstream security revision. Use the vendor’s backport threshold, **not** the upstream project release. For example, with a fictional Ubuntu 22.04 threshold `1:2.0-1ubuntu0.10`, `1:2.0-1ubuntu0.9` is below the fix; Ubuntu 24.04 requires its own separate rule. New opt-in Linux agents read `ID` and `VERSION_ID` from `/etc/os-release` alongside package inventory. Missing release, unsupported distribution or mismatched package source stays unknown.
- Windows: select SemVer only when the vendor explicitly uses semantic versions. Registry and Get-Package entries are supported. Four-component build numbers are not SemVer and remain unknown.
- Each rule covers `[introduced, fixed)`; omit introduced only if all earlier builds are in scope. Up to 16 different release scopes are supported per mapping, one continuous range per scope. The node does not infer rules from untrusted feed text, resolve CPEs or support RPM ordering. A changed source report or 30-day review expiry requires review before reuse. Open **Version rules need review** to find stale rules. Saving replaces the entire rule set.
- Inventory matches in the inbox count candidates, not verified vulnerabilities. Missing, stale or partial inventory never passes a version threshold. Neither dormancy nor a matching build proves the serving runtime is safe. Evaluate prerequisites, application health and mitigation evidence separately. Nothing in an advisory authorizes an action or goes into a command.

## Mitigation assurance

For a version comparison, open **Mitigations**, enter the ID and choose **Review inventory**. This works without a catalog and does not execute commands.

![Inventory review remains available when the approved check catalog is empty](assets/console-mitigations.png)

For recurring checks, open the advisory in **Threat intelligence → Review approved checks**. The catalog is empty by default; the check set and first test host controls appear only after a recipe is configured. A node administrator must review vendor guidance, determine applicability and supply the recipe in `node.toml`. Source references are operator-provided, not authenticated by AInguard. Use a new version for every edit. Only Linux agents reporting a boot ID support assurance today. Windows inventory and advisory assessments still work.

This **fictional** verification-only example assumes a separately installed local health monitor. Do not deploy it as a PHP fix. The monitor must obtain a fresh response from the affected application pool under normal request handling, reject stale samples and publish only bounded, non-secret status. Do not expose `phpinfo()` or rely on CLI `php -i`. Check every affected FPM pool or Apache runtime, including overrides and restarted workers. A file hash or service PID alone cannot prove effective settings.

```toml
[mitigation_catalog.example_fpm]
version = "1"
platform = "linux"
guidance = "Example only: replace with vendor bulletin and revision"
impact = "Manual configuration change and graceful worker reload; check application compatibility"
rollback_notes = "Restore the reviewed backup, reload workers and recheck health under change control"
interval_minutes = 15
review_days = 7
checks = [
  { label = "Serving pool effective setting", command = "cat /run/example-monitor/pool-status", expected = "effective" },
  { label = "Application health", command = "cat /run/example-monitor/request-status", expected = "healthy" }
]
patch_checks = [
  { label = "Vendor-fixed build serving requests", command = "cat /run/example-monitor/build-status", expected = "fixed" },
  { label = "Application health", command = "cat /run/example-monitor/request-status", expected = "healthy" }
]
```

- Select 1–50 affected assets and one canary. Creating the plan starts recurring **read-only** checks on that canary. Promote only after a fresh pass. Promotion schedules checks, not changes. Busy agents wait. A check must be allowed as read-only or package query by policy. Each set has at most 12 commands.
- Optional automation requires `preflight` checks (same structure), paired single-command `apply` and `rollback` entries, and policies permitting those specific install/restart actions at both ends. Never relax policy for arbitrary shell text. For other changes use your normal change process, then **Verify now**. An operator requests each change and approves it separately in **Approvals**. An apply needs a passing preflight on that boot within 30 minutes and a verified temporary control on the canary for wider deployment. The existing dispatch limits still apply. Rollback is offered for recorded successful applications; recover partial failures manually. Recheck after either change. No automatic rollback or workaround removal.
- Verification requires every step to complete on the same boot, exit zero, emit no stderr and match expected stdout after trimming surrounding ASCII spaces, tabs and line breaks. Truncation, dry runs, missing results, timeouts and policy failures never pass. An offline agent, reboot or evidence older than two check intervals cannot count as protected. A later failed check after a pass shows **drift**. Open **Evidence & timeline** to compare expectations with observations and export a snapshot (latest 500 steps, output previews). Reopen for fresh results. Optional **Explain** sends bounded evidence to the configured model and cannot change the verdict.
- The scheduler checks once a minute. Pause cancels queued steps, not commands already sent. Resume returns to canary scope. Expiry or a changed recipe requires review; create a replacement plan. **Verify permanent fix** switches scheduled checks to the independent patch set. Verify the serving build, review workaround removal separately, and rerun checks after removal. **Verify now** switches back to temporary checks.
