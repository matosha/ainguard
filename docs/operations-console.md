# AInguard operations console

Build the node and run `cargo run -p ainguard-node -- migrate` with the same configuration used by the node before deploying the updated console. Migration `0011_console.sql` adds `console_findings`. Restart the updated node and reload the console. No frontend build or external font/icon service is required.

The operator token persists in browser storage after the tab closes. Use a trusted browser profile. See [Console and browser storage](../PRIVACY.md#console-and-browser-storage) for removal and token rotation guidance.

## Navigation

The console requires a bearer token. The header summarizes active modes and configured AI processing. Monitor agents report inventory and connectivity only; they cannot be selected for remote tasks.

Use **Ctrl+K** (macOS: **Cmd+K**) to find a page. Task details use `#task/<uuid>` URLs on the current console. The console polls every five seconds while visible; the last successful refresh is shown in the header. Refresh failures can leave old values visible.

- **Overview** counts connected agents, not healthy or compliant agents. The activity feed shows the seven most recent steps by creation time. The failure count covers up to twelve recent steps, not unique tasks. An unsuccessful attempt may belong to a recovered run.
- **Fleet** shows connectivity and active session phase. Saved selections are ID lists local to this browser origin. A selection is not a live membership rule. Loading one with unavailable agents leaves the current selection unchanged. Check the target list before submitting tasks or saving schedules.
- **Tasks** requires explicit targets for new runs. A fleet-wide selection is dynamic and excludes Monitor agents. The detail progress bar counts finished steps, including unsuccessful ones. The number of steps can change while work is in progress.
- **Approvals** shows held work with its host, proposed operation, and policy context. Approval requires confirmation; rejection requires a note. Draft notes are not durable.
- **Schedules** starts new schedules paused unless explicitly enabled. It supports daily and weekday UTC presets with a preview. Use Custom for other five-field expressions. The preview is calculated from the browser clock, not an execution guarantee.
- **Activity** shows instruction history. The failure filter applies to the last 100 entries for the chosen scope.
- **Node health** shows observed API/database reads, configured planner, and enabled schedule count. These do not prove planner or scheduler availability. The JSON report includes aggregate counts by UTC creation date and current instruction status for today and the preceding six days. It excludes task text and output.
- **Settings** shows configured concurrency, AI processing and effective retention, and controls compact layout and saved selections. Policy is managed outside the console.

## Findings

Planner summaries are shown separately from operator records. A summary does not create or close a finding. Each operator finding has a title, severity, affected assets and evidence. Advance it through **Detected → Reviewed → Remediation pending → Verified → Resolved**, supplying evidence at each step. Verified means operator-attested, not independently checked by AInguard. Concurrent updates based on an old stage are rejected. Enable **Include resolved** to see closed findings.

Findings and notes are stored as plain text in the node database, independent of agent and task retention. Do not enter credentials or sensitive output. All console operators share these records; there is no per-operator identity or automatic expiry. Saved selections and layout preferences live in local browser storage; connectivity and checkbox filters last for the browser tab.
