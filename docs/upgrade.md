# AInguard installation and upgrade notes

## Upgrade to the current development branch

The current branch includes 25 migrations. The v0.2.0-alpha release included 14. The first 11 are unchanged from the public v0.1.0-alpha tag. Use the same PostgreSQL 19 database, node CA and enrolled agent state for this upgrade. **Do not run `ca init` again.** The new agent check-in fields are optional; update the node first.

1. Pause schedules and allow active tasks to finish. Stop the node and make a verified backup of the database, private configuration, CA material and current executables. Rehearse recovery on an isolated copy.
2. Build the new checkout with `cargo build --locked --release --workspace`. Replace the node executable and run `ainguard-node --config /path/to/node.toml migrate` with its service environment. Expect 25 successful migrations through `0025_advisory_tasks.sql`. Merge the `classify-windows-program-inventory` rule from `config/policy.toml` into custom policies if you want the exact registry query classified as read-only. Upgrade Windows agents as well to use native command execution instead of requiring `sh`.
3. Start the node and refresh the browser. Confirm `/healthz`, console authentication, provider settings and agent check-ins. Update each agent with its existing state directory; do not enroll it a second time.
4. Review [profile opt-in](operations-console.md#asset-profiles) and [monitoring retention](operations-console.md#monitoring-history-and-resources) before restoring schedules. No historical bandwidth is reconstructed. The database growth comparison needs a 24-hour baseline.

Migrations are forward-only. To roll back, stop the new services and restore the matching pre-upgrade backup and executables together. Do not edit the migration ledger.

## Fresh installations and development builds

Start with an empty PostgreSQL database, a dedicated node CA directory and a separate state directory for each new agent. The Community Preview has its own schema baseline. **Do not point the preview at a database from a development build.** Its migration checksums can differ. Never clear migration records or overwrite an existing CA to force an upgrade.

Keep any previous installation, configuration and verified backups separate. Follow the [deployment guide](deployment.md) to initialise a fresh installation. The console uses only its own AInguard browser settings. Enter the new operator token when prompted and recreate saved selections as needed.

## Software lookup rollout

Migration 0025 adds a nullable `asks.advisory_id` for read-only advisory tasks. Existing tasks are unchanged. Apply this migration before starting the updated node; the column itself does not change the agent protocol. Update both node and agents for the current query recognition and secret protections.

Migration 0024 adds a nullable package path and two ordered prefix indexes on `software_usage`. Budget index build time, disk space and a maintenance window for large fleets; index creation can block writes. Upgrade the node before agents. The usage API now requires a nonblank search and uses cursor paging. Paths require a second local opt-in. See [Software usage](operations-console.md#software-usage).

## Operator context rollout

Migration 0023 retires the manual Findings tracker. Remove calls to `/api/findings` and `/api/fleet/summaries` before updating clients. Planner summaries remain in individual asset details. If operator records exist, they are preserved in `archived_operator_records` outside the console. Upgrade the agents for on-demand software refresh; older agents do not acknowledge refresh requests. Local collection opt-ins still apply.

## Fleet explorer rollout

Migration `0022_fleet_explorer.sql` builds indexes and backfills a narrow coverage table. Budget maintenance time and disk space on large existing fleets; index creation can block writes. Migrate legacy `GET /api/agents` callers to [paged fleet reads](operations-console.md#fleet-api-migration) before exceeding 100 agents. Check your scheduled probes and procedures: runs over 100 targets are refused, not partially dispatched. A saved search does not authorize bulk execution. No new agent is required for paging; distribution-specific version reviews require an agent reporting distribution evidence.

## Configuration checklist

- Set the database URL explicitly in the node configuration or via `AINGUARD_DATABASE_URL`. Supply the correct file with `--config`.
- If enabling the loopback console, supply a unique random `web_token` or `AINGUARD_WEB_TOKEN` of at least 32 printable ASCII characters without spaces.
- Review the provider’s data handling before enabling external processing. See [Privacy](../PRIVACY.md).
- New CLI enrollment keys default to Moderate, allowing automatic package changes and recognized service restarts. Use `--mode monitor` for inventory only. Existing agent modes do not change. The initial hourly review is paused. Review agent permissions, schedules and target selections before starting work.

## Future AInguard releases

1. Read the [changelog](../CHANGELOG.md) and confirm that the new release supports your installed version. A database backup is not proof of upgrade compatibility.
2. Verify a [backup and restore drill](../RUNBOOK.md) using the installed version. Record configuration, service identities, data locations and database settings.
3. Follow the [deployment upgrade sequence](deployment.md#11-upgrade-and-uninstall). Keep existing state directories and CA material intact. Use the new binary's embedded migrations only for a supported upgrade path.
4. Verify node health, agent connectivity, console access, schedules and backup settings before resuming automated work.
