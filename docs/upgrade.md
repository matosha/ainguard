# AInguard installation and upgrade notes

## First public preview

Start with an empty PostgreSQL database, a dedicated node CA directory and a separate state directory for each new agent. The Community Preview has its own schema baseline. **Do not point the preview at a database from a development build.** Its migration checksums can differ. Never clear migration records or overwrite an existing CA to force an upgrade.

Keep any previous installation, configuration and verified backups separate. Follow the [deployment guide](deployment.md) to initialise a fresh installation. The console uses only its own AInguard browser settings. Enter the new operator token when prompted and recreate saved selections as needed.

## Configuration checklist

- Set the database URL explicitly in the node configuration or via `AINGUARD_DATABASE_URL`. Supply the correct file with `--config`.
- If enabling the loopback console, supply a unique random `web_token` or `AINGUARD_WEB_TOKEN` of at least 32 printable ASCII characters without spaces.
- Review the provider’s data handling before enabling external processing. See [Privacy](../PRIVACY.md).
- New enrollment keys default to Monitor. The initial hourly review is paused. Review agent permissions, schedules and target selections before starting work.

## Future AInguard releases

1. Read the [changelog](../CHANGELOG.md) and confirm that the new release supports your installed version. A database backup is not proof of upgrade compatibility.
2. Verify a [backup and restore drill](../RUNBOOK.md) using the installed version. Record configuration, service identities, data locations and database settings.
3. Follow the [deployment upgrade sequence](deployment.md#11-upgrade-and-uninstall). Keep existing state directories and CA material intact. Use the new binary's embedded migrations only for a supported upgrade path.
4. Verify node health, agent connectivity, console access, schedules and backup settings before resuming automated work.
