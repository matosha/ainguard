# AInguard Operator & Incident Runbook

This runbook covers critical administrative, operational, and disaster-recovery procedures for a AInguard deployment.

Commands are written as the **installed binaries** — `ainguard-node`, `ainguard-agent`,
`ainguard-backup` — because that is what runs on a production node, and a node host has
no reason to carry a Rust toolchain or a source checkout. If you are working from a
checkout in development, prefix the same subcommand with `cargo run -p ainguard-node -- `;
the arguments are identical.

For how the system fits together, and for installing it in the first place, see
[docs/architecture.md](docs/architecture.md) and [docs/deployment.md](docs/deployment.md).

---

## 1. CA Key Management, Backup & Disaster Recovery

> [!IMPORTANT]
> The backup script encrypts the CA archive, **not** the separate PostgreSQL dump (`db.dump`). Protect the entire backup destination and any off-site copies. See [Retention and deletion](PRIVACY.md#retention-and-deletion).

### Key Locations
On the node host:
- `/var/lib/ainguard-node/ca/ca.key` (Mode: `0600`, Owner: `ainguard`) — CA private key.
- `/var/lib/ainguard-node/ca/ca.crt` (Mode: `0644`) — CA public certificate.
- `/var/lib/ainguard-node/ca/server.key` (Mode: `0600`) — Node server private key.
- `/var/lib/ainguard-node/ca/server.crt` (Mode: `0644`) — Node server public certificate.

> [!CAUTION]
> The node CA private key (`ca.key`) is the root of trust for all mTLS authentication across the fleet. **Loss of this key prevents any further agent enrollment or certificate rotation.** Compromise of this key allows unauthorized nodes to impersonate the central authority and issue valid agent certificates.

### What must be backed up
Two things, and they are useless apart:

| Piece | Why it matters |
| :--- | :--- |
| CA material (`ca.key` + `ca.crt`) | Without it the fleet can never enroll or rotate a certificate again. |
| The Postgres database | Agent inventory, binding keys, sessions, instructions, results, audit log. Without it the CA is intact but the node has amnesia. |

A CA backup with no database backup restores a node that can issue certificates to nobody, for nothing.

### Automated Backup

`deploy/backup.sh` takes both halves in one run and **verifies what it wrote before it reports success**:

1. tars the CA directory and encrypts it with GPG (symmetric AES256, or to a GPG key if you set one);
2. `pg_dump --format=custom` of the database;
3. writes a `MANIFEST` and `SHA256SUMS`;
4. decrypts the CA archive it just wrote and proves the restored `ca.crt` matches the digest recorded in the manifest, checks the extracted `ca.key` is a real PEM private key, and runs `pg_restore --list` over the dump to prove PostgreSQL can read it.

If any of that fails, the run exits non-zero, **deletes the archive**, and prints `backup: FATAL` — an unverified backup never reports success.

#### Install

```bash
install -m 0755 deploy/backup.sh /usr/local/bin/ainguard-backup
install -m 0644 deploy/ainguard-backup.service /etc/systemd/system/
install -m 0644 deploy/ainguard-backup.timer   /etc/systemd/system/

# One-time: the archive passphrase. Keep it somewhere other than the node —
# a backup encrypted with a key that only exists on the box you are backing up
# is not an offline backup.
head -c 32 /dev/urandom | base64 > /etc/ainguard-node/backup.passphrase
chmod 600 /etc/ainguard-node/backup.passphrase

systemctl daemon-reload
systemctl enable --now ainguard-backup.timer
systemctl list-timers ainguard-backup.timer

# Take the first one now rather than discovering a problem at 02:17.
systemctl start ainguard-backup.service
systemctl status ainguard-backup.service
```

#### Configuration

Every value has a default; override them in `/etc/systemd/system/ainguard-backup.service.d/*.conf` (or the environment, when running the script by hand). Nothing is hardcoded.

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `BACKUP_DIR` | `/var/backups/ainguard` | Destination. Refused if world-accessible. |
| `BACKUP_CA_DIR` | `/var/lib/ainguard-node/ca` | CA directory to archive. |
| `BACKUP_RETENTION_DAYS` | `30` | Prune archives older than this. |
| `BACKUP_RETENTION_MIN` | `3` | …but never keep fewer than this many. |
| `BACKUP_PASSPHRASE_FILE` | `/etc/ainguard-node/backup.passphrase` | Must be mode `0600`. |
| `BACKUP_GPG_RECIPIENT` | *(unset)* | If set, encrypt to this GPG key instead of a passphrase. |
| `AINGUARD_BACKUP_DSN` | *(unset)* | Postgres DSN, highest precedence. |
| `AINGUARD_DATABASE_URL` | *(unset)* | Postgres DSN, same variable the node reads. |
| `BACKUP_NODE_CONFIG` | `/etc/ainguard-node/node.toml` | Fallback: read `database_url` from here. |

The timer runs nightly at `02:17` with up to 45 minutes of jitter, and `Persistent=true` so a node that was down runs the backup when it comes back instead of skipping the day.

#### Day-to-day commands

```bash
ainguard-backup run              # take a backup (same as no argument)
ainguard-backup verify <dir>     # re-verify an existing archive
ainguard-backup list             # archives, newest first
ainguard-backup status           # newest archive + whether it verifies
```

`status` exits non-zero if the newest archive is present but failing verification — wire it into your monitoring; an archive that cannot be restored is an outage waiting to happen.

#### Offline copy

The script deliberately does **not** push anywhere: an automated system that can reach your only copy can also delete it. Copy the newest archive to offline/cold storage yourself, on a schedule you control:

```bash
rsync -a --delete /var/backups/ainguard/latest/ backup-host:/cold/ainguard-ca/
```

### Manual Backup Procedure (fallback)

If the automation is unavailable, the manual path still works — but note it covers only the CA half, which is the gap the script exists to close:

1. Create an offline, encrypted backup of `/var/lib/ainguard-node/ca/ca.key`:
   ```bash
   tar cz -C /var/lib/ainguard-node/ca ca.key ca.crt | gpg -c -o /root/ainguard-ca-backup.tar.gz.gpg
   ```
2. Store the encrypted archive in offline secure cold storage (e.g. air-gapped USB, corporate secrets vault).
3. Separately, dump the database:
   ```bash
   pg_dump --format=custom --file=/root/ainguard-db.dump "$AINGUARD_DATABASE_URL"
   pg_restore --list /root/ainguard-db.dump >/dev/null && echo "dump is readable"
   ```

### Restore Drill — rehearse this

**A backup that has never been restored is an assumption, not a control.** Reading this section is not rehearsing it: schedule the drill (quarterly at minimum, and after any change to `backup.sh`, the schema, or the CA layout) and run it end to end against a scratch environment. Record the date and who ran it.

The drill below restores a real archive into a throwaway database and directory. It never touches the live node.

```bash
# 0. Scratch space and the archive under test.
DRILL=$(mktemp -d /tmp/ainguard-drill.XXXXXX)
ARCHIVE=/var/backups/ainguard/latest          # or a specific 20260910T021700Z/
PASS=/etc/ainguard-node/backup.passphrase

# Substitute your own host, role and password below. `ainguard:ainguard` is the local
# development default in config/node.example.toml. It is not a credential on a
# production host. On a real node read the real DSN from node.toml.
DSN=postgres://ainguard:ainguard@127.0.0.1:5432/ainguard_drill

# createdb/dropdb/psql below must reach the same server. Set these once here
# rather than sprinkling -h/-U/-W through every command. The role needs
# CREATEDB for step 4 — use a maintenance role if the node's own role does not
# have it (`psql -c 'ALTER ROLE <you> CREATEDB'`, or run step 4 as postgres).
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=ainguard PGPASSWORD=ainguard

# 1. Verify the archive before restoring anything from it.
ainguard-backup verify "$ARCHIVE"             # must print "VERIFY OK"

# 2. Restore the CA.
mkdir -p "$DRILL/ca"
gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$PASS" \
    --decrypt --output "$DRILL/ca.tar.gz" "$ARCHIVE/ca.tar.gz.gpg"
tar xzf "$DRILL/ca.tar.gz" -C "$DRILL/ca"
chmod 600 "$DRILL/ca/ca.key"

# 3. The restored CA must be the CA the fleet already trusts.
sha256sum "$DRILL/ca/ca.crt"
grep '^ca_crt_sha256=' "$ARCHIVE/MANIFEST"    # the two hashes must be identical
AINGUARD_NODE_DIR="$DRILL/ca" ainguard-node ca fingerprint
# ^ must equal the ca-pin agents were enrolled with. If it differs, every
#   agent will refuse the node — stop and investigate before going further.

# 4. Restore the database into a throwaway database.
createdb ainguard_drill
pg_restore --no-owner --no-privileges --exit-on-error -d "$DSN" "$ARCHIVE/db.dump"

# 5. The strongest check: point the real binary at the restored database.
cat > "$DRILL/node.toml" <<EOF
database_url = "$DSN"
ca_dir = "$DRILL/ca"
EOF
ainguard-node --config "$DRILL/node.toml" agents list
ainguard-node --config "$DRILL/node.toml" audit --limit 5

# 6. Clean up. Do not leave a drill database lying around.
dropdb ainguard_drill
rm -rf "$DRILL"
```

**What "pass" looks like:**

- Step 1 prints `VERIFY OK`, and exits 0.
- Step 3's two `ca.crt` hashes are identical, and the fingerprint matches the fleet's recorded pin.
- Step 4's `pg_restore` exits 0 under `--exit-on-error` (no warnings promoted to failure).
- Step 5 prints the enrolled fleet, an audit trail, or `no agents enrolled` — **any of those is a pass; an error is not.** Reaching the table-listing code path proves the schema, the row types and the binary's queries all survived the round trip.
- The migration count in the drill database matches `ls crates/node/migrations/*.sql`:
  ```bash
  psql "$DSN" -tAc 'select count(*) from _sqlx_migrations'
  ```

**What "fail" looks like:** a missing or empty `db.dump`, `pg_restore` reporting `unrecognized file format`, a fingerprint mismatch, or a dump that restores but has zero rows in `agents` when the live node has agents. Any of these means the backup is not a backup — treat it as an incident and fix it before the next drill is due.

### Key Rotation / Re-keying
If the CA key is compromised or needs scheduled replacement:
1. Revoke existing agents via operator CLI:
   ```bash
   ainguard-node agents revoke <AGENT_UUID>
   ```
2. Delete the old CA directory on the node:
   ```bash
   rm -rf /var/lib/ainguard-node/ca
   ```
3. Initialize a new CA with updated SANs:
   ```bash
   ainguard-node ca init --san DNS:ainguard-node.example.com --san IP:10.0.0.10
   ```
4. Issue fresh binding keys for all target assets:
   ```bash
   ainguard-node key create --mode <monitor|passive|moderate|aggressive> --label <asset-label>
   ```
5. Re-enroll agents using the newly generated keys and CA pin.

> [!IMPORTANT]
> Rotation invalidates the *old* CA but not the *old archives*. An archive taken before a rotation will fail a `ca fingerprint` comparison against the current fleet — that is expected, not corruption. The `ca_crt_sha256` recorded in each archive's `MANIFEST` is the authority for that archive.

---

## 2. Managing High-Risk Approvals

In `passive` and `moderate` modes, commands classified with elevated risk (restarts, reboots) halt execution until an operator explicitly authorizes them.

### Approving or Rejecting Queued Instructions

1. **List all instructions waiting for operator review:**
   ```bash
   ainguard-node approvals
   ```
   Example output:
   ```
   ID                                   AGENT                                MODE     PHASE      RISK     COMMAND
   -----------------------------------------------------------------------------------------------------------------------
   b0e5bfbe-9071-4a11-a89e-ec880b991b10 4f981290-763d-4c31-9f9c-7cc039649980 moderate remediate reboot   systemctl reboot
   ```

2. **Approve instruction:**
   ```bash
   ainguard-node approve b0e5bfbe-9071-4a11-a89e-ec880b991b10
   ```
   The next time the agent checks in, the instruction will be dispatched immediately.

3. **Reject instruction with feedback:**
   ```bash
   ainguard-node reject b0e5bfbe-9071-4a11-a89e-ec880b991b10 --note "Cannot reboot during business hours"
   ```
   The LLM planner receives this rejection note on its next evaluation turn to choose an alternative strategy.

---

## 3. Investigating Stalled or Failed Sessions

A session transitions to `stalled` under the following conditions:
- Repeated LLM schema/parse errors (exceeding 3 correction retries).
- Policy violations in succession (exceeding 3 policy rejections).
- Session length exceeding 60 turns.
- In-flight instruction timeout leash expired.

### Triage Steps

1. **Check Session Status:**
   ```bash
   ainguard-node session status <AGENT_UUID>
   ```

2. **Inspect Audit History:**
   ```bash
   ainguard-node audit --agent <AGENT_UUID> --limit 50
   ```

3. **Check Context Profile:**
   ```bash
   ainguard-node context <AGENT_UUID>
   ```

4. **Force a New Session or Re-Recon:**
   To abort a stalled session and trigger a fresh discovery run:
   ```bash
   ainguard-node session abort <AGENT_UUID>
   ainguard-node session start <AGENT_UUID> --recon
   ```
   `session abort` takes no reason flag; the abort is recorded in the audit log as
   `session.aborted` with the operator as actor.

---

## 4. Agent Emergency Suspension & Revocation

If an agent is compromised or behaving unexpectedly:

```bash
# Temporarily suspend agent (agent check-ins return 403 Forbidden)
ainguard-node agents suspend <AGENT_UUID>

# Restore agent
ainguard-node agents resume <AGENT_UUID>

# Permanently revoke agent (cannot be resumed; requires complete re-enrollment)
ainguard-node agents revoke <AGENT_UUID>
```

---

## 5. When the Database Is Unreachable

Operator CLI commands that need Postgres (`agents`, `approvals`, `session`, `key`, `instructions`, `audit`, `context`, `migrate`) block for **~30 seconds** before failing with a connection error — that is sqlx's pool acquire timeout, not a hang.

- If every DB-backed command is slow-then-fails, check Postgres before anything else: `pg_isready`, then the `database_url` in `/etc/ainguard-node/node.toml` (or `AINGUARD_DATABASE_URL`).
- The CA surface (`ca init`, `ca fingerprint`, `ca reissue-server`) is deliberately database-free and keeps working during a database outage — that is when you are most likely to need it.
- An agent whose check-in fails keeps retrying; nothing is lost, but no instructions dispatch until the node recovers.
