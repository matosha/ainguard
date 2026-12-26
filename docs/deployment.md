# Deploying AInguard

This is the install procedure for an AInguard deployment from a source checkout: one
**node** host (the central server: PostgreSQL, CA, planner, console) and one or
more **agent** hosts (the managed assets). It is written to be followed
literally, root shell throughout, on the node host unless a step says otherwise.

Operational procedures — key rotation, the restore drill, incident triage — live
in [RUNBOOK.md](../RUNBOOK.md). This document stops at "the fleet is up".

Nothing here is automated by the repository yet: there is no `Makefile`, no
`install.sh`, and no packaging. Every step below is one you run.

---

## 1. Prerequisites

### Host

- Linux with **systemd**. The units use `ProtectSystem=strict`,
  `RuntimeDirectory`, `KillMode=control-group` and slice resource accounting;
  this is not a SysV or container-without-systemd install path. Verified against
  systemd 257 (Debian 13).
- A **cgroup v2 (unified)** hierarchy for the agent slice's `MemorySwapMax` and
  the rest of its resource bounds. Check:

  ```bash
  stat -fc %T /sys/fs/cgroup        # must print cgroup2fs
  ```

- For the **node**, a PostgreSQL 19 server (see §4). The agent host needs neither
  PostgreSQL nor a CA.

### Rust toolchain

- **Current stable Rust** — the workspace uses edition 2024. The repository ships a `rust-toolchain.toml` pinning
  `channel = "stable"` with the `rustfmt` and `clippy` components, so a `rustup`
  install picks up the stable channel with no extra flags — and
  auto-installs it on the first `cargo build` if it is missing.
- A C compiler and CMake. AWS-LC builds native code; there is no
  OpenSSL dependency.
- For the static musl cross-build of the agent only (§2.3): the musl target and
  a musl C compiler (`musl-tools` on Debian/Ubuntu).

```bash
# Debian/Ubuntu
apt-get install -y build-essential cmake pkg-config
rustup toolchain install stable
```

### PostgreSQL client tools

The backup job shells out to `pg_dump` and `pg_restore`, and calls `gpg`, `tar`,
`flock` (util-linux) and `sha256sum`. Install them on the node host:

```bash
apt-get install -y postgresql-client-19 gnupg tar util-linux coreutils
```

Use PostgreSQL 19 client tools with the PostgreSQL 19 server. An older `pg_dump` cannot back up a newer server. If your distribution does not provide version 19, consult the [official PostgreSQL packages](https://www.postgresql.org/download/linux/).

### The LLM backend decision

This is the one choice you have to make before writing `node.toml`, because it
decides what has to reach the node host. Pick one of three:

| Backend | `[llm] provider` | What the node host needs |
| :--- | :--- | :--- |
| Local `llama.cpp` | `llama` (default) | An OpenAI-compatible server on `base_url` — typically another process on the node host on `127.0.0.1:8080`. No credentials. |
| Hosted OpenAI-compatible endpoint | `llama` | Outbound HTTPS from the node host to `base_url`, and an `api_key` (prefer `AINGUARD_LLM_API_KEY` in the unit's environment over the config file). |
| Claude CLI | `claude` | An authenticated `claude` executable on the node host. **See the caveat below.** |

Notes that decide which of these actually works for you:

- **Reasoning models** (Qwen3, DeepSeek-R1, …) return an empty JSON contract
  unless `disable_thinking = true` is set — their thinking preamble consumes the
  whole token budget. This is the single most common "the planner does nothing"
  report. See `config/node.example.toml`.
- **The `claude` backend does not currently fit the shipped unit.**
  `deploy/ainguard-node.service` sets `ProtectHome=true`, which hides `/root` and
  `/home` from the service, and runs as `User=ainguard`. The Claude CLI keeps its
  credentials in a per-user location under `$HOME`, so a normal per-user install
  of the CLI will not be able to authenticate inside that sandbox. There is no
  shipped fix for this. If you want the `claude` backend under systemd, you must
  put the CLI and its credential store somewhere the sandbox can see — its
  `$HOME` is `/var/lib/ainguard-node` (§3) — or relax the hardening with a drop-in
  (`ProtectHome=false`). Neither path is exercised by CI. The `llama` backend
  has no such constraint and is the default.

---

## 2. Build

### 2.1 Standard build

```bash
git clone https://github.com/matosha/ainguard.git AInguard
cd AInguard
cargo build --release
```

This produces exactly two binaries:

| Binary | Built from | Runs on |
| :--- | :--- | :--- |
| `target/release/ainguard-node` | `crates/node` | the node host |
| `target/release/ainguard-agent` | `crates/agent` | every managed asset |

`ainguard-common` is a library, not a binary. **There is no `ainguard-backup`
binary** — the backup job is the shell script `deploy/backup.sh`, which
`deploy/ainguard-backup.service` expects to find installed at
`/usr/local/bin/ainguard-backup` (§10). Easy to trip over when reading the unit
alone.

The node is a single self-contained binary: migrations
(`crates/node/migrations/`) and prompt templates (`prompts/`) are compiled in via
`sqlx::migrate!` and `include_str!`, so there is nothing to copy alongside it.

### 2.2 Verification

```bash
./target/release/ainguard-node --version
./target/release/ainguard-agent --version
```

Each prints its name and version and exits 0 — a fast check that the toolchain
produced something runnable before you put it in `/usr/local/bin`.

### 2.3 Static musl build for the agent (optional)

The agent is the piece you push to managed hosts, whose glibc version you may not
control. A fully static binary avoids that dependency entirely:

```bash
rustup target add x86_64-unknown-linux-musl
apt-get install -y musl-tools          # provides musl-gcc, needed for native dependencies
cargo build --release -p ainguard-agent --target x86_64-unknown-linux-musl
```

The result is `target/x86_64-unknown-linux-musl/release/ainguard-agent` — a
`static-pie linked` ELF with no dynamic dependencies, so it runs on any x86-64
Linux regardless of libc. Confirmed against this tree: the build completes and
produces that binary.

**Honesty about this path:** it is undocumented anywhere else in the repository —
there is no `.cargo/config.toml`, no CI job, no build script, and no mention in
the README. The command above is the plain `cargo` invocation plus the target;
nothing in the repo selects musl-specific settings. The static link works because
the TLS stack uses rustls with AWS-LC, not OpenSSL. Revalidate this target before deployment.
Only the agent has been built this way; the node has not, and is not expected to
need it.

---

## 3. The service account and directories

Every unit that names `User=ainguard` assumes an account that nothing else creates,
and three unit `WorkingDirectory=` settings assume directories that do not exist
on a fresh host. Both are now described by files in `deploy/`.

### 3.1 Preferred: sysusers/tmpfiles

The pair `deploy/ainguard.sysusers` and `deploy/ainguard.tmpfiles` is the declarative
form of both steps:

```bash
install -m 0644 deploy/ainguard.sysusers /usr/lib/sysusers.d/ainguard.conf
install -m 0644 deploy/ainguard.tmpfiles /usr/lib/tmpfiles.d/ainguard.conf
systemd-sysusers
systemd-tmpfiles --create
```

This creates the account (uid allocated by the system; nothing depends on the
number) and the five directories with the owners and modes the units expect:

| Path | Mode | Owner | Why |
| :--- | :--- | :--- | :--- |
| `/etc/ainguard-node` | `0750` | `root:ainguard` | node config, `backup.passphrase` |
| `/etc/ainguard-agent` | `0700` | `root:root` | agent private key + pinned CA |
| `/var/lib/ainguard-node` | `0750` | `ainguard:ainguard` | node working dir, CA parent |
| `/var/lib/ainguard-agent` | `0750` | `root:root` | agent working dir |
| `/var/backups/ainguard` | `0750` | `root:root` | backup destination |

`/var/lib/ainguard-node/ca` is deliberately **not** created here — `ca init` makes
it with the key's own modes (§6). `/run/ainguard-backup` is not either; the backup
unit declares it as a `RuntimeDirectory`.

The one entry worth explaining is `/etc/ainguard-node`. Its `0750` is deliberate —
the passphrase that decrypts every CA backup lives there, so it is not
world-readable. But its **group is `ainguard`, not `root`**, because
`ainguard-node.service` runs as `User=ainguard` and has to traverse this directory to
read its own config from `/etc/ainguard-node/node.toml`. A root-owned, root-grouped
`0750` would lock the node out of its own configuration at startup — it fails
with a permission error before it ever reaches the database. The same reasoning
applies to `policy.toml` and `prompts/` if you install them here (§5).

### 3.2 Manual equivalent

Where sysusers/tmpfiles is not available, the same state by hand:

```bash
useradd --system --no-create-home \
        --home-dir /var/lib/ainguard-node \
        --shell /usr/sbin/nologin \
        --comment "AInguard patch-management node" ainguard

install -d -o root  -g ainguard -m 0750 /etc/ainguard-node
install -d -o root  -g root  -m 0700 /etc/ainguard-agent
install -d -o ainguard -g ainguard -m 0750 /var/lib/ainguard-node
install -d -o root  -g root  -m 0750 /var/lib/ainguard-agent
install -d -o root  -g root  -m 0750 /var/backups/ainguard
```

`--no-create-home` is correct: the account never logs in, and
`/var/lib/ainguard-node` is created by the line above with the mode the node's
`WorkingDirectory=` needs.

Confirm both steps:

```bash
getent passwd ainguard
ls -ld /etc/ainguard-node /etc/ainguard-agent /var/lib/ainguard-node /var/lib/ainguard-agent /var/backups/ainguard
```

---

## 4. PostgreSQL

Create the role and database. The following DSN is illustrative, not a built-in default:

```
postgres://ainguard:ainguard@127.0.0.1:5432/ainguard
```

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE ainguard LOGIN PASSWORD 'ainguard';
CREATE DATABASE ainguard OWNER ainguard;
SQL
```

The role needs no superuser and no extensions — it only has to own the database,
because `ainguard-node migrate` creates its tables and `_sqlx_migrations` bookkeeping
there as that role. Use a real password rather than the example one; whatever you
pick goes into `database_url` in §5.

`pg_hba.conf` must allow the node's connection. The node always speaks TCP to
`127.0.0.1` (there is no unix-socket DSN in the example), so it needs a `host`
line for loopback, not merely `peer` on `local`:

```
# /etc/postgresql/19/main/pg_hba.conf
host    ainguard    ainguard    127.0.0.1/32    scram-sha-256
```

Reload after editing (`systemctl reload postgresql`). Two things that catch
people out:

- `peer` on the `local` line does not help: the node connects over TCP, so a
  `local` entry is never consulted.
- If PostgreSQL listens only on a unix socket (`listen_addresses = ''`),
  127.0.0.1 connections are refused before `pg_hba` is even reached. Set
  `listen_addresses = 'localhost'`.

Check the connection with the exact credentials the node will use, before
touching the node's config:

```bash
PGPASSWORD=ainguard psql -h 127.0.0.1 -U ainguard -d ainguard -c 'SELECT version()'
```

---

## 5. Configure the node

```bash
install -m 0640 -o root -g ainguard config/node.example.toml /etc/ainguard-node/node.toml
```

`0640 root:ainguard` is the right mode: the service account reads it, nobody else
does. Do not make the containing directory group-writable; the backup passphrase
lives next to this file.

Now walk the file. The keys that **must** be reviewed:

| Key | Default in the example | What to do |
| :--- | :--- | :--- |
| `database_url` | empty (required) | Set the password from §4. `AINGUARD_DATABASE_URL` overrides it. |
| `ca_dir` | `/var/lib/ainguard-node/ca` | **Keep this value.** See below. |
| `listen_agent` | `0.0.0.0:8443` | The mTLS API every enrolled agent dials. Firewall to the fleet. |
| `listen_enroll` | `0.0.0.0:8444` | Enrollment only. Open it during a provisioning window, then close it. |
| `listen_web` | `127.0.0.1:8445` | Operator console; **must** be a loopback address — the node refuses to start otherwise. Omit the key to disable the console. |
| `web_token` | commented out | Required when the console is enabled. Use a random token of 32+ non-space printable ASCII characters, or `AINGUARD_WEB_TOKEN`. |
| `[llm] provider`, `base_url`, `model`, `temperature`, `max_tokens` | `llama` / `127.0.0.1:8080` | Match your §1 decision. |

The optional overrides (`policy_path`, `prompts_dir`, `[probe]`, `[silence]`,
`[certs]`, `[retention]`, `[blast]`) all have compiled-in defaults and can be left
alone for a first install. `retention` is off by default on purpose — pruning is
destructive and an existing install should opt in deliberately.

### `ca_dir` — the one key that will bite you

The **compiled-in default is `/etc/ainguard-node`** (see
`NodeConfig::default()` in `crates/node/src/config.rs`). The example config
overrides it to **`/var/lib/ainguard-node/ca`**, and that is the value to use in
production.

The reason is `deploy/ainguard-node.service`:

```
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ainguard-node
```

`ProtectSystem=strict` mounts the entire filesystem read-only for the service
except `/dev`, `/proc`, `/sys` and the paths in `ReadWritePaths`. So under the
unit:

- `/etc/ainguard-node` is **read-only**. A CA kept there can be read by the node but
  never written by it, so `ca init`, `ca reissue-server` and any future on-node
  CA operation fail outright — with a "read-only file system" error rather than
  anything that names the real cause.
- `/var/lib/ainguard-node` (and therefore `/var/lib/ainguard-node/ca`) is the single
  writable path, which is exactly what the unit grants.

Two consequences worth stating plainly:

1. **Keep `ca_dir = "/var/lib/ainguard-node/ca"`.** If you write your own
   `node.toml` and omit the key, you silently inherit `/etc/ainguard-node` and the
   mismatch described above.
2. The CA directory must also be **readable by the `ainguard` account**, since the
   service runs as that user and loads `server.crt`/`server.key` at startup. §6
   covers the ownership.

Validate the config before going further — a mistyped `node.toml` otherwise shows
up as a service that starts and immediately exits:

```bash
ainguard-node --config /etc/ainguard-node/node.toml ca fingerprint 2>&1 | head -3
```

Before the CA exists this fails with `reading ca.crt`, which proves the config
parsed and the path resolved. A TOML syntax error reads differently and is what
you are checking for.

---

For Claude or non-loopback endpoints, review data handling and explicitly set `allow_external_processing = true` under `[llm]`.

## 6. Migrate and initialise the CA

### 6.1 Migrations

```bash
ainguard-node --config /etc/ainguard-node/node.toml migrate
```

Expected output: `migrations applied`. The migrations are embedded in the binary
and tracked in `_sqlx_migrations`, so this is idempotent and safe to re-run.
(`serve` also runs them on startup — running `migrate` first means a schema
failure surfaces here, in the foreground, rather than inside a service that then
restarts in a loop.)

### 6.2 Initialise the CA

```bash
ainguard-node --config /etc/ainguard-node/node.toml ca init \
  --san DNS:ainguard.example.com \
  --san IP:10.0.0.5
```

- `--san` is **required** and repeatable. Agents dial one of these names or
  addresses, and the enrollment pin is checked against this CA, so list every
  name/IP an agent might use to reach the node. Getting this wrong means every
  handshake fails later; `ca reissue-server --san …` re-signs the server
  certificate without touching the CA, so enrolled agents stay valid while you
  fix it.
- `ca init` refuses to overwrite an existing `ca.crt`/`ca.key`. Deleting them to
  "start over" invalidates every enrolled agent — that is the key-rotation path,
  and it is deliberate.
- The output prints the `ca-pin` agents need. Save it.

Fix the ownership so the service account can read what it just wrote:

```bash
chown -R ainguard:ainguard /var/lib/ainguard-node/ca
chmod 0750 /var/lib/ainguard-node/ca
chmod 0600 /var/lib/ainguard-node/ca/*.key
```

`ca init` sets `0600` on the two private keys and `0644` on the certificates
already; it runs as whoever invoked it, so after a `sudo` those files are
root-owned and `User=ainguard` cannot read `server.key` — the node then fails at
startup loading its TLS material. The `chown` is the step that matters.

> **`ca.key` is the root of trust for the entire fleet.** Loss of it means no
> agent can ever enroll or rotate a certificate again; compromise of it means
> someone can mint certificates your agents will trust. Back it up offline,
> encrypted, before the fleet grows — and note that a backup whose only copy sits
> on the machine it protects is not a backup. The procedure and the restore drill
> are in [RUNBOOK.md §1](../RUNBOOK.md#1-ca-key-management-backup--disaster-recovery);
> do not improvise one here.

Record the fingerprint — it is what every agent enrolls against, and what a
backup drill is checked with:

```bash
ainguard-node --config /etc/ainguard-node/node.toml ca fingerprint
# sha256:1f0a…   ← the value for --ca-pin
```

> A configuration caveat: `ca init` is a database-free command and works during a
> database outage (deliberately — that is when you are most likely to need it).
> You can therefore run it before §4 if you prefer, but the config must still
> parse, so §5 comes first either way.

---

## 7. Install the systemd units

Five files, all of which belong in `/etc/systemd/system/`:

```bash
install -m 0644 deploy/ainguard-node.service    /etc/systemd/system/
install -m 0644 deploy/ainguard-agent.service   /etc/systemd/system/
install -m 0644 deploy/ainguard-agent.slice     /etc/systemd/system/
install -m 0644 deploy/ainguard-backup.service  /etc/systemd/system/
install -m 0644 deploy/ainguard-backup.timer    /etc/systemd/system/
systemctl daemon-reload
```

> ### Install the slice with the service
>
> `ainguard-agent.slice` carries the agent's resource envelope — `TasksMax=512`,
> `MemoryMax=2G`, `MemorySwapMax=1G`, `CPUQuota=200%` — and
> `ainguard-agent.service` joins it with `Slice=ainguard-agent.slice`. **A deployment
> that copies only the `.service` loses every one of those bounds silently.**
> systemd does not warn: an uninstalled slice simply fails to materialise, and
> the agent runs unbounded in the default slice, which is precisely the failure
> the slice exists to prevent. The agent executes commands proposed by an LLM and
> runs as root; these limits are the bound on the blast radius. Install the two
> files together or not at all.
>
> The slice file says this itself. It is repeated nowhere else, which is why it
> is repeated here.

Per-host placement:

| Host | Units |
| :--- | :--- |
| node | `ainguard-node.service`, `ainguard-backup.service`, `ainguard-backup.timer` |
| each managed asset | `ainguard-agent.service` **and** `ainguard-agent.slice` |

Both services use `WorkingDirectory=` under `/var/lib` and one passes `--dir` at
an existing directory, so §3 is a hard prerequisite; systemd fails a unit whose
`WorkingDirectory` does not exist.

If you want `systemctl help ainguard-backup` to find something, the backup unit
declares `Documentation=file:/usr/share/doc/ainguard/RUNBOOK.md`. Nothing installs
that file — do it yourself, or ignore it; systemd does not fail on a missing
`Documentation` path:

```bash
install -D -m 0644 RUNBOOK.md /usr/share/doc/ainguard/RUNBOOK.md
```

---

## 8. Start and verify the node

```bash
systemctl enable --now ainguard-node.service
systemctl status ainguard-node.service
```

Watch the startup in the journal:

```bash
journalctl -u ainguard-node -f
```

Three lines tell you the listeners bound (`crates/node/src/serve.rs`):

```
agent API (mTLS) listening addr=0.0.0.0:8443
enrollment API (server-TLS) listening addr=0.0.0.0:8444 — firewall this port outside provisioning windows
operator console listening — loopback only addr=127.0.0.1:8445
```

If `serve` exits instead, the journal says which: a bind failure names the
address, a TLS failure names the CA file it could not read (usually the ownership
step in §6.2), and a config failure names the path. The unit is
`Restart=always` with `RestartSec=5s`, so a misconfiguration looks like a
crash-loop rather than a clean failure — read the first error in the log, not the
last.

Confirm the sockets are actually listening, and that the node can reach Postgres
(the health check is a single round-trip):

```bash
ss -ltnp | grep -E ':(8443|8444|8445)\b'
curl -fsS http://127.0.0.1:8445/healthz
# {"status":"ok"}
```

`/healthz` and `/metrics` ride the loopback console listener and are deliberately
outside the `web_token` check — a monitoring agent scraping `:8445/metrics` has no
bearer token. If you omitted `listen_web`, the console is disabled and there is
no health endpoint at all; use `pg_isready` plus the process check instead.

---

## 9. Enroll the first agent

Do this in order. The node must be running (§8) before a key can be issued, and
the agent must be enrolled before its service will do anything useful.

### 9.1 Issue a one-time binding key

On the **node** host:

```bash
ainguard-node --config /etc/ainguard-node/node.toml key create \
  --mode monitor --label "web-server-01"
```

The example explicitly selects `monitor` for inventory and connectivity only. **Omitting `--mode` selects `moderate`**, which permits package changes and recognized service restarts without a separate approval. Reboots require approval. Passive requires approval for both restarts and reboots. Aggressive can also permit reboots. Unclassified commands require approval in every execution mode. Policy denials still apply. See the [mode matrix](user-manual.md#the-mode-matrix).

The key is printed exactly once. Only its SHA-256 digest is stored. The key expires after `--ttl-hours` (default 72).

```bash
ainguard-node --config /etc/ainguard-node/node.toml ca fingerprint
```

### 9.2 Enroll the agent

On the **managed host**, with the agent binary installed at
`/usr/local/bin/ainguard-agent`:

```bash
ainguard-agent enroll \
  --node https://ainguard.example.com:8444 \
  --key ainguard_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx \
  --ca-pin sha256:1f0a… \
  --dir /etc/ainguard-agent
```

- `--node` is the **enrollment** listener (8444), not the mTLS port. From it the
  agent derives the run-time URL on 8443 — standard deployments pair the two, and
  a non-standard enroll port is reused for mTLS.
- `--ca-pin` is the fingerprint from §6.2. The agent accepts any certificate
  during the handshake and then aborts unless the CA the node returns hashes to
  this pin, so a mismatch means a man-in-the-middle or a wrong pin; nothing is
  written in either case.
- The enrollment directory must **not** already contain an identity — re-enrolling
  over an existing agent refuses rather than silently replacing the key.

Verify before starting the daemon:

```bash
ainguard-agent status --dir /etc/ainguard-agent
```

Expect the agent id, the node URL, the mode, the CA pin, and `present` for
`agent.key`, `agent.crt` and `ca.crt`.

### 9.3 Enable the agent service

```bash
install -m 0644 deploy/ainguard-agent.service /etc/systemd/system/   # if not done in §7
install -m 0644 deploy/ainguard-agent.slice   /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ainguard-agent.service
journalctl -u ainguard-agent -f
```

> **State directory.** The unit runs
> `ExecStart=/usr/local/bin/ainguard-agent run --dir /etc/ainguard-agent`. That is the
> same path enrollment defaults to, so the two line up as long as you enrolled
> without overriding `--dir`. If you enrolled somewhere else, either re-enroll
> into `/etc/ainguard-agent` or edit the `ExecStart` path in the unit — the agent
> will not guess, and `run` simply fails to find its identity.

The agent runs as **root on purpose**: it patches the system, so it has to write
`/usr`, `/etc`, the package database and the initramfs. Its input is untrusted —
commands come from the node, which gets them from an LLM planner. Read the
threat-model block at the top of `deploy/ainguard-agent.service` before you change a
single hardening directive in it: `KillMode=control-group` and the slice in §7 are
the containment, and `ProtectSystem`/`ProtectHome` are deliberately *absent*
because the agent must modify the very paths they would protect.

Confirm the agent is reporting on the node:

```bash
ainguard-node --config /etc/ainguard-node/node.toml agents list
```

A row with the agent's hostname, mode, `active` status and a `LAST SEEN` that
updates every `poll_interval_secs` means the loop is closed. Close port 8444 now
if it was opened only for provisioning.

---

## 10. Backups

The backup job is `deploy/backup.sh`, installed as `/usr/local/bin/ainguard-backup`
(the unit runs that path; the script is not built from Rust — see §2.1).

```bash
install -m 0755 deploy/backup.sh /usr/local/bin/ainguard-backup
install -m 0644 deploy/ainguard-backup.service /etc/systemd/system/
install -m 0644 deploy/ainguard-backup.timer   /etc/systemd/system/
systemctl daemon-reload
```

Create the archive passphrase — the one credential the script needs. Keep the
copy somewhere other than the node:

```bash
head -c 32 /dev/urandom | base64 > /etc/ainguard-node/backup.passphrase
chmod 600 /etc/ainguard-node/backup.passphrase
```

Run one by hand before trusting the timer — a backup that first runs at 02:17 is
a backup you discover is broken tomorrow:

```bash
systemctl start ainguard-backup.service
systemctl status ainguard-backup.service
```

Then enable the schedule and check it:

```bash
systemctl enable --now ainguard-backup.timer
systemctl list-timers ainguard-backup.timer
```

**`ainguard-backup status` is the health check** — wire it into monitoring:

```bash
ainguard-backup status
# latest: /var/backups/ainguard/20260910T021700Z
# state:  verified
```

It exits non-zero when the newest archive is present but failing verification, so
a monitoring system can alert on the exit code alone. Every run decrypts the CA
archive it just wrote, checks the restored `ca.crt` against the digest in its
manifest, and reads the dump back with `pg_restore --list`; a run that cannot
verify its own output deletes the archive and exits non-zero. Destination,
retention, encryption credential and DSN are all environment-configurable via a
drop-in — the defaults and the full variable table are in
[RUNBOOK.md §1](../RUNBOOK.md#1-ca-key-management-backup--disaster-recovery).
Two unit details worth knowing: if you change `BACKUP_DIR` the drop-in must also
extend `ReadWritePaths`, and the unit's `ProtectHome=true` is why it declares
`RuntimeDirectory=ainguard-backup` and points `GNUPGHOME` at `/run` — gpg needs a
writable home directory.

---

## 11. Upgrade and uninstall

For a new installation use a fresh database. If upgrading the public v0.1.0-alpha release, follow the [AInguard upgrade notes](upgrade.md) before changing any service or data directory.

### 11.1 Upgrade

The schema is **forward-only**: there are no down-migrations in
`crates/node/migrations/`, and `migrate` has no rollback command. A rollback is
a restore from a dump — take one first.

```bash
# 1. On every agent host: stop the agents, so nothing is mid-instruction.
systemctl stop ainguard-agent.service

# 2. On the node: take a fresh, verified backup.
ainguard-backup run && ainguard-backup status

# 3. Stop the node.
systemctl stop ainguard-node.service

# 4. Replace the binaries (build first, per §2).
install -m 0755 target/release/ainguard-node  /usr/local/bin/ainguard-node
install -m 0755 target/release/ainguard-agent /usr/local/bin/ainguard-agent
install -m 0755 deploy/backup.sh           /usr/local/bin/ainguard-backup

# 5. Re-read any unit changes, then migrate in the foreground.
systemctl daemon-reload
ainguard-node --config /etc/ainguard-node/node.toml migrate

# 6. Start the node, confirm it, then the agents.
systemctl start ainguard-node.service
journalctl -u ainguard-node -n 20 --no-pager
systemctl start ainguard-agent.service      # each agent host
```

`migrate` in step 5 is not strictly required — `serve` applies migrations at
startup — but running it explicitly keeps a failed migration in your terminal
instead of in a restart loop. Agents catch up on their own: an agent whose
check-in fails keeps retrying and nothing is lost.

If a migration in step 5 fails, stop and restore: the binary you just replaced is
incompatible with the schema, and the old binary is incompatible with the
partially-migrated schema. Restore the step-2 dump (RUNBOOK.md §1 has the drill)
before rolling the binary back.

### 11.2 Uninstall

```bash
# 1. Stop and disable everything.
systemctl disable --now ainguard-backup.timer ainguard-backup.service
systemctl disable --now ainguard-node.service
systemctl disable --now ainguard-agent.service        # each agent host

# 2. Remove the units.
rm -f /etc/systemd/system/ainguard-node.service \
      /etc/systemd/system/ainguard-agent.service \
      /etc/systemd/system/ainguard-agent.slice \
      /etc/systemd/system/ainguard-backup.service \
      /etc/systemd/system/ainguard-backup.timer
systemctl daemon-reload
systemctl reset-failed

# 3. Remove the binaries and the sysusers/tmpfiles fragments.
rm -f /usr/local/bin/ainguard-node /usr/local/bin/ainguard-agent /usr/local/bin/ainguard-backup
rm -f /usr/lib/sysusers.d/ainguard.conf /usr/lib/tmpfiles.d/ainguard.conf
rm -f /usr/share/doc/ainguard/RUNBOOK.md

# 4. Drop the database and role (as postgres).
sudo -u postgres psql -c 'DROP DATABASE ainguard;'
sudo -u postgres psql -c 'DROP ROLE ainguard;'

# 5. Remove the service account and its state.
userdel ainguard
rm -rf /etc/ainguard-node /etc/ainguard-agent /var/lib/ainguard-node /var/lib/ainguard-agent
```

**Do not delete `/var/backups/ainguard` in step 5.** It holds the only copies of the
CA material and the database — the two things a rebuild cannot reconstruct.
Archive it offline first:

```bash
tar czf /root/ainguard-final-backup.tar.gz -C /var/backups ainguard
```

Deleting `/var/lib/ainguard-node/ca` destroys the fleet's root of trust the same way.
If this host may ever come back, keep the encrypted CA archive and the passphrase
that decrypts it somewhere else entirely; if it never comes back, destroy them
deliberately rather than leaving them on a decommissioned disk.

On each managed host, uninstalling the agent is steps 1–3 plus:

```bash
rm -rf /etc/ainguard-agent /var/lib/ainguard-agent
```

The agent's row in `agents` is left behind on the node — remove it there with
`ainguard-node agents revoke <id>` before decommissioning the node itself, so the
audit trail records why the host stopped reporting.

---

## Verification checklist

Run these on the node host after §7–§10. Each proves one step of the install, in
the order the install performed them.

```bash
# Account and directories exist, with the owners the units expect (§3).
getent passwd ainguard
ls -ld /etc/ainguard-node /etc/ainguard-agent /var/lib/ainguard-node \
       /var/lib/ainguard-agent /var/backups/ainguard

# The node service account can actually read its config (§3 discrepancy fix).
sudo -u ainguard test -r /etc/ainguard-node/node.toml && echo "config readable"

# PostgreSQL accepts the node's credentials over TCP (§4).
PGPASSWORD=ainguard psql -h 127.0.0.1 -U ainguard -d ainguard -c 'SELECT 1' >/dev/null && echo "db ok"

# Migrations are applied — the count matches the migration files on disk (§6.1).
psql "postgres://ainguard:ainguard@127.0.0.1:5432/ainguard" -tAc 'SELECT count(*) FROM _sqlx_migrations'
ls crates/node/migrations/*.sql | wc -l

# The CA exists and its key is readable only by its owner (§6.2).
ls -l /var/lib/ainguard-node/ca
ainguard-node --config /etc/ainguard-node/node.toml ca fingerprint

# Both services are running, and the listeners are bound (§8).
systemctl is-active ainguard-node.service
ss -ltnp | grep -E ':(8443|8444|8445)\b'

# The node can reach its own database — 200 with {"status":"ok"} (§8).
curl -fsS http://127.0.0.1:8445/healthz

# At least one agent has enrolled and is reporting (§9).
ainguard-node --config /etc/ainguard-node/node.toml agents list

# The newest backup verified, and the timer is scheduled (§10).
ainguard-backup status
systemctl list-timers ainguard-backup.timer

# The slice is installed — caps the agent's blast radius (§7).
systemctl show ainguard-agent.service -p Slice
systemctl show ainguard-agent.slice -p TasksMax -p MemoryMax
```

The two `ainguard-agent.slice` lines are the ones most likely to be missing: they
are what tells you the slice was installed alongside the service rather than
silently dropped.
