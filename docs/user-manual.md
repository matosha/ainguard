# AInguard operator manual

This is the manual for the person running the **node**: enrolling assets,
issuing work, releasing or refusing the commands the planner wants to run,
and reading back what happened. It covers the two binaries and the console
they expose.

Deeper incident procedures — CA backup and restore drills, re-keying,
database outages — live in [`RUNBOOK.md`](../RUNBOOK.md). This manual links
to it rather than repeating it.

Every flag below was taken from the binaries' own `--help`, which is also the
authority for anything you find in the README or this manual that disagrees
with it. If a page and the program differ, the program is right — and that is
worth a bug report.

---

## 1. Concepts

### The split

```
        +---------------------+          +----------------------+
        |   Postgres          |<-------->|      ainguard-node      |
        | inventory, sessions |          | CA, scheduler, gate  |
        +---------------------+          +----------+-----------+
                                                    |
                       mTLS :8443                   |        server-TLS :8444
                 (client cert required)             |        (binding key, one route)
                                                    v
                                         +----------------------+
                                         |    ainguard-agent       |
                                         |  root, on the asset  |
                                         +----------------------+
                                                    ^
                                                    |
                                         +----------------------+
                                         |  LLM planner         |
                                         |  llama.cpp or claude |
                                         +----------------------+
```

**Node** — one per fleet. Holds the CA, the database, the operator CLI, the
console, and the policy gate. All CLI subcommands except `serve` talk
straight to Postgres; there is no admin HTTP listener, so there is one less
auth surface to get wrong.

**Agent** — a root daemon on each managed asset. It *polls*; the node never
connects inbound. That pull model is why a firewalled or sleeping asset is a
`last_seen_at` value rather than a failed deployment.

**Planner** — the LLM that proposes one shell command per turn. It is a
reasoning oracle, not an executor: it emits a JSON contract, the node gates
the command, and only the agent runs it. A compromised or confused planner
still cannot exceed the mode matrix or the denylist.

**Policy engine** — runs twice, on purpose. Node-side before an instruction
is queued, agent-side before it is executed. The agent's copy is compiled in,
so a node that has been tampered with cannot talk an agent past its own
rules.

### Sessions

A **session** is one bounded unit of work against one agent — recon through
verification. Exactly one session may be active per agent (enforced by a
partial unique index). A session has a `phase`:

| Phase | What is happening |
| :--- | :--- |
| `recon` | Discovery. Building or refreshing the asset's context frame. |
| `assess` | Deciding what needs changing, given the frame. |
| `remediate` | Running the change. |
| `verify` | Proving the change took. |
| `secure` | Final hardening pass; a legal place to finish. |
| `stalled` | Terminal. See *Troubleshooting*. |

Sessions end in one of two ways: the planner declares `done` — which the node
only accepts from `verify` or `secure`, and only after at least one
verify-phase command succeeded with `exit=0` — or the session stalls on a cap.
The caps are `[llm] max_turns` (default 60) and `[llm] max_rejections`
(default 3).

A **one-shot** session handles console tasks and their bounded verification
steps. It closes when all work resolves. It never enters the autonomous
remediation planner.

### Instructions

An **instruction** is a single shell command, planned or operator-issued,
addressed to one agent. At most one is dispatched at a time per session.
Statuses:

| Status | Meaning |
| :--- | :--- |
| `pending` | Queued; the agent will claim it on its next check-in. |
| `awaiting_approval` | **Held.** See below. |
| `approved` | Released by an operator; claimable on next check-in. |
| `dispatched` | The agent has it and is running it. |
| `completed` / `failed` | Terminal, with a result row. |
| `rejected` | Refused by the policy denylist, or refused by an operator. |
| `expired` / `superseded` | Swept: the leash ran out, or the session ended first. |

**A "held" instruction is one with status `awaiting_approval`.** It exists in
the database and is inert: it does not dispatch, it does not count against the
fleet-wide in-flight cap, and no amount of agent polling will move it. It
resolves when an operator approves it, an operator rejects it, the session is
aborted, or the expiry sweeper collects it. `ainguard-node approvals` lists
exactly this set and nothing else.

### The mode matrix

**Moderate** is the default for new CLI keys and permits automatic package changes and recognized service restarts. Select **Monitor** explicitly for connectivity and inventory reporting but no remote instructions, including package queries. The following matrix covers only the three execution modes. Switching to Monitor does not cancel already running work.

Every agent carries one enforcement mode, assigned by the binding key that
enrolled it. The mode gates the *risk class* of each command. This matrix is a
security invariant hardcoded in `crates/common/src/policy.rs` — it is not
configurable, and editing `policy.toml` cannot widen it.

| Risk class | `passive` | `moderate` | `aggressive` |
| :--- | :--- | :--- | :--- |
| `read_only` | auto | auto | auto |
| `pkg_query` | auto | auto | auto |
| `install` | auto | auto | auto |
| `restart` | **held** | auto | auto |
| `reboot` | **held** | **held** | auto |
| `unknown` | **held** | **held** | **held** |

**Recognized read-only queries do not need approval in execution modes.** The node and agent check the command itself, not the planner's risk label. For example, a Windows uninstall-registry lookup filtered by display name, or `cat /etc/os-release | grep VERSION` on Linux, runs automatically in all three execution modes. Monitor never runs remote commands.

The policy checks the whole query. Unsupported scripts, unrecognized pipeline stages and output redirection do not qualify just because the first command reads data. Approval at the node does not override the agent's local policy. Use **Software usage** to look up an already inventoried package without running a command.

Three things sit *above* the matrix and apply in every mode:

- **Denylist.** Catastrophic operations are denied outright, never held:
  filesystem destruction (`rm -rf /`, `mkfs`, `dd` to a raw disk), fork bombs,
  pipe-to-shell (`curl … | sh`), and credential tampering (`/etc/shadow`,
  private keys, `sudoers`). Known secret stores, credential properties and
  environment dumps are denied too. This checks command text, not file
  contents: even an ordinary log can contain secrets.
- **Installs must be non-interactive.** An `install`-risk command without
  `-y`/`--yes`/`--noconfirm`/`DEBIAN_FRONTEND=noninteractive` is denied, not
  held. A command that blocks on a prompt hangs the agent.
- **Containers cannot reboot.** If the agent's context frame says
  `container: true`, a `reboot` is denied. The asset has no say in its own
  restart.

The `unknown` row is the one worth internalizing: a command that matches no
known pattern is held in *every* mode, including `aggressive`. There is no
mode in which an unrecognized command runs unattended.

Two fleet-wide controls sit alongside the modes, both off by default (see
`[blast]` in the config reference): `paused` freezes all *change* work
(anything that is not `read_only` or `pkg_query`), and `max_concurrent_change`
caps how many changes are in flight across the whole estate — set it to 1 or 2
and a fleet-wide change rolls a few hosts at a time instead of all at once.

---

## 2. First run

The shortest path from nothing to one enrolled agent doing work.

**Prerequisites:** a reachable Postgres, and — if you want autonomous sessions
rather than manual instructions — an LLM endpoint.

### 1. Point the node at its database and apply migrations

```bash
export AINGUARD_DATABASE_URL="postgres://ainguard:ainguard@127.0.0.1:5432/ainguard"
ainguard-node migrate
```

```
migrations applied
```

### 2. Create the CA

```bash
ainguard-node ca init --san DNS:node.internal --san IP:10.0.0.10
```

```
CA initialized in /var/lib/ainguard-node/ca
ca-pin for agents: sha256:3f9a1c0d7b2e4f68a1c3d5e7092b4f6a8c0d2e4f6a8b0c2d4e6f8091a2b3c4d
BACK UP /var/lib/ainguard-node/ca/ca.key OFFLINE NOW — CA key compromise = fleet compromise.
```

The `--san` values are the names and addresses agents will dial on port 8443.
They must cover every name an agent might use; a name that is not in the SAN
list fails the TLS handshake no matter how correct the CA pin is. `ca init`
refuses to overwrite an existing CA — see `ca reissue-server` for adding a SAN
without touching the CA.

Copy that `sha256:` value somewhere you can reach when you enroll agents.
That is the **CA pin**, and it is the trust anchor the whole mTLS connection
is pinned to.

### 3. Start the node

```bash
ainguard-node serve
```

```
INFO ainguard_node::serve: agent API (mTLS) listening addr=0.0.0.0:8443
INFO ainguard_node::serve: enrollment API (server-TLS) listening addr=0.0.0.0:8444 — firewall this port outside provisioning windows
```

`serve` applies migrations itself, then starts the scheduler, the expiry
sweeper, the silence detector, and — if configured — the probe task and the
console. `ainguard-node migrate` exists for CI and for applying schema before a
node is allowed to serve; you do not need both.

Port 8444 is the enrollment listener. It has exactly one route and one
credential. Firewall it outside provisioning windows.

### 4. Issue a binding key

In another shell:

```bash
ainguard-node key create --mode passive --label web01
```

```
binding key (shown once): ainguard_mfrggzjf3qk7vbn2xw5cdp6yt4ha9sl
mode: passive   label: web01   expires: 72h

enroll with: ainguard-agent enroll --node https://<node>:8444 --key ainguard_... --ca-pin sha256:<ca-fingerprint>
```

The key is stored as a SHA-256 digest. It is printed once and cannot be
recovered — if you lose it, issue another. `--ttl-hours` defaults to 72.

### 5. Enroll the agent, on the asset

```bash
ainguard-agent enroll \
  --node https://node.internal:8444 \
  --key ainguard_mfrggzjf3qk7vbn2xw5cdp6yt4ha9sl \
  --ca-pin sha256:3f9a1c0d7b2e4f68a1c3d5e7092b4f6a8c0d2e4f6a8b0c2d4e6f8091a2b3c4d
```

```
enrolled successfully
  agent_id:       4f981290-763d-4c31-9f9c-7cc039649980
  mode:            passive
  poll interval:  300s
  node (mTLS):    https://node.internal:8443
  CA fingerprint:  sha256:3f9a1c0d…  (verified against pin)
  state dir:      /etc/ainguard-agent
```

The `--node` URL is the *enrollment* listener (8444). The agent derives the
mTLS URL for port 8443 from the same host, which is why the SAN list from step
2 has to contain that hostname. `--dir` defaults to `/etc/ainguard-agent`;
`--hostname` overrides the auto-detected hostname.

Enrollment refuses to run over an existing identity. Re-enrolling means
deleting the state directory first — and the old identity stays on the node
until you revoke it.

### 6. Run the agent

```bash
ainguard-agent run
```

### 7. Confirm it is alive

Back on the node host:

```bash
ainguard-node agents list
```

```
ID                                   HOSTNAME             MODE       STATUS     LAST SEEN              CERT EXPIRES
4f981290-763d-4c31-9f9c-7cc039649980 web01.prod.internal  passive    active     2026-09-10 14:02:11    2027-08-04 09:11:03
```

### 8. Exercise the loop without the LLM

```bash
ainguard-node instructions enqueue web01.prod.internal --cmd "cat /etc/os-release"
```

```
instruction 8c2f1b40-5a7e-4d19-9b63-1f0e2a4c7d85 enqueued for web01.prod.internal (session 1c3d0e2a-…, t1)
```

The agent picks it up on its next poll (up to `poll_interval_secs`, 300 by
default). Then:

```bash
ainguard-node session status web01.prod.internal
```

You now have a working loop. If automatic reassessment is enabled, autonomous sessions start once
`session_interval_secs` has elapsed since the last one, or on demand with
`session start`.

---

## 3. Managing agents

Agents are addressed by **UUID or hostname** — every command below accepts
either. A hostname that matches nothing gives
`no agent with that hostname (or pass the uuid)`; an unknown UUID gives
`no agent with that id`.

| Command | Effect | Reversible? |
| :--- | :--- | :--- |
| `agents list` | Table of every enrolled agent: id, hostname, mode, status, last seen, cert expiry. | — |
| `agents show <AGENT>` | One agent in full: version, boot id, cert fingerprint, cert expiry, last seen, enrollment time. | — |
| `agents suspend <AGENT>` | Agent check-ins fail closed. It keeps polling and keeps failing; nothing dispatches. | Yes — `resume` |
| `agents resume <AGENT>` | Returns a suspended agent to `active`. | — |
| `agents revoke <AGENT>` | Permanent. **Not reversible.** The agent must re-enroll from scratch. | **No** |
| `agents set-mode <AGENT> --mode <MODE>` | Changes the agent's enforcement mode. | Yes — set it back |

```
$ ainguard-node agents suspend db02.prod.internal
agent db02.prod.internal (b0e5bfbe-9071-4a11-a89e-ec880b991b10) → suspended
```

**Suspend is the containment lever; revoke is the disposal lever.** Suspending
is an mTLS-time database lookup that fails closed for any non-`active` status,
so a suspended agent cannot dispatch, cannot report results, and cannot renew
its certificate. It is the right first move when an asset is behaving
strangely and you want to think. Revoking is for an asset you are retiring or
that you believe is compromised: the identity is dead, and bringing it back
means a new binding key, a new enrollment, and a new UUID.

`set-mode` is the one lifecycle change that is *advisory to the agent*:

```
$ ainguard-node agents set-mode web01.prod.internal --mode moderate
agent web01.prod.internal (4f981290-…) mode passive → moderate
note: the agent resyncs its local enforcement on its next check-in
```

The node is authoritative — every check-in response carries the current mode,
and the agent adopts it. But the agent's local `config.toml` still says the
old value until it next checks in, so do not expect the change to be in force
instantly on a host that has gone quiet. If a host is unreachable, its mode
change has not landed.

All of these write an audit row: `agent.suspended`, `agent.active`,
`agent.revoked`, `agent.mode_changed` (with `from` and `to`).

One more lifecycle operation exists, and it is console-only: `DELETE
/api/agents/{id}`. By default it **retires** the agent — the same
not-`active` status that makes suspension stick, plus its open work closed in
the same transaction, with every row it ever touched left on the record.
`?purge=true` opts into the hard delete and cascade. There is no `agents
retire` CLI command; irreversibility is the default for neither, and the
console asks you to confirm either way.

---

## 4. Issuing work

Two paths, and they are different in kind.

### Direct: `instructions enqueue`

```bash
ainguard-node instructions enqueue <AGENT> --cmd "<shell command>" [--timeout-secs <SECS>]
```

```
$ ainguard-node instructions enqueue web01.prod.internal --cmd "systemctl is-active nginx"
instruction 8c2f1b40-5a7e-4d19-9b63-1f0e2a4c7d85 enqueued for web01.prod.internal (session 1c3d0e2a-…, t1)
```

This is the LLM-free path. It starts (or reuses) a session and inserts your
command as a single instruction in phase `assess`, purpose
`operator-enqueued`, status `pending`. `--timeout-secs` defaults to 300 and is
the agent-side execution timeout.

Use it to test the plumbing, to run a one-off command you already know you
want, or when the planner is down. Note what it does *not* do: it does not run
the command past the node's policy gate — it is the raw path, meant for an
operator who has decided. The agent's own client-side policy still applies,
and the denylist still denies.

### Autonomous: `session start`

```bash
ainguard-node session start <AGENT> [--recon]
```

```
$ ainguard-node session start web01.prod.internal
session 1c3d0e2a-4b6f-4c31-9f9c-7cc039649980 started for web01.prod.internal (force_recon=false)
```

This hands the agent to the planner. It runs until the planner declares `done`
or a cap stalls it. There is at most one active session per agent: if one is
already running, `start` returns that session's id rather than creating a
second.

`--recon` forces a re-discovery. Normally the planner works from the existing
context frame; with `--recon` the frame is treated as absent and rebuilt from
scratch. Reach for it when the frame is stale or wrong — the asset was
re-imaged, the OS was upgraded, a container flag changed — and the planner
keeps proposing commands for a machine that no longer exists.

### Watching: `session status`

```bash
ainguard-node session status <AGENT>
```

```
session 1c3d0e2a-4b6f-4c31-9f9c-7cc039649980  agent web01.prod.internal (4f981290-763d-4c31-9f9c-7cc039649980)
  phase:       verify
  turns:       6 (rejections: 0)
  started:     2026-09-10 13:45:02 UTC
  context v3  initiated by scheduler
  summary:     openssl upgraded to 3.0.13; nginx reloaded and serving
  turns:
    t1   [recon    ] completed          exit=0   cat /etc/os-release
    t2   [recon    ] completed          exit=0   dpkg -l | grep -E 'openssl|libssl'
    t3   [assess   ] completed          exit=0   apt list --upgradable 2>/dev/null | grep -i openssl
    t4   [remediate] completed          exit=0   DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade openssl libssl3
    t5   [verify   ] completed          exit=0   openssl version
    t6   [verify   ] dispatched         -        systemctl is-active nginx
```

This is the first command to run for anything session-shaped. `phase`, `turns`,
and the per-turn list tell you where it is and what it has already tried. A
`stall:` line appears if the session ended on a cap — the reason is spelled
out there.

### Stopping: `session abort`

```bash
ainguard-node session abort <AGENT>
```

```
active session for web01.prod.internal aborted
```

Marks the session `stalled` with reason `aborted by operator`, and supersedes
everything in flight — `pending`, `approved`, `dispatched`, and
`awaiting_approval` instructions all stop. Audit row: `session.aborted`. It
takes no reason flag; if you want a record of *why*, note it in your own
ticketing.

A stalled session does not block the agent forever — the scheduler will start
a fresh one if a positive `session_interval_secs` has elapsed, or you can
`session start` immediately.

---

## 5. Approvals

### How a command becomes held

The planner proposes a command, the node classifies it, and the mode matrix
says whether it may run. Three outcomes:

1. **Allowed** — the instruction is inserted as `pending` and dispatches on
   the next check-in. Nothing for you to do.
2. **Denied** — the denylist, or a sanity heuristic (an interactive install,
   a reboot in a container). The instruction is recorded as `rejected` and
   the reason is fed back to the planner, which tries something else.
3. **Held** — the risk class needs a human in the mode the agent is in. The
   instruction is inserted as `awaiting_approval` and sits there.

A held instruction is not a failure and not an error. It is the system doing
its job: the planner has proposed a restart on a `passive` host, and the node
has stopped to ask you.

### Listing

```bash
ainguard-node approvals
```

```
b0e5bfbe-9071-4a11-a89e-ec880b991b10  db02.prod.internal  t7  2026-09-10 14:03
  cmd:     systemctl restart postgresql
  purpose: restart PostgreSQL after the openssl upgrade
  gate:    risk class `restart` requires operator approval in passive mode

approve: ainguard-node approve <id>   reject: ainguard-node reject <id> --note ...
```

`nothing awaiting approval` when the queue is empty. The `gate:` line is the
policy engine's own reason string — read it, it tells you which row of the
matrix caught the command.

### Approving

```bash
ainguard-node approve <ID> [--note <NOTE>]
```

```
instruction b0e5bfbe-9071-4a11-a89e-ec880b991b10 approved; the agent picks it up on its next check-in
```

Status becomes `approved`, which is claimable exactly like `pending`. The note
is optional on an approve and is recorded in the audit row. If the
instruction is no longer held — the sweeper expired it, the session was
aborted, someone else decided it — you get
`instruction <id> is not awaiting approval (its status is <status>)`.

### Rejecting

```bash
ainguard-node reject <ID> --note "<why>"     # --note is REQUIRED
```

```
instruction b0e5bfbe-9071-4a11-a89e-ec880b991b10 rejected; the planner replans with your note as feedback
```

**The note is the point.** A rejection is not a mute button — it is a
correction. The node writes the status change and the audit row in one
transaction, then hands your note to the planner as the next plan's correction
and kicks the session forward. Write it as an instruction to the planner:

- `"Cannot restart PostgreSQL during business hours — schedule for the 02:00 window."`
- `"Do not restart; reload is enough here."`
- `"Wrong host — this is the replica. Re-check before proposing restarts."`

A rejection with a note of `"no"` teaches the planner nothing and it will
propose the same command again. A rejection with a real constraint gets you a
different plan.

Both surfaces — the CLI and the console's Approvals page — call the same
implementation, so a held instruction resolves identically either way; the
audit row records which one you used.

---

## 6. Inspecting state

### `context` — the asset's profile

```bash
ainguard-node context <AGENT>
```

```
context frame v3 for web01.prod.internal (updated 2026-09-10 13:52:04 UTC)
{
  "os": {
    "family": "ubuntu",
    "version": "22.04"
  },
  "pkg_manager": "apt",
  "init": "systemd",
  "container": false,
  "hostname": "web01.prod.internal",
  ...
}
```

The **context frame** is the durable, structured description of the asset,
built and maintained by the planner across sessions (via RFC 7386 merge
patches) rather than re-derived from scratch every time. `no context frame for
<host>` means the agent has not completed a recon turn yet.

The frame is load-bearing in three places, which is why it is worth reading
when something is wrong:

- It is an input to the planner prompt — a wrong frame produces wrong commands.
- It supplies the policy engine's `EvalContext`: `container` gates reboots,
  `pkg_manager` informs classification.
- The task planner receives each agent's own frame alongside its reported OS.
  Commands are not shared across agents, even on the same distribution.

A frame that contradicts itself is rejected on write rather than stored. If
you see a frame describing the wrong distro, that is a real bug, not a
cosmetic one — `session start --recon` is the way to force it to be rebuilt.

### `audit` — what the fleet was told to do

```bash
ainguard-node audit [--agent <AGENT>] [--limit <N>]
```

`--limit` defaults to 50. Without `--agent`, it is fleet-wide.

```
$ ainguard-node audit --agent web01.prod.internal --limit 5
09-10 14:02:11  node       instruction.completed          {"exit_code":0,"duration_ms":412}
09-10 13:58:40  operator   instruction.approved           {"note":null,"via":"cli"}
09-10 13:58:02  policy     instruction.awaiting_approval  {"command":"systemctl restart postgresql","reason":"risk class `restart` requires o…
09-10 13:45:02  scheduler  session.started                {"by":"scheduler","force_recon":false}
09-10 13:41:02  operator   enroll.success                 {"mode":"passive"}
```

The audit log records **state changes only** — check-ins are too chatty to log.
Actors are `node`, `operator`, `policy`, `llm`, and `agent:<uuid>`. Detail is
truncated to 120 characters in this view; the full JSON is in the table.

This is the compliance record of what the fleet was told to do. It is not
command output — that lives in `instruction_results` and is pruned by
`[retention]`, while `audit_days` defaults to 0, meaning keep forever. Do not
change that without a regulator asking.

### Health and metrics

On the console listener (loopback only), outside the bearer-token check:

- `GET /healthz` — 200 when the node can reach Postgres, 503 when it cannot.
- `GET /metrics` — Prometheus text. Includes `ainguard_agent_silent` (agents
  currently flagged silent) and `ainguard_cert_expiring_soon`.

---

## 7. The web console

### Enabling it

The console is off unless you configure a listener:

```toml
# node.toml
listen_web = "127.0.0.1:8445"
# Provide AINGUARD_WEB_TOKEN in the service environment or configure web_token.
```

or, equivalently, `AINGUARD_WEB_ADDR=127.0.0.1:8445` in the node's environment.
Setting `AINGUARD_WEB_ADDR` to the empty string disables the console.

**It must bind a loopback address.** The node refuses to start otherwise:

```
listen_web must use loopback
```

That refusal is the security boundary. The console is plain HTTP — no TLS, no
mTLS — because it is not meant to be reachable from anywhere but the node
host. Reach it over SSH port-forwarding:

```bash
ssh -L 8445:127.0.0.1:8445 node.internal
# then open http://127.0.0.1:8445
```

The SPA is embedded in the binary — no CDN, no JS build step, nothing fetched
at runtime.

### The bearer token

With the console enabled, set a random `web_token` or `AINGUARD_WEB_TOKEN` (at least 32 printable ASCII characters without spaces). The service rejects a missing or invalid token. Every `/api/*` route requires it.
The comparison is constant-time.

`/healthz` and `/metrics` sit deliberately outside the token check: a
monitoring scraper has no business holding the operator's token, and the
loopback binding is the boundary that matters.

The SPA prompts for the token once and stores it locally.

### What is in it

Start with the [illustrated console tour](console-tour.md) or [64-second video](assets/ainguard-demo.mp4). See the [console guide](operations-console.md) for keyboard navigation, browser storage and report semantics.

| View | What it shows |
| :--- | :--- |
| **Overview** | Fleet connectivity, recent activity, pending decisions and the task composer. |
| **Labels** | Cross-object labels and search. Select an exact label to group matching records. |
| **Node health** | Live traffic and history, node CPU/RAM, host GPU, database growth, agent uptime, AI usage and the seven-day instruction report. |
| **Settings** | Node-wide AI profile and model selection, generation controls and a manual inference test. Layout and saved selections stay in this browser. |
| **Fleet** | Open Details for system facts, commands and planner context. [Refresh Context](operations-console.md#refresh-context) requests fresh inventory without changing local opt-ins. |
| **Software usage** | [Search a package, asset or version prefix](operations-console.md#software-usage). Compare first and last observations, usage and optional paths. No query runs on page load. |
| **Threat intelligence** | Save additional context, review vendor ranges, compare inventory and [draft a read-only assessment task](operations-console.md#convert-an-advisory-to-a-task) with a local model. [Research](operations-console.md#additional-context-and-research) searches public sources via Parallel MCP without a provider key. |
| **Mitigations** | Start with a CVE and review inventory without a recipe. An approved check set is required to run recurring verification on supported hosts. |
| **New task** | Select up to 100 eligible agents for a natural-language task. The all-eligible option is disabled above 100. |
| **Tasks** | Manual and scheduled work, with per-agent commands and results. Failed means at least one agent finished unsuccessfully. Recovered means a failed attempt was followed by a successful alternate and no agent finished unsuccessfully. |
| **Schedules** | Five-field UTC cron schedules. Use Run now to execute with the saved scope, including while paused. |
| **Approvals** | The same held set as `ainguard-node approvals`, with approve/reject buttons. |
| **Activity** | Origin (check text and ID, or purpose and session ID), command, and output split by stdout and stderr. Filter by agent or show failures only in the last 100 instructions. Fleet → Details shows the same fields for the last 40 instructions per agent. |

New installations seed a paused hourly update review. Existing schedules retain their state. Edit or pause it under **Schedules**. The review uses package metadata to report available OS and packaged application updates; it does not refresh stale indexes, establish which processes are running, or cover unmanaged software. Use **Fleet → Check processes** for a separate process report. The node skips scheduled update reviews on agents with an outstanding update check.

For **Update review only**, the model selects from fixed platform-specific package queries. If it cannot choose, the node uses the standard query. After a failed command or timeout, the node can queue one distinct policy-checked alternate in the same run. Policy refusals are final. Ordinary tasks do not replay potentially state-changing commands.

Use `POST /api/procedures` to create schedules, `GET /api/procedures` to list them, `PUT` or `DELETE /api/procedures/{id}` to change them and `POST /api/procedures/{id}/run` to run now. Task, process check and schedule creation requests require `targets` (the string `"all"` or a nonempty list of agent UUIDs) and `update_check` (boolean). Omitting targets on update preserves the saved scope. In responses, `agent_ids: null` means all eligible active agents (excluding Monitor); selected IDs never expand to the fleet if agents retire.

### Ask vs. enqueue

This is worth being precise about, because the two look similar and are not.

`ainguard-node instructions enqueue` sends **your literal command** to one agent.
The console's **New task** form takes a **question** — "which hosts have npm
approuter installed?" — and sends it separately for each eligible asset with
its hostname, ID, reported OS and context frame. Windows agents require the
updated executable to use native cmd.exe instead of sh. Linux runs POSIX sh.
Each returned command is gated
through the node's policy engine before being enqueued per agent, so a
translated command can be held or denied exactly like a planned one.

The node sends task evidence (commands, bounded output, exit status and prior
assessments) back to the configured provider for each agent separately.
The verification checkbox is independent of process exit status: an expected
negative can prove the goal, while exit zero can still fail it. A failed
check can propose another command. Only policy-allowed read-only and package
queries run automatically as follow-ups; other proposals require approval or
are blocked. Repeated commands, unavailable verification, and the step limit
stop the loop without marking the goal verified. The limit is four steps
including the first, or two fixed queries for update-only reviews, subject to
`max_turns`. Process probes and legacy results have no verification checkbox.

Dashboard endpoints: `GET /api/overview`, `GET /api/outcomes`, `GET /api/labels` and `PUT /api/labels/{kind}/{id}`.

Other API routes: `GET /api/agents`, `GET /api/status`,
`GET /api/history`, `POST /api/ask`, `GET /api/asks`, `GET /api/asks/{id}`,
`GET /api/approvals`, `POST /api/approvals/{id}/approve`,
`POST /api/approvals/{id}/reject`, `DELETE /api/agents/{id}` (add
`?purge=true` to hard-delete rather than retire), and
`GET /api/agents/{id}/impact` for the counts behind a retire or purge
confirmation.

---

## 8. Configuration reference

### Node

The node reads `/etc/ainguard-node/node.toml` by default. `--config <PATH>`
overrides the path; if neither is present, compiled-in defaults are used.

```bash
ainguard-node --config /etc/ainguard-node/node.toml agents list
ainguard-node serve --config /etc/ainguard-node/node.toml
```

`--config` is a **global** flag — it is the node's only one, and it works on
every subcommand. There is no `--config-dir`: the node takes `--config`, and
the agent takes a per-subcommand `--dir`.

#### Top-level keys

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `database_url` | *(required for database commands)* | Postgres DSN. |
| `ca_dir` | `/etc/ainguard-node` | Holds `ca.crt`, `ca.key`, `server.crt`, `server.key`. The example config uses `/var/lib/ainguard-node/ca`. |
| `listen_agent` | `0.0.0.0:8443` | mTLS agent API. Requires a client cert. |
| `listen_enroll` | `0.0.0.0:8444` | Enrollment listener. Server-TLS, one route. Firewall it. |
| `listen_web` | *(unset — console disabled)* | Console listener. **Must be loopback** or the node refuses to start. |
| `web_token` | *(required for console)* | Bearer token for every `/api/*` console route. |
| `poll_interval_secs` | `300` | Idle poll cadence advertised to agents. |
| `planning_poll_secs` | `5` | Poll cadence while a session is mid-planning (burst loop). |
| `session_interval_secs` | `0` | Optional periodic planner session interval. Zero disables new autonomous sessions without stopping active work or scheduled tasks. |
| `policy_path` | *(unset — compiled-in ruleset)* | On-disk override for the policy ruleset. |
| `prompts_dir` | *(unset — compiled-in prompts)* | On-disk override for `system.md` / `correction.md`. |

#### `[llm]`

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `allow_external_processing` | `false` | Explicitly opt into Claude or non-loopback inference. |
| `provider` | `llama` | `llama` (OpenAI-compatible server) or `claude` (the Claude CLI). |
| `base_url` | `http://127.0.0.1:8080` | `llama` only. The client POSTs to `{base_url}/v1/chat/completions`, so include any path prefix the provider needs. |
| `api_key` | *(unset)* | `llama` only. Sent as `Authorization: Bearer <key>`. Prefer `AINGUARD_LLM_API_KEY`. |
| `disable_thinking` | `false` | `llama` only. Sets `enable_thinking = false`. **Required for reasoning models** (Qwen3, DeepSeek-R1, …) or the thinking preamble eats the token budget and the JSON contract comes back empty. |
| `model` | `local` | Model id. For `claude`, the CLI `--model`; empty means the CLI's default. |
| `temperature` | `0.2` | `llama` only. |
| `max_tokens` | `900` | `llama` only. |
| `timeout_secs` | `180` | Per-turn wall-clock budget, both providers. |
| `max_prompt_chars` | `12000` | Prompt char budget, approximating context size. |
| `max_turns` | `60` | Planner turns per session before it stalls. |
| `max_rejections` | `3` | Policy/parse rejections per session before it stalls. |
| `window_turns` | `12` | How many newest turns are rendered in full-ish. |
| `claude_bin` | `claude` | `claude` only. Path to, or name of, the executable. |

#### `[probe]`, `[blast]`, `[silence]`, `[certs]`, `[retention]`

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `[probe] interval_secs` | `0` (disabled) | Fan a "processes" probe at all active agents this often. A scheduled run is skipped while a probe ask is still open. |
| `[blast] paused` | `false` | Freeze all change work fleet-wide. Read-only asks and probes keep running; running sessions keep running; no new session starts. |
| `[blast] max_concurrent_change` | `1` (`0` explicitly unlimited) | Max change instructions in flight fleet-wide. 1–2 turns a fleet-wide change into a canary roll. |
| `[silence] enabled` | `true` | Run the dead-agent detector. |
| `[silence] missed_polls` | `3` | Flag an agent after this many missed advertised polls (`missed_polls × poll_interval_secs`). |
| `[silence] check_interval_secs` | `60` | How often to sweep for newly-silent and recovered agents. |
| `[certs] warn_within_days` | `30` | Warn about certificates expiring within this many days. `0` disables. |
| `[retention] enabled` | `false` | Run the daily pruning pass. Destructive; opt in deliberately. |
| `[retention] results_days` | `90` | Delete instruction stdout/stderr older than this. `0` keeps forever. |
| `[retention] instructions_days` | `180` | Delete terminal instructions older than this. `0` keeps forever. In-flight instructions are never touched. |
| `[retention] audit_days` | `0` | Delete audit rows older than this. **0 keeps them forever, and that is the intended setting** — the audit log is the compliance record. |

`agents`, `sessions`, and `asset_context` are never pruned. They are live
state, not history.

### Node environment variables

| Variable | Overrides | Effect |
| :--- | :--- | :--- |
| `AINGUARD_WEB_TOKEN` | `web_token` | Overrides the file. |
| `AINGUARD_DATABASE_URL` | `database_url` | Postgres DSN. Wins over the file. |
| `AINGUARD_NODE_DIR` | `ca_dir` | CA directory. |
| `AINGUARD_LLM_URL` | `llm.base_url` | Planner backend base URL. |
| `AINGUARD_LLM_API_KEY` | `llm.api_key` | Bearer token for the `llama` backend. An empty value means "no key". |
| `AINGUARD_PROBE_INTERVAL_SECS` | `probe.interval_secs` | Probe cadence. Must parse as an integer or the node refuses to start. |
| `AINGUARD_WEB_ADDR` | `listen_web` | Console listener. **Empty string disables the console.** Must be a loopback socket address. |
| `RUST_LOG` | — | Tracing filter. Defaults to `ainguard_node=info,tower_http=info`. |

Every `AINGUARD_*` override is applied *after* the TOML file is parsed, so the
environment always wins. A malformed value is a startup error, not a silent
fallback.

### Agent

The agent's config lives in `<state-dir>/config.toml`, default
`/etc/ainguard-agent/config.toml`. **It is generated by `enroll` and should not
be hand-edited.** Most of it is not yours to choose — the URLs and the mode
come from the node, and `ca_pin_sha256` is the trust anchor the entire mTLS
connection is pinned to. Editing the pin does not reconfigure the agent; it
makes every subsequent connection fail.

| Key | Source |
| :--- | :--- |
| `node_url` | Derived at enrollment: the `--node` host on port 8443. |
| `enroll_url` | The `--node` URL as given. Diagnostic only; enrollment never happens twice. |
| `agent_id` | Node-assigned UUID. |
| `mode` | Mode at enrollment. A diagnostic snapshot — the node is authoritative and every check-in carries the current value. |
| `poll_interval_secs` | Advertised by the node at enrollment. |
| `policy_hash` | Hash of the compiled-in ruleset at enrollment. `status` shows it next to the node-reported hash so a stale fleet is visible. |
| `ca_pin_sha256` | `sha256:<hex>` pin of the node CA certificate. |
| `enrolled_at` | Enrollment timestamp; drives the renewal schedule. |

The same directory holds `agent.key` (0600), `agent.crt` (0644), `ca.crt`
(0644), and `state.json` (0600).

To change an agent's mode, use `ainguard-node agents set-mode` on the node. Do
not edit this file.

### Agent environment variables

| Variable | Effect |
| :--- | :--- |
| `AINGUARD_LOG_FORMAT` | Set to `json` for one JSON object per line, so agent logs can join a collector ingesting the node's. Anything else, including unset, keeps the human-readable format — the binary is run by hand during enrollment, where JSON is strictly worse. |
| `RUST_LOG` | Tracing filter. Defaults to `ainguard_agent=info`. |

---

## 9. Troubleshooting

### An agent has gone silent

The fleet view tells you first: `LAST SEEN` stops advancing, and the silence
detector writes an `agent.silent` audit event once per crossing (plus
`agent.recovered` when it returns). An agent that enrolled and never checked
in at all is flagged too, marked `never_seen` — a fleet that cannot reach the
node must not look healthy just because nothing ever stopped reporting.

**First command, on the node:**

```bash
ainguard-node agents list
```

Then narrow it:

```bash
ainguard-node agents show web01.prod.internal
ainguard-node audit --agent web01.prod.internal --limit 20
```

**On the asset:**

```bash
ainguard-agent status
```

```
agent_id:        4f981290-763d-4c31-9f9c-7cc039649980
node (mTLS):     https://node.internal:8443
enrolled via:    https://node.internal:8444
mode (at enroll): passive
poll interval:   300s
CA pin:          sha256:3f9a1c0d…
enrolled at:     2026-09-10T13:41:02Z
policy hash:     0123456789abcdef (local at enroll)
node policy hash: 0123456789abcdef
last checkin:    2026-09-10T14:02:11Z
idempotency cache: 4 result(s) stored (max 4)
state dir:       /etc/ainguard-agent
  agent.key    present
  agent.crt    present
  ca.crt       present
```

Read it as a diagnostic ladder:

- `state: none yet (agent has not run)` — the agent enrolled but `run` never
  started, or never got a check-in out.
- `last checkin:` frozen at an old timestamp — the agent is running but
  cannot reach the node. Check the network path to 8443, then the node's logs.
- `node policy hash` differs from `policy hash` — ruleset skew. The agent logs
  a warning once and keeps running with its own compiled-in copy. That is
  intended, but it means the two ends are enforcing different rules.
- A `MISSING` file — the identity is damaged. Re-enroll.

Check the node side with `journalctl -u ainguard-node`. Then `RUNBOOK.md` §4 if
you are considering suspension.

### A certificate is expiring

**First command:**

```bash
ainguard-node agents list      # the CERT EXPIRES column
```

Agents renew their own certificates well before the leaf expires, using the
`cert_not_after` the node reported at enrollment (or the `enrolled_at + 300
days` heuristic against a node too old to report it). So a certificate inside
the warning window means **renewal is not working**, not that renewal is due.
That is why `[certs] warn_within_days` exists: it is a fleet-wide sweep for
the failure that would otherwise take down every agent's mTLS at once.

- Audit event `cert.expiring_soon`, one per certificate per threshold
  crossing, and the `ainguard_cert_expiring_soon` metric.
- A failed renewal is loud on the agent: once the cert is close to expiry the
  agent logs `cert renewal FAILED and the current cert expires <date> — every
  checkin will fail`.

Common causes: the agent cannot reach the node (same ladder as above), or the
node's clock and the agent's clock disagree badly. The agent's *server* cert
is a separate concern — if the node's own server certificate is what is
expiring, re-issue it without touching the CA:

```bash
ainguard-node ca reissue-server --san DNS:node.internal --san IP:10.0.0.10
```

Enrolled agents stay valid across a server re-issue, because the CA is
untouched.

### The planner's circuit breaker is open

**Symptom:** sessions sit still. `session status` shows the same phase and
turn count on two consecutive checks, with no new turns.

**First command, on the node:**

```bash
journalctl -u ainguard-node | grep -i "circuit\|llm"
```

```
WARN ainguard_node::planner::llama: llm circuit breaker backing off backoff_secs=60
```

The breaker is per-backend and shared by every session. After a failure it
opens and backs off 1 minute → 15 minutes, then closes on the next success.
While it is open, `chat` returns `circuit open for <n>s more`, `plan_next`
logs `llm unavailable; session left for scheduler`, and — importantly — **the
session is left untouched**, not stalled. The scheduler retries it. Nothing is
lost; the fleet just stops planning.

Work the backend:

```bash
curl -s http://127.0.0.1:8080/v1/models | head
```

- Connection refused → the LLM server is not running. Start it, or point
  `AINGUARD_LLM_URL` at one that is.
- A hosted endpoint returning 401 → `api_key` / `AINGUARD_LLM_API_KEY` is wrong
  or missing.
- The endpoint answers but every turn comes back with an empty or unparseable
  JSON contract → **this is the reasoning-model trap.** Set
  `disable_thinking = true` under `[llm]`. A model that spends its whole token
  budget on a thinking preamble never emits the contract, and the planner sees
  a contract violation on every attempt.
- `provider = "claude"` → check `claude_bin` resolves and the CLI is
  authenticated on the node host. The CLI is used as a tool-free reasoning
  oracle with an empty scratch directory; a CLI that is not logged in fails
  every turn.

Contract violations are different from breaker trips: they count against
`max_rejections`, and three of them stall the session with reason
`policy/parse rejection cap reached`.

### The database is unreachable

**Symptom:** every DB-backed command hangs for about 30 seconds, then fails.

That is sqlx's pool acquire timeout, not a hang.

**First command:**

```bash
pg_isready
```

Then check what the node is actually pointed at — the environment wins over
the file, so check both:

```bash
echo "$AINGUARD_DATABASE_URL"
grep database_url /etc/ainguard-node/node.toml
```

Things worth knowing while it is down:

- Every CLI command except the CA surface needs Postgres: `agents`,
  `approvals`, `approve`, `reject`, `session`, `key`, `instructions`,
  `context`, `audit`, `migrate`.
- The CA surface — `ca init`, `ca fingerprint`, `ca reissue-server` — is
  deliberately database-free and keeps working. That is exactly when you are
  most likely to need it.
- The console's `/healthz` returns 503 while Postgres is down. Wire it into
  monitoring; it is a single round-trip and answers the only question that
  matters.
- Agents keep retrying their check-ins. Nothing is lost, but no instruction
  dispatches until the node recovers.

For backup and restore, go to `RUNBOOK.md` §1 and §5. **Rehearse the restore
drill** — a backup that has never been restored is an assumption, not a
control.

### A session stalled and I do not know why

```bash
ainguard-node session status <AGENT>
```

The `stall:` line names the reason: `turn cap reached`,
`policy/parse rejection cap reached`, or `aborted by operator`. Then:

```bash
ainguard-node audit --agent <AGENT> --limit 50
ainguard-node context <AGENT>
```

A stalled session does not block the agent permanently. If the cause was a bad
context frame, force a rebuild:

```bash
ainguard-node session start <AGENT> --recon
```

`RUNBOOK.md` §3 has the fuller triage.
