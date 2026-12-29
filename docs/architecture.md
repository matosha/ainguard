# AInguard architecture

AInguard is an autonomous, LLM-driven patch-management and remediation system in Rust. A central
**node** plans and evaluates remediation work with an LLM; managed **agents** running as root on
target assets carry it out. The model is pull-based: agents dial out to the node, nothing connects
inbound to a managed host.

This document describes how the pieces fit and, where the choice was not obvious, why it was made and
what it costs. It is the map, not the manual: for day-to-day operation see
[docs/user-manual.md](user-manual.md), for installation and packaging see
[docs/deployment.md](deployment.md), for the adversary model and its limits see
[docs/threat-model.md](threat-model.md), and for incident procedures see [../RUNBOOK.md](../RUNBOOK.md).

---

## Architecture at a glance

```
                                   +------------------------------------------------------+
                                   |                      node host                       |
                                   |                                                      |
   llama.cpp :8080   <---POST------+  planner backend (LlmClient)                         |
   or `claude -p`                  |    crates/node/src/planner/{backend,llama,claude}.rs |
                                   |                                                      |
   operator browser --plain HTTP-->+  127.0.0.1:8445  console SPA + /api/*                |
   (loopback only)                 |    crates/node/src/api/web.rs                        |
                                   |    + /healthz + /metrics   crates/node/src/health.rs |
                                   |                                                      |
                                   |  background tasks (crates/node/src/session.rs)       |
                                   |    session scheduler  60s                            |
                                   |    expiry sweeper     30s                            |
                                   |    silence + certs    60s        ([silence],[certs])  |
                                   |    probe fan-out      [probe].interval_secs          |
                                   |    retention          24h        ([retention].enabled)|
                                   |                                                      |
                                   |  policy engine --> blast gate --> dispatch           |
                                   |  (common/src/policy.rs) (blast.rs)  (api/checkin.rs) |
                                   +-------+--------------------------------------+-------+
                                           |                                      |
                          mTLS :8443       |                                      |   server-TLS :8444
                          client cert      |                                      |   binding key + CSR
                          REQUIRED         |                                      |   (one route: /v1/enroll)
                                           v                                      v
                     +-----------------------------+          +-----------------------------+
                     |    enrolled ainguard-agent|          |   new host: `enroll` once   |
                     |    root, systemd slice      |          |   --node ...:8444           |
                     |    /v1/checkin              |          |   --key ainguard_...      |
                     |    /v1/results              |          |   --ca-pin sha256:...       |
                     |    /v1/renew                |          +-----------------------------+
                     +--------------+--------------+
                                    |
                                    v
                     +-----------------------------+
                     |   Postgres (migrations/)    |
                     |   agents   sessions         |
                     |   instructions   results    |
                     |   asset_context  audit_log  |
                     |   binding_keys   asks       |
                     +-----------------------------+
```

---

## 1. Workspace layout

Three crates, split along the line where trust stops.

**`ainguard-common`** (`crates/common/`) holds everything that must be *identical* on both sides of the
wire:

- `protocol.rs` — the request/response DTOs and the four route paths, plus the protocol-version
  constants. Neither side owns these; they are the interface.
- `contract.rs` — the LLM's strict JSON output contract (`LlmResponse`), the `Phase` and `Risk`
  enums, and the fault-tolerant parser `parse_llm_response`.
- `policy.rs` — the policy engine (`PolicyEngine`, `Mode`, `Decision`, `EvalContext`). It compiles in
  `config/policy.toml` via `include_str!`, so both binaries carry the *same ruleset bytes*.
- `mergepatch.rs` — RFC 7386 JSON merge patch, used to apply the model's `context_update` to the
  asset's context frame.
- `schema.rs` — the frame's schema: which keys are checked, and `normalize()`, which derives what is
  derivable and reports the rest.
- `ids.rs` — `AgentId` / `SessionId` / `InstructionId` newtypes, so a UUID cannot be passed in the
  wrong position.

The split is where it is because these are exactly the things that must not drift. Defense in depth
(discussed in §5) is *only* defense in depth if the agent's second opinion runs the same rules as the
node's first. If the policy engine lived in the node, the agent would need a copy that could fall out
of sync with it; if it lived in the agent, the node would be planning against a different ruleset
than the one that will actually refuse the command. Sharing one crate makes divergence a compile
error rather than a runtime surprise.

**`ainguard-node`** (`crates/node/`) is the server plus the operator CLI, one binary:

- The two TLS listeners and the custom Axum accept loop (`tls.rs`, `serve.rs`).
- The built-in CA (`ca.rs`).
- Postgres access and migrations (`db.rs`, `migrations/`).
- The planner and its backends (`planner/`), including prompt assembly and the char budget
  (`planner/prompt.rs`).
- The policy/blast gates applied before anything is queued or dispatched (`blast.rs`,
  `planner/mod.rs`, `api/checkin.rs`).
- Background tasks (`session.rs`).
- The operator console and its JSON API (`api/web.rs`, `health.rs`).
- The operator CLI (`cli.rs`, `main.rs`), which talks to Postgres directly rather than over HTTP.

**`ainguard-agent`** (`crates/agent/`) is the daemon on the managed asset, one binary with three
subcommands (`enroll`, `run`, `status`):

- Enrollment against the server-TLS listener (`enroll.rs`).
- The mTLS client and the check-in loop (`client.rs`, `run.rs`).
- The command executor (`executor.rs`).
- The local policy re-check and the idempotency cache (`run.rs`, `state.rs`).

The node holds the CA and the database because those are fleet-wide authority: whoever can mint a
client certificate can join the fleet, and whoever can read the database can see every host. Neither
belongs on a managed asset, which by assumption is the machine most likely to be compromised first.
The agent holds only its own private key, its own idempotency state, and a copy of the policy ruleset.

There is deliberately no shared "node library" crate: the CLI and the server are the same binary
because they operate on the same database and the same configuration file, and splitting them would
mean two places that must agree on row shapes (`db.rs::*Row`) for no isolation benefit.

---

## 2. The control loop, end to end

The lifecycle of one host is: **enroll → check in → dispatch → execute → submit result → repeat**.

### Enroll (one-time, port 8444, server-TLS only)

The enrollment listener (`serve.rs::serve_listener` with the config from
`tls.rs::enroll_server_config`) is TLS with **no client authentication**. Its single route is
`POST /v1/enroll` (`api/enroll.rs`). The credential is a **one-time binding key**, not a certificate —
which is the point, since the host has no certificate yet.

The operator mints a key with `ainguard-node key create --mode <monitor|passive|moderate|aggressive> --label ...`
(`cli.rs::key_create`) and reads back the CA fingerprint with `ainguard-node ca fingerprint`. The
binding key prints once, is stored only as a sha256 hash, and expires after 72 hours by default
(`binding_keys` in `migrations/0001_init.sql`).

The agent (`agent/src/enroll.rs`) generates a fresh ECDSA P-256 keypair and a PKCS#10 CSR, then POSTs
`{binding_key, csr_pem, hostname, agent_version, protocol_version}` over a hand-rolled HTTP/1.1
request on top of tokio-rustls. The node:

1. Rejects the protocol version first — *above* the rate limiter and before touching the key — so a
   fleet of stale agents behind one NAT gets `426 Upgrade Required` and an audit row rather than
   `rate_limited` (`api/enroll.rs`).
2. Consumes the key atomically: `UPDATE binding_keys SET used_at = now() WHERE key_hash = $1 AND
   used_at IS NULL AND expires_at > now() RETURNING id, mode`. A failure is counted against a
   per-IP limiter (10 failures / 10 minutes, in-memory `AppState::enroll_failed`).
3. Assigns the agent identity itself: `agent_id = Uuid::new_v4()`, and `Ca::sign_agent_csr` **ignores
   the CSR's CN** and writes the node-assigned UUID into it. The client cannot name itself.
4. Creates the `agents` row and an empty `asset_context` frame, in the same transaction, and returns
   the signed certificate, the CA certificate, the assigned mode, the poll interval, and the real
   certificate expiry.

Then the agent verifies the trust anchor: sha256 over the DER of the CA certificate returned in the
response must equal `--ca-pin`, or it aborts **before writing anything to disk**. Because the node's
CA is self-signed there is no PKI to validate against pre-enrollment; the pin *is* the trust anchor.
As a second pass the agent also runs full WebPKI path validation of the chain it recorded during the
handshake and warns (does not fail) on a mismatch — only the holder of the pinned CA key can pass, so
a failure means an impostor relayed public CA material.

### Check-in (ongoing, port 8443, mTLS)

`POST /v1/checkin` (`api/checkin.rs`) is the work-dispatch endpoint. The agent sends `hostname`,
`boot_id` (from `/proc/sys/kernel/random/boot_id`), `uptime_secs` and its version. The node:

1. Gates the protocol version (same reasoning as enroll, and it matters more here: an agent too old
   for this node must not look healthy in the console while getting nothing done).
2. Refreshes `last_seen_at`, `hostname`, `agent_version`, `boot_id` and `last_ip` (the address it
   dialed from).
3. Finds the agent's most recent session and resolves in this order: an in-flight `dispatched`
   instruction (reboot detection → expiry check → `planning`), the next `pending`/`approved`
   instruction (atomic dispatch), an existing `awaiting_approval` row, or nothing.

The response is a tagged union, `CheckinResponse`: `instruction`, `idle` (with a `poll_after_secs`
and a `reason`), or `session_complete` (delivered exactly once, guarded by `sessions.notified_at`).
Every response carries a `CheckinCommon` block — the agent's enforcement mode, the node's
`policy_hash`, and the node's wall clock — so the agent can resync without a second round trip.

### Execute (on the asset)

The agent (`run.rs::execute_instruction`) re-runs the command through its own copy of the policy
engine. A `Deny` is reported back as `policy_rejected` and never executed; a `RequiresApproval`
arriving at the agent is refused too (it should have sat on the node). Only an `Allow` reaches
`executor.rs::run`, which uses `sh -c` on Unix and `cmd.exe /D /S /C` on Windows with a hard timeout and a 256 KiB cap per output
stream. See §5 for why the second evaluation exists.

### Submit (port 8443, mTLS)

`POST /v1/results` (`api/results.rs`) is idempotent twice over: the server checks the submitted
`idempotency_key` against the dispatched one, and the insert is `ON CONFLICT (instruction_id) DO
NOTHING` (the results table is keyed on `instruction_id`). Server-side output is truncated at 64 KiB
per stream. The instruction status is derived from the result: `policy_rejected` → `rejected`,
`reboot_initiated` → `completed` (the box is going down; success is confirmed later by a `boot_id`
change), timeout or nonzero exit → `failed`, else `completed`. The session is then advanced
asynchronously by the planner.

### Why the pull model

Nothing ever connects inbound to a managed host. That buys three things and costs two:

- **No inbound attack surface on the fleet.** An agent is a TLS *client*; there is no listening port
  to scan, no pre-shared secret to guess, no way to reach an asset that has not dialed out first.
- **NAT and firewall friendliness.** An asset needs outbound 8443 to the node and nothing else. It
  works from behind any NAT, on any dynamic address.
- **Natural flow control.** The node never pushes work onto a host that is busy, rebooting, or
  unreachable; work waits in Postgres until the agent asks for it. The blast-radius controls in §6
  are expressed in terms of *dispatch*, which is precisely the moment the agent polls.

The costs: latency (an instruction waits up to one poll interval — the default is 300 s idle, 5 s
while a session is mid-planning) and a polling load that scales with fleet size. Both are bounded and
configurable, and the "burst chaining" mechanism softens the first: after a result is accepted, the
response's `burst: true` tells the agent to check in again immediately instead of sleeping, so a
session's turns run back to back while an idle fleet stays quiet.

---

## 3. mTLS and identity

### The custom accept loop

`serve.rs` does not use `axum-server`. It runs an explicit accept loop
(`serve_listener` → `handle_conn`) that performs the TLS handshake with `tokio-rustls` and then pulls
`peer_certificates()` off the rustls session, injecting them into each request's extensions as
`auth::PeerCerts`. `PeerAddr` is injected the same way, because axum's usual `ConnectInfo` needs
`into_make_service_with_connect_info`, which a manual loop bypasses.

The trade-off is stated in the module header: `axum-server` can do this with a custom `Acceptor`, but
the explicit loop is shorter than the plumbing and adds no dependency. The cost is that request-level
connection info must be threaded by hand, which is why `api/mod.rs` defines a `PeerAddrExt` extractor
that turns a missing extension into a loud 500 ("accept loop misconfiguration") rather than a silent
default.

### Two listeners, two trust models

`tls.rs` builds both `ServerConfig`s from the files in `ca_dir`:

- `agent_server_config` — `WebPkiClientVerifier` rooted at `ca.crt`, so a client certificate is
  required and must chain to the node CA. Used for **all three** agent routes (`/v1/checkin`,
  `/v1/results`, `/v1/renew`).
- `enroll_server_config` — `with_no_client_auth`. Used only for `/v1/enroll`, where the binding key is
  the credential.

Both request bodies are size-capped at the router (`RequestBodyLimitLayer`: 1 MiB for the agent API,
64 KiB for enrollment).

### The CA

`ca.rs` is a small, self-contained CA built on `rcgen 0.14` with **ECDSA P-256** and AWS-LC as the
crypto provider (`tls::install_crypto_provider`, called once in `main`).

| File | Mode | Lifetime |
| :--- | :--- | :--- |
| `ca.key` / `ca.crt` | 0600 / 0644 | 10 years, self-signed, `IsCa::Unconstrained` |
| `server.key` / `server.crt` | 0600 / 0644 | 2 years, SANs chosen at `ca init` |
| `agent.key` / `agent.crt` | 0600 / 0644 | 1 year, `not_before` backdated 24 h |

Two details are worth calling out because they are easy to get wrong:

- **The node assigns the agent's identity, not the CSR.** `sign_agent_csr` overwrites the
  distinguished name with the node's `agent_id`, and sets `ExtendedKeyUsagePurpose::ClientAuth` and
  `IsCa::NoCa` on its own terms. A CSR is treated as a public key plus a proof of possession, nothing
  more.
- **`not_before` is backdated a day**, because managed assets may lack a usable real-time clock
  (`ca.rs`). An asset that boots with a stale clock must not be locked out of TLS by its own
  certificate.

`ca init` refuses to overwrite an existing CA (`bail!("… already contains a CA")`) — replacing a CA
invalidates every enrolled agent, so it must not be a side effect of a rerun. `ca reissue-server`
re-signs only the *server* certificate from the existing CA, so adding a SAN does not disturb the
fleet. `--san` values are validated before signing: `parse_sans`/`validate_dns_san` reject anything
that could never match in a handshake (empty labels, whitespace, non-ASCII, wildcards outside the
leftmost label) while deliberately accepting unusual-but-real internal names — the comment explains
the asymmetry: a wrongly *refused* name stops an operator from bringing a node up at all, which is
worse than the bad certificate it prevents.

### Fingerprint-pinned revocation, fail-closed on every request

`auth.rs` is the whole authorization layer, and it is deliberately small. `AgentIdentity` is an axum
`FromRequestParts` extractor; every mTLS handler that needs an agent takes it as an argument. It:

1. Takes the leaf of `PeerCerts` (or fails `no_client_cert`).
2. Hashes the DER with sha256 and looks up `SELECT * FROM agents WHERE cert_fingerprint = $1`
   (or fails `unknown_cert`).
3. Refuses any row whose `status != 'active'` (or fails `agent_not_active`).

There is no CRL and no OCSP, and there is a reason: the **database lookup is the revocation check**.
Because it runs on *every* request, `agents suspend` / `agents revoke` / agent retirement take effect
on the very next check-in with no propagation delay and no cached-verdict window. The cost is one
indexed query per request, which the 16-connection pool (`db.rs::connect`) absorbs easily. The
semantics are fail-closed in both directions: no certificate is `401`, an unknown certificate is
`403`, and a non-active status is `403` — a *database error* is `500` and never an allow
(`AuthError::into_response`).

Certificate **renewal** rides on the same pin. `POST /v1/renew` is authenticated by the very
certificate it is replacing, and `api/renew.rs` re-signs with `renew_agent_cert` and then **overwrites
`cert_fingerprint`** on the agent row. So renewal is also a revocation: the old certificate stops
matching the pinned fingerprint the instant the update commits.

Renewal itself is the agent's job (`run.rs::maybe_renew`, called both at startup and every loop
iteration, because a missed renewal is unrecoverable — the renew call authenticates with the
certificate that is expiring, so once it expires the agent can never renew and never exits to let
systemd restart it). The schedule comes from the node-reported `cert_not_after` (protocol v2): renew
once remaining lifetime falls below one third, measured from enrollment minus the node's 24 h
backdate. Against a pre-v2 node that reports no expiry, the agent falls back to renewing 300 days
after enrollment against an assumed 365-day lifetime — the duplicated-constant mismatch the protocol
field was added to retire. A failed renewal inside 30 days of expiry logs at *error* level with a
countdown.

### Protocol versioning

`protocol.rs` carries `PROTOCOL_VERSION = 2` and `MIN_SUPPORTED_PROTOCOL_VERSION = 2`. v0 is "a build
predating the field" (`#[serde(default)]` makes it 0, which means the same thing), v1 was reserved and
never shipped, and v2 added `cert_not_after` to the enroll and renew responses. The version is
checked at both enroll and check-in before anything else happens, and both rejections are audited
with the agent version and hostname — one stale host is a routine upgrade, a hundred is a rollout that
went wrong, and without the audit row the only evidence lives on the hosts themselves.

---

## 4. The planner turn loop

### The contract

Every planner turn, whichever backend, must return exactly one JSON object matching
`contract::LlmResponse`:

```json
{"analysis":"≤300 chars","context_update":{...},"phase":"recon|assess|remediate|verify|secure",
 "next_command":"single-line shell command; empty iff done","purpose":"≤120 chars",
 "risk":"read_only|pkg_query|install|restart|reboot","done":false,"summary":"≤600 chars"}
```

`deny_unknown_fields` is deliberately **not** set: small local models add stray keys, and rejecting a
response over a harmless extra field would burn a turn for nothing. `parse_llm_response` is the
fault-tolerant half: it extracts the first balanced top-level `{…}` from the raw text (respecting
string literals so braces inside values do not unbalance the scan), which means markdown fences and
surrounding prose are tolerated. It then enforces the parts that matter and returns a concrete,
model-actionable error string on failure: `next_command` must be a single line (the model is told to
chain with `&&`), it must be non-empty unless `done`, and `analysis` / `summary` are truncated rather
than rejected.

### Phases

`Phase` is `recon → assess → remediate → verify → secure`, plus `stalled`. The system prompt declares
them monotonically advancing (with a regression to `remediate` if verification fails). The node
enforces only the part that must not be trusted to the model: `done: true` is accepted **only** from
`verify` or `secure`, and only when the session already contains at least one completed `verify`-phase
instruction with exit code 0 (`planner/mod.rs`). A model that declares victory early gets a correction
and another attempt.

### One turn, in detail

`session.rs::advance_session` takes a session-level advisory lock —
`pg_try_advisory_lock(hashtext(session_id::text), 17)` — and gives up immediately if another worker is
already advancing the session. Then `advance_locked` checks the caps:

- `turn_count >= llm.max_turns` (default **60**) → stall, reason "turn cap reached".
- `llm_rejections >= llm.max_rejections` (default **3**) → stall, reason "policy/parse rejection cap
  reached".

Note that `advance_session` holds this lock across the LLM call, so the lock is deliberately on the
session and the connection is held for the duration. That is the price of never having two planners
reasoning about the same host at once; the blast controls (§6) and the 60 s scheduler are what keep
the lock from being held unboundedly often.

`planner::plan_next` then assembles the prompt, calls the backend, and applies the frame merge patch
on a **scratch copy** before it moves: `merge_patch` into a candidate, then `schema::normalize` on the
candidate. If the frame contradicts itself — the module documents a real case where a model wrote
`family: ubuntu`, describing an Ubuntu host as the Debian lineage and inviting commands for the wrong
release — the patch is not stored at all, an audit row `context.rejected` is written, and the
violations go back to the model as a correction. `normalize` derives `family` from `distro` and
discards what the model claimed, which makes the contradiction unrepresentable rather than merely
detectable. Only a clean candidate is persisted, and only then does the frame version increment.

### Retry, rejection and the two different caps

Inside a single turn, `plan_next` loops up to `max_rejections.max(1)` attempts. The three things that
`continue` (consume an attempt, feed a correction back) are: a contract-parse failure, a `done`-rule
violation, and a frame-schema violation. A **policy** `Deny` is different — it writes a rejected
instruction row, audits `instruction.policy_rejected`, feeds the reason back, and increments
`llm_rejections`, stalling the session once that reaches the cap. So a model that keeps proposing
forbidden commands exhausts the session's rejection budget, while a model that cannot format JSON
exhausts the per-turn attempt budget and stalls with "llm failed to produce a valid instruction within
the attempt budget". Both are bounded; they are bounded by different counters because they are
different failures.

On an `Allow`, the instruction is inserted with status `pending`; on `RequiresApproval`, with status
`awaiting_approval` and the policy reason attached. Both paths pass the blast gate first (§6).

### The prompt budget and the turn window

`planner/prompt.rs` assembles the user message within a character budget (`llm.max_prompt_chars`,
default 12000) that approximates the model's context size. The trimming order is fixed and
documented: halve the turn window until it reaches 2, then re-render with the latest stdout capped at
2048 and the frame compacted (single-line JSON), then finally window 1 with a 1024-byte cap. The
system prompt, the context frame and the session summary are **never** dropped — they are the parts
that carry identity, and a prompt that lost them would plan for the wrong machine.

The **turn window** (`llm.window_turns`, default 12) is how many of the newest turns are rendered in
the prompt. Older ones are not rendered at all; they are covered by the model's own `summary`, a
rolling compaction it rewrites each turn. Within the window, the newest turn's stdout is capped at
8192 bytes and older turns at 1024 (`STDOUT_CAP_LATEST` / `STDOUT_CAP_OLD`), which is a deliberate
recency bias: the thing just learned is the thing most likely to matter.

### The circuit breaker

`planner/backend.rs::Breaker` is a shared backoff gate. After a failure the backend is skipped until
`open_until`, doubling from 60 s to a 15-minute ceiling, and any success resets it to zero. Its
purpose is stated plainly: a dead LLM — server down, CLI unauthenticated, quota exhausted — must not
be hammered on every planning tick. A planner call that fails leaves the session untouched; the
scheduler's second pass picks it up later, so a brief LLM outage degrades into slower planning rather
than stalled sessions.

One wrinkle worth knowing: the breaker in `backend.rs` is used by the **Claude** client, while
`planner/llama.rs` carries its own private, identically-shaped `Breaker` struct. The two
implementations happen to agree today (same doubling, same 15-minute cap), but they are two copies,
not one shared type.

### The two backends

`[llm] provider` selects one of a closed enum (`LlmClient::{Llama, Claude}`) — a plain enum rather
than a boxed async trait, since the planner only ever needs `chat`.

- **`llama`** (default) — any OpenAI-compatible server. The client POSTs to
  `{base_url}/v1/chat/completions` with `response_format: json_object` and `cache_prompt: true`; a
  local `llama.cpp` needs no auth, a hosted endpoint takes `api_key` (prefer `AINGUARD_LLM_API_KEY`).
  The `disable_thinking` flag sets `chat_template_kwargs.enable_thinking = false` because reasoning
  models (Qwen3, DeepSeek-R1) otherwise spend the whole token budget on a thinking preamble and
  return an empty contract.
- **`claude`** — the Claude CLI (`claude -p`), for stronger reasoning. It is invoked **strictly as a
  tool-free reasoning oracle**. Four layers enforce that (`planner/claude.rs`): `--system-prompt`
  *replaces* Claude Code's default agent prompt entirely; a node-appended clause states it has no
  tools; every execution/mutation tool is passed to `--disallowed-tools` and non-interactive print
  mode denies anything not explicitly allowed; and the child runs in an empty scratch directory with
  no `--add-dir`, so it has nothing local to read. Only the `result` field of the `--output-format
  json` envelope is consumed. If a tool call is ever attempted, `permission_denials` is non-empty and
  the node logs a warning.

The essential property is that **both backends propose exactly one command per turn and execute
nothing, ever**. A command proposed by the Claude oracle is still gated by the node policy engine,
still waits for operator approval where the mode requires it, and still runs only on the managed agent
under the agent's own client-side policy. Switching providers changes who does the planning and
nothing else: same contract, same policy, same caps, same breaker.

---

## 5. Policy and safety

### The engine

`common/src/policy.rs` evaluates every LLM-produced command in four ordered stages
(`PolicyEngine::evaluate`):

1. **Denylist.** Every rule with `action = "deny"` is checked first. A match rejects the command in
   *every* mode.
2. **Classification.** The first `action = "classify"` rule that matches assigns a `Risk`. The file
   orders these by specificity (reboot → restart → install → package query → read-only), and an
   unmatched command becomes `Risk::Unknown`. For read-only and package-query candidates,
   `common/src/policy/query.rs` checks the whole command before the mode gate. Each shell
   pipeline stage must itself be a recognized query. PowerShell allows a bounded set of
   data transformations, including simple property comparisons in `Where-Object`, not
   general script blocks. The scheduler's fixed cross-distribution update probes are
   matched literally. Unrecognized combinations fall back to `Unknown`.
3. **Sanity heuristics.** `install` without a non-interactive marker (`-y`, `--yes`,
   `DEBIAN_FRONTEND=noninteractive`, …) is denied outright, because a package manager blocking on a
   prompt inside an automated root executor is exactly how a patch window hangs. `reboot` on an asset
   whose context frame says `container: true` is denied, because it cannot reboot itself. `unknown`
   becomes `RequiresApproval`.
4. **The mode gate.** `Mode::auto_allows(risk)` — a hardcoded matrix, in Rust, on purpose.

### Denylist vs classify

The two rule kinds are not two flavours of the same thing, and the split is the design:

- **Deny rules** are absolute and mode-independent. They cover catastrophic filesystem destruction
  (`rm -rf /`, `mkfs`, `dd of=/dev/…`, `wipefs`, fork bombs), pipe-to-shell patterns (`curl … | sh`,
  and the base64/openssl decode variants), credential access (`/etc/shadow`, `id_rsa`,
  `authorized_keys`, `sudoers`), user and account management (`useradd`, `usermod`, `visudo`,
  `passwd`), and direct power-off. They exist to stop an errant model from doing something obviously
  irreversible.
- **Classify rules** are descriptive and mode-dependent. They assign the risk class that stage 4 then
  gates. A denylist cannot express "this is fine in aggressive mode but needs a human in passive",
  which is precisely what tiers are for.

An unmatched command is not a third category: it becomes `Unknown`, and the mode matrix treats it as
the *most* dangerous class — `RequiresApproval` in the three execution modes, including aggressive. The intent
is that an unrecognised command is an operator's decision by default, never an automatic one.

### The mode matrix

New CLI keys default to Moderate. For Monitor agents the node returns idle responses and the shared policy denies remote instructions. The matrix below applies to execution modes.

Each agent is assigned a mode at the moment its binding key is generated, and it is bound for life
until an operator changes it with `agents set-mode`.

| Risk | `passive` | `moderate` | `aggressive` |
| :--- | :--- | :--- | :--- |
| `read_only` | auto | auto | auto |
| `pkg_query` | auto | auto | auto |
| `install` | auto | auto | auto |
| `restart` | **approval** | auto | auto |
| `reboot` | **approval** | **approval** | auto |
| `unknown` | **approval** | **approval** | **approval** |

The matrix lives in code rather than in `policy.toml` because it is a security invariant, not a tuning
knob: a ruleset that could silently make `reboot` automatic in `passive` would be a ruleset bug with
fleet-wide consequences. It is one `match` expression, and it is unit-tested as an invariant
(`mode_matrix_gates_restart_and_reboot`, `unknown_commands_require_approval_in_all_modes`).

### Evaluated twice

**The same command is classified twice: at the node before dispatch, and again on the agent before
execution** (`agent/src/run.rs::execute_instruction` calls the same `PolicyEngine::evaluate` with the
mode the node reports and an `EvalContext` built from the agent's own local probes, not from the
wire). This is the defense-in-depth payoff of putting the engine in `ainguard-common`:

- The node's evaluation decides whether the command may be *queued at all*, and it is what feeds
  rejections back to the model so it can change approach.
- The agent's evaluation is the one that actually guards execution, and it does not trust the node.
  The module header says it directly: "the node triages too, but the agent never trusts the wire".

The agent distinguishes the two non-allow verdicts, and both are refused. A `Deny` is a hard deny —
"the node should never have sent this" — reported back as `policy_rejected` with the rule name. A
`RequiresApproval` arriving at an agent is a contradiction (such commands sit in `awaiting_approval`
on the node), so the agent refuses it too, as defense against a confused or malicious node.

The agent's `EvalContext` (`container`, `pkg_manager`) is probed locally at startup —
`/.dockerenv`, `systemd-detect-virt --container`, `command -v apt-get|dnf|…` — rather than read from
the frame the node sends. The node's ask/probe translation path uses the frame, and the two agree
because `schema::normalize` is the single authority for how the frame spells those facts.

### Skew, and what the agent does about it

The agent always carries the compiled-in `config/policy.toml`, and never fetches rules from the node.
Every check-in response carries the node's `policy_hash`; if it differs from the agent's, the agent
warns once per process and continues with its own copy. That is the right failure mode — a node whose
`policy_path` override is stricter or looser than the agent's copy cannot make the agent execute
something its own rules forbid — but it does mean that when `policy_path` is set, skew is *expected*
rather than a symptom. The warning exists so an operator who did not intend an override finds out.

### Scope: triage, not a sandbox

The engine's own module header states the limit, and it is worth repeating here in full because it is
the single most important thing to understand about AInguard's safety posture:

> IMPORTANT: this is *triage, not a sandbox*. Shell regexes are evadable (`$()`, base64, quoting). The
> layered design (strict contract, one command per turn, denylist, classification, mode gates,
> approval tiers, turn caps) bounds the blast radius; it does not make arbitrary shell safe.

Nothing here prevents a determined model from expressing a destructive command in a form the regexes
do not match. What the layers do is make the *ordinary* failure modes — a model that reaches for
`rm -rf /`, one that reboots a production host without asking, one that loops forever, one that
touches credentials because it was curious — land in a deny, an approval queue, or a stall rather than
on the host. The honest framing is the one used by `deploy/ainguard-agent.service`: the agent runs as
root on purpose, its input is untrusted, and so the containment that matters is process-tree and
resource bounds plus triage, *not* an illusion of confinement. The unit deliberately omits
`ProtectSystem=`, `ProtectHome=` and friends because they cannot be honoured by a process whose job is
to modify the very paths they would protect — a false sense of confinement being more dangerous than
an honest absence of it. See [docs/threat-model.md](threat-model.md) for the full adversary model.

---

## 6. Blast-radius control

Every other gate in AInguard is per-command and per-host: the policy engine decides whether *this*
command may run on *that* host, and the mode gate decides how aggressive an agent may be. Nothing
bounded the fleet-wide dimension, and that is the gap `blast.rs` closes.

The `[blast]` settings in `node.toml` control dispatch:

- **`paused`** — freeze all *change* work fleet-wide. Read-only asks and probes keep flowing, so an
  operator can still observe an estate they have frozen.
- **`max_concurrent_change`** — cap change instructions in flight across the whole fleet. The default is one. Set `0` only to explicitly allow unlimited concurrency.

A **change** is anything the policy engine classified as other than `read_only` or `pkg_query`
(`blast::is_change`, the single definition). `unknown` counts as a change — it is the class the mode
gate treats as most dangerous, so it must not slip past the fleet bound.

### What "in flight" means, and why that is load-bearing

`IN_FLIGHT = ["dispatched"]` — only a change an agent is **actually executing right now**. The queued
statuses (`pending`, `approved`) must *not* count, and this is not pedantry. A fleet-wide ask enqueues
one instruction per host; if queued rows counted, the cap would see the entire fan-out the instant it
was created, refuse every dispatch, and the count would never fall — a permanent deadlock of the very
roll the cap exists to stage. Counting only what is genuinely running is what lets a low cap roll a
fleet a few hosts at a time, in whatever order the agents poll, instead of freezing it.
(`awaiting_approval` is excluded for a related reason: it is held, not running, and a stack of held
changes must not starve live work.)

There is deliberately no separate canary mechanism. A fleet-wide change still *enqueues* one
instruction per agent, and the cap throttles them at dispatch; two ways to express the same bound
would only drift.

### Three places the control is applied

1. **At dispatch**, where the bound actually holds — `api/checkin.rs::dispatch_next`. The candidate's
   risk is peeked before it is dispatched, and a change is admitted under
   `pg_advisory_xact_lock(0x7433_635f_626c_6173)` (the constant spells "ainguard_bla s"; the point is that
   a `pg_locks` line is recognisable as ours). The in-flight count is read **inside that same
   transaction** via `admit_in_tx`, and the decision is still `blast::admit` so there is one
   implementation of the bound. Reading the count on a second pooled connection would be exactly the
   check-then-act race the lock exists to close — two agents polling on the same cadence would read
   the same count and both dispatch past a cap of 1 — and could also exhaust the pool (a fleet polling
   at once can hold every pooled connection in a gate transaction that then needs one more).
   The advisory lock is transaction-scoped, so a node that dies mid-gate cannot leave the fleet
   wedged.
2. **At the planner**, `planner/mod.rs::change_admitted` — a paused or at-capacity fleet refuses to
   *enqueue* new change work, and leaves the session **active with no instruction**. That is
   deliberate: the 60 s scheduler retries any active session whose instructions are all resolved, so
   a refused change is deferred, not stalled. This is the planner half of the bound; it is not the
   only gate, because the in-flight count can change between enqueue and dispatch.
3. **At the scheduler**, `session.rs::scheduler_pass` — a pause withholds *new* sessions. It is not an
   abort: sessions already running keep running and still advance, because an operator freezing the
   fleet still wants to watch it. A failing admission check refuses new work rather than assuming the
   fleet is unpaused.

### Held, not rejected

A refused change instruction is left `pending` — it stays inert until something admits it — and the
handler returns an ordinary `Idle { reason: Planning }`. That is intentional: the agent polls back at
the planning cadence, and adding a new `IdleReason` variant would be a wire change every deployed
agent must parse. The agent therefore cannot tell a held change from ordinary planning; the only
durable trace is an `instruction.held` audit row, which is **edge-triggered** — written once per
instruction however many times it is held (`audit_held_once`). That matters because `audit_log` is
kept forever by default: a 100-host capped roll polling every 5 s would otherwise write on the order
of 288k rows over four hours and bury the entries an auditor is looking for. Migration `0007` adds a
partial index on `audit_log(instruction_id) WHERE event = 'instruction.held'` to keep that existence
check a lookup.

The console surfaces this as a banner and a held-count, and `refusals` map to the codes
`fleet_paused` and `change_capacity`; a whole-ask refusal is `503` (nothing about the request is
wrong — the fleet is in a state the operator changes).

### The ask/probe path

The console's ask and probe fan-outs do **not** apply the concurrency cap at enqueue time, on
purpose: the cap is a dispatch-time bound and enqueueing is inert, so refusing the enqueue would turn
a canary into a hard stop and give one bound two implementations. They *do* apply the pause, per
target, after classification (`web.rs::pause_holding`) — because whether an ask is change work
depends on what the LLM turned the question into, which is only knowable after translation. A probe
marker can translate into an `install`, so nothing on that path may assume a probe is observational.

---

## 7. Data model

SQLx tracks the numbered migrations in `crates/node/migrations/`. Enum-like columns are `text` + a `CHECK` constraint
rather than Postgres `ENUM` types — the header of `0001_init.sql` gives the reason: it avoids
`ALTER TYPE` pain, and the same constraint is validated in Rust anyway.

### Tables

| Table | Owns | Notes |
| :--- | :--- | :--- |
| `binding_keys` | One-time enrollment keys | Stored as a sha256 hash; `mode` is chosen at creation and becomes the agent's mode; 72 h default TTL; `used_at` / `used_by_agent` for the single-use consume. |
| `agents` | Enrolled assets | Identity is `cert_fingerprint` (sha256 of the leaf DER, UNIQUE). `status ∈ active, suspended, revoked, retired`. `last_seen_at`, `last_ip`, `boot_id`, `cert_not_after`. |
| `asset_context` | The LLM-built context frame | One row per agent, `frame jsonb`, `version` bumped only when a validated patch is stored. |
| `sessions` | One patching campaign | `phase`, `summary`, `turn_count`, `llm_rejections`, `force_recon`, `initiated_by`, `one_shot`, `notified_at`. |
| `instructions` | One planned shell command | `seq` per session (UNIQUE with `session_id`), `llm_risk` vs `effective_risk`, `status` (9 values), `idempotency_key`, `timeout_secs`, `leash_secs`, `expect_reboot`, `policy_rule`, `decided_by`/`decided_at`/`decision_note`, `ask_id`. |
| `instruction_results` | One result per instruction | **PRIMARY KEY on `instruction_id`** — that is the idempotency. `exit_code`, `timed_out`, `stdout`/`stderr`, `truncated`, `reboot_initiated`, `policy_rejected`, `duration_ms`, `agent_boot_id`. |
| `audit_log` | State changes only | `actor` (`node`/`operator`/`policy`/`llm`/`agent:<uuid>`), nullable `agent_id`/`session_id`/`instruction_id`, `event`, `detail jsonb`. |
| `label_directory` | Cross-object search | View over the labels held by each object. |
| `procedures` | Scheduled work | UTC expression, scope, enabled state and last run. |
| `asks` | Operator questions and probes | `question` (renamed from `command` in `0003`), `target ∈ all, selected`, `kind ∈ ask, probe`, `status`. |

Two structural choices in `0001_init.sql` are load-bearing and worth noting:

- `CREATE UNIQUE INDEX one_active_session_per_agent ON sessions (agent_id) WHERE completed_at IS
  NULL` — a *partial* unique index enforces "at most one active session per agent" in the database
  rather than in application logic. Every session-start path uses it as an upsert
  (`ON CONFLICT (agent_id) WHERE completed_at IS NULL DO NOTHING`), which is how the scheduler, the
  CLI and the ask path all reconcile without a lock.
- `instructions` and `instruction_results` are separate tables with a `ON DELETE CASCADE` between
  them, so results are about 1:1 with instructions but the result row (up to 512 KiB of text) is
  never duplicated.

### Notability one: `audit_log` has no foreign keys

`audit_log.agent_id`, `session_id` and `instruction_id` are plain `uuid` columns with no `REFERENCES`.
That is not an oversight; it is what makes history survive. Every child table *does* reference
`agents(id) ON DELETE CASCADE`, so a hard delete of an agent cascades through `asset_context`,
`sessions`, `instructions` and hence `instruction_results`. If `audit_log` had a foreign key, the
delete would either fail or (with `ON DELETE SET NULL`) silently blank the very column an auditor
uses to correlate. With no FK, the rows simply remain, pointing at an id that no longer exists in
`agents` — which is exactly the forensic record you want from a system whose value is *auditable*
remediation.

That reasoning is developed further in migration `0005_agent_retire.sql`, which added the `retired`
status. Retirement is the default unlink: the operator's `DELETE /api/agents/{id}` sets
`status = 'retired'`, which takes effect on the very next request because `auth.rs` already gates on
`status = 'active'`, and drops the host out of every "who is in this fleet" query for free. Hard
delete survives only as an explicit opt-in (`?purge=true`), audited distinctly as `agent.purged`. The
purge path writes its audit row **before** the `DELETE` and carries the destroyed-row counts in the
detail, because after the delete there is nothing left to count and that row is the only remaining
evidence of what was here (`api/web.rs::purge_agent`).

### Notability two: retention is per-table, and `audit_log` is the one that is kept

`0006_retention.sql` exists because pruning deletes in bounded batches (`LIMIT`), so every delete
needs to *find* its batch by age without a sequential scan — and until then nothing indexed these
columns by time. It adds `instruction_results(received_at)`, `instructions(created_at)` and
`audit_log(ts)`.

The policy itself is split by table, because the tables are not the same kind of data
(`config/node.example.toml`, `RetentionConfig`):

| Table | Default | Why |
| :--- | :--- | :--- |
| `instruction_results` | 90 days | Operational exhaust — one row per executed command, each up to 256 KiB of stdout plus 256 KiB of stderr. The fastest-growing table by far, and the reason the feature exists. |
| `instructions` | 180 days, terminal only | An old `pending`/`dispatched` row is not history, it is *stuck*, and deleting it would erase the evidence that the node owes someone a result. |
| `audit_log` | **0 = keep forever** | The compliance record of what the fleet was told to do. Sharing a policy with stdout would let command output's retention sweep away the record of the commands. |
| `agents`, `sessions`, `asset_context` | never pruned | Live state the console and the planner read, not history. |

Pruning is **off by default** (`[retention].enabled = false`); it is destructive, so an install opts
in after deciding how much history it needs. The results drain runs first, so the `ON DELETE CASCADE`
from deleted instructions stays small.

---

## 8. Background tasks

All of them are spawned from `main.rs` under `Cmd::Serve` and live in `session.rs` unless noted. Each
is a plain `tokio::time::interval` loop; each pass is individually error-tolerant (a failed query
logs and returns rather than killing the task).

| Task | Cadence | What it does |
| :--- | :--- | :--- |
| **Session scheduler** (`spawn_scheduler`) | **60 s** | See below. |
| **Expiry sweeper** (`spawn_expiry_sweeper`) | **30 s** | Dispatched instructions past their `leash_secs` → `status = 'expired'`, a synthetic `timed_out` result row, an `instruction.expired` audit event, and an `advance_session` so the planner sees uniform history rather than a hole. |
| **Silence + certificate sweep** (`spawn_silence`) | `[silence].check_interval_secs`, default **60 s** | Two halves, each gated by its own config. |
| **Probe fan-out** (`spawn_probe_scheduler`) | `[probe].interval_secs`; **not spawned when 0** (the default) | Fans a read-only probe (running services + restart-required list) out to all active agents via `api/web.rs::run_scheduled_probe`. A run is skipped while a previous probe ask is still open. |
| **Retention** (`spawn_retention`) | **24 h**; **not spawned unless `[retention].enabled`** | Prunes in bounded batches of 500, with a 30 s wall-clock budget per table per tick. A node with years of backlog prunes what it can and picks up the rest next tick. Writes one `retention.pruned` audit row, and only when it actually deleted something. |

### The session scheduler, step by step

`scheduler_pass` runs in three steps, and the ordering is the design:

0. **Fleet pause check.** If `[blast].paused` is set, no *new* sessions start this pass.
   Short-circuits before the count query when change concurrency is explicitly unlimited and the fleet is not paused. A failing admission check
   refuses new work rather than assuming the fleet is unpaused.
1. **Optional reassessment.** With `session_interval_secs` positive (default **0**, disabled),
   each active agent with no session or whose last completed session is older than the interval gets
   a fresh `recon` session, and the planner is advanced once immediately.
2. **Kick active sessions with no open instruction.** This is the self-healing pass: a session that
   is active but owes the fleet a command — because the planner crashed mid-turn, or the LLM was down
   and `plan_next` returned without doing anything, or a change was held by the blast gate — is
   advanced again. Without it, a single transient failure would leave a session stranded until a
   human noticed.

### Silence detection and certificate expiry

These two share one timer because both are slow, fleet-wide health questions with the same cadence,
and one timer means one place to tune the database load they impose.

- `silence_pass` flags any `active` agent whose `COALESCE(last_seen_at, created_at)` is older than
  `missed_polls × poll_interval_secs` (default 3 missed polls). Measuring against `COALESCE` folds
  the never-seen agent into the silent bucket *on purpose*: the test fleet contains an agent on a
  bridge network that can never reach the node, and an agent that enrolled and then never reported is
  exactly as dead to the operator as one that stopped. It is reported distinctly as
  `"never_seen": true`. Suspended, revoked and retired agents are excluded — flagging them would be
  noise that buries a real outage. Transitions are edge-triggered by `state::SilenceState::reconcile`;
  the in-memory set is deliberate, because silence is a transition the node must remember between
  sweeps, and after a restart re-announcing the currently-silent agents once is the right behaviour.
- `cert_sweep` warns about non-revoked certificates inside `certs.warn_within_days` (default 30).
  Since agents renew themselves well before expiry, a certificate in this window means self-renewal is
  **broken** — the failure the sweep exists to surface before the whole estate's mTLS dies at once.
  One audit row per certificate per crossing of the threshold, re-armed when the certificate is
  renewed, so a broken renewal is announced again rather than once forever. An already-expired
  certificate stays in the result (negative `days_left`) and is the loudest case.

### Locks, not tasks

Two other concurrency mechanisms are worth listing here because they behave like background
machinery: the **per-session advisory lock** that serialises `advance_session` (session-level,
`hashtext(session_id)` + a fixed class id of 17, released explicitly before the connection returns to
the pool), and the **fleet-wide change-admission lock** taken at dispatch (§6, transaction-scoped,
`pg_advisory_xact_lock`). The first prevents two planners reasoning about one host; the second makes
the concurrency cap hold across nodes.

---

## 9. Observability

Both endpoints (`crates/node/src/health.rs`) are mounted on the **loopback-only console listener**,
alongside the SPA, and both sit deliberately *outside* the `web_token` bearer check: a scraper has no
business holding the operator's token, and the loopback binding is the boundary that matters.

- **`GET /healthz`** — one `SELECT 1` round trip. `200 {"status":"ok"}` means the node can serve;
  `503 {"status":"degraded","error":…}` means it cannot reach Postgres, the one dependency that makes
  every other endpoint here useless. Kept to a single round trip so a scraper's short timeout is
  enough.
- **`GET /metrics`** — Prometheus text format (`text/plain; version=0.0.4`), assembled by hand with a
  small formatter and no metrics crate. Every number comes from an existing table; the module adds no
  state of its own, and the stated policy is that a metric needing new bookkeeping is a metric not
  worth having.

### Metric names

| Metric | Type | Source |
| :--- | :--- | :--- |
| `ainguard_agents{status="…"}` | gauge | `agents` grouped by status, one sample per schema status zero-filled |
| `ainguard_instructions{status="…"}` | gauge | `instructions` grouped by status, all nine statuses zero-filled |
| `ainguard_agent_silent` | gauge | size of `SilenceState` (the sweep's flag set) |
| `ainguard_sessions_open` | gauge | `sessions WHERE completed_at IS NULL` |
| `ainguard_cert_expiring_soon` | gauge | non-revoked certificates inside `certs.warn_within_days`, computed from the table rather than from the sweep's warned set |
| `ainguard_planner_turns_total` | counter | `sum(sessions.turn_count)` |
| `ainguard_planner_rejections_total` | counter | `sum(sessions.llm_rejections)` |
| `ainguard_results_total` | counter | `count(instruction_results)`, including node-generated expiry results |

Three details of the implementation are deliberate:

- **Zero-filling.** The label sets come from constants in the module (`AGENT_STATUSES`,
  `INSTRUCTION_STATUSES`), so a graph does not reshuffle its lines the first time an agent is
  suspended. It does mean these series sets must be kept in step with the schema by hand — see the
  note on `retired` below.
- **Counters are derived from tables, not held in memory.** They survive a node restart, which is the
  whole point of counting rejections.
- **A failed query omits the family entirely** rather than reporting zero, because a counter that
  silently drops to zero looks like a reset and would fire every `rate()`-based alert in the
  operator's stack. The failure is logged and the rest of the scrape proceeds: a monitoring endpoint
  that 500s because one table is slow is an endpoint that goes dark exactly when it is needed most.

The console SPA reads the same data over `/api/*`, and `ainguard_agent_silent` is the gauge for the
silence task, which is why a node with `[silence] enabled = false` reports `0` there — the honest
answer to "how many agents has the node flagged silent?" when nothing is doing the flagging.

---

## 10. The operator console

`crates/node/src/api/web.rs` is a loopback-only, plain-HTTP listener serving an embedded single-page
app plus a small JSON API over the same Postgres pool the CLI uses. It is deliberately **not** behind
mTLS — it is the operator surface, not the agent surface.

- **Enabled and bounded by configuration.** `listen_web` (or `AINGUARD_WEB_ADDR`) points at a loopback
  address; `serve::serve_web` **refuses to start** if it does not (`"listen_web must bind a loopback
  address … refusing to expose the operator console on the network"`). Omitting the key disables the
  console entirely.
- **Required bearer token.** When the console is enabled, every `/api/*` route requires
  `Authorization: Bearer <token>`, compared in constant time (`web.rs::token_eq` walks every byte, so
  a wrong guess's timing cannot reveal how many leading bytes were right; the length is still leaked,
  which is standard and accepted). A missing token prevents console startup.
- **Embedded, no build step, no CDN.** `rust_embed` compiles `crates/node/web/` (`index.html`,
  `style.css`, `console.css`, `app.js`, `console.js`) into the binary. The SPA is vanilla JS. `/{*path}` serves the assets
  directly; the router test in `health.rs` pins that the `/healthz` and `/metrics` routes can be
  merged beside that catch-all without axum panicking on a conflict.

### What it shows

The [operations console](operations-console.md) uses hash navigation and polls the current workspace every 15 seconds while visible unless an asset drawer is open. Software usage only queries on an explicit search or page change. The node embeds the WebP logo from the repository root alongside the SPA assets.

- **Overview** — connection counts, inventory coverage, pending decisions and recent steps.
- **Labels** — searchable groups across eight object types. Label edits compare the previous set to reject stale updates.
- **Software usage** — case-insensitive prefix lookup on one indexed field, with 100 results and one lookahead row. The next cursor binds the last ordered key to the submitted filters. Opt-in package paths are excluded from planner summaries.
- **Threat intelligence** — operator notes, optional public research and local assessment drafts. Research opens an anonymous Streamable HTTP session at `https://mcp.parallel.ai/mcp` and calls `web_search` with a validated public ID and fixed search terms, not inventory or operator text. The console renders excerpts as text and exposes HTTPS source links; the node never follows returned URLs. Only reviewed mappings participate in version comparisons. `POST /api/advisories/{id}/task-question` uses the selected loopback model to propose a question without creating work. A separate confirmed `/api/ask` request with `advisory_id` persists the source identifier. That identifier selects a fixed native inventory query for each platform and package manager, not an arbitrary model-generated shell command. The local verifier prioritizes relevant inventory lines in the prompt without altering saved output. Local inference and query-only follow-ups remain mandatory even after a restart or feed removal.
- **Mitigations** — inventory review works without a recipe. Executable verification steps come from the node’s approved catalog.
- **Schedules** — UTC schedules and target scopes.
- **Node health** and **Settings** — observed service reads, outcomes and local preferences.

- **Fleet** — status, mode, liveness (a `connected` flag derived from `last_seen_at` vs
  the advertised poll interval), current session phase, and a human-readable one-liner derived from
  the context frame (`context_statement`, e.g. "Debian 12 · kernel 6.1.0 · systemd · apt · bare
  metal").
- **Tasks** — an operator question fanned out to all or selected agents, with per-host results
  streaming in as they land.
- **Approvals** — instructions held at `awaiting_approval`, with the command, the risk, and the policy
  rule that held it. Approve and reject run through the **same** `cli::approve_instruction` /
  `cli::reject_instruction` implementations the command line uses (`web.rs::decide`), so a change
  released from the console takes exactly the path one released from the CLI takes — same transition,
  same guard, same audit event. The HTTP layer only adds the status mapping (404 for "no such
  instruction", 409 for "someone decided it first") and the replan spawn.
- **Activity** — the fleet-wide command/response log (`instructions ⋈ instruction_results`),
  filterable by agent, with output truncated to 8 KiB for the wire (the raw 64 KiB stays in the DB).
- **Fleet → Process checks** — recorded process reports.
- **Ask AInguard** — the entry point for a new task. The request is a natural-language question;
  the LLM receives each asset's reported OS, hostname, ID and context in a separate request.
  The node checks platform compatibility and policy before enqueueing. Each result gets a separate
  model verdict based on bounded evidence from that asset and task. Under the session advisory lock,
  the verdict and any policy-gated follow-up commit together. The bounded `one_shot` workflow
  remains separate from the autonomous remediation planner.

### JSON API

`GET /api/overview`, `GET /api/outcomes`, `GET /api/labels`, `PUT /api/labels/{kind}/{id}`,
`GET|POST /api/procedures`, `GET|PUT|DELETE /api/procedures/{id}`, `POST /api/procedures/{id}/run`,
`GET /api/agents`, `DELETE /api/agents/{id}` (retire; `?purge=true` to hard-delete),
`GET /api/agents/{id}/impact`, `POST /api/agents/{id}/refresh`, `GET /api/usage`,
`POST /api/advisories/{id}/review`, `PUT /api/advisories/{id}/context`, `POST /api/advisories/{id}/research`,
`GET /api/status` (fleet pause state, for the banner),
`GET /api/approvals`, `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/reject`,
`GET /api/history`, `POST /api/ask`, `POST /api/probe`, `GET /api/asks`, `GET /api/asks/{id}`.

---

## Cross-cutting notes

A few invariants are worth carrying away, because they recur in every layer:

- **The node assigns identity; the agent proves possession.** Binding keys, agent UUIDs, certificate
  fingerprints, policy hashes and modes all originate on the node. The agent's only contribution is a
  public key and a CSR.
- **The database is the single source of truth for fleet state.** Revocation, liveness, silence, the
  change cap and the metrics all read the same tables the console renders; there is no second cache
  that could disagree with them (the one exception, `SilenceState`, is explicitly documented as a
  transition record rather than a fact).
- **Every refusal is audited, and every audit is durable.** `audit_log` has no foreign keys (§7) so
  it outlives the agents it describes, and rejections, holds, silence, expiries and retirements each
  write exactly one row at the moment of transition — never one per poll.
- **Bounds are enforced at the layer that can hold them.** The policy engine bounds a command, the
  mode matrix bounds an agent, the blast controls bound the fleet, the lease bounds a hung command,
  the caps bound a session, and `deploy/ainguard-agent.slice` bounds the process tree. None of them is a
  sandbox, and the code says so where it matters.
