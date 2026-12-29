# AInguard threat model

This document describes what AInguard defends against, what it does not, and why.
It is written for the person who has to decide whether to run it.

AInguard is not a security boundary in the usual sense. It is a system that grants
a probabilistic model root on every host it manages. The honest question is not
"is it secure" but "what stops the worst outcome, and what would let it happen
anyway". Most of this document is the second half of that question.

Two pieces of the repository carry the same argument as this document and are
worth reading alongside it: the comment block in
[`deploy/ainguard-agent.service`](../deploy/ainguard-agent.service) and the module
documentation in [`crates/common/src/policy.rs`](../crates/common/src/policy.rs).
Where this document and those files disagree, they are right and this document
is stale.

---

## 1. What AInguard is, in threat-model terms

AInguard is a fleet-wide command-and-control system for root shell.

An **agent** runs as root on every managed host, restarts itself on failure
(`Restart=always`), and executes whatever command the **node** hands it in the
next check-in. A **node** decides what those commands are, partly by asking an
**LLM planner** and partly because an operator typed something. There is no
interactive session, no per-command human in the loop in the general case, and
no second opinion between "the model produced this string" and `sh -c` on a
production host.

That is the whole asset, stated plainly:

> **The asset is unauthenticated root command execution on every enrolled host,
> and the thing driving it is a language model whose failure mode is confident
> nonsense.**

The security objective follows from it. AInguard aims to ensure that:

1. **No command runs as root that was not classified and admitted by the node's
   policy engine, and re-classified and admitted again by the agent's own copy
   of it.** Two independent evaluations, on two different hosts, with the second
   one authoritative.
2. **No host enrols that an operator did not hand a credential to.** Enrollment
   requires a single-use binding key, and the resulting certificate is bound to
   a database row.
3. **Every command that runs, and every command that was refused, is
   attributable after the fact** — which actor proposed it, which rule stopped
   it, and what the host said when it ran.
4. **The blast radius of any single mistake is bounded** — by mode, by approval
   tiers, by turn caps, by fleet-wide change admission, and by the process-tree
   and cgroup limits in `deploy/ainguard-agent.slice`.

Everything below is about how far these hold, and where they stop.

### The one-paragraph version of the honest position

AInguard's policy engine is triage, not a sandbox: it recognises dangerous
*strings*, and shell is a language in which the same operation can be spelled
unboundedly many ways. So the denylist will be evaded by anything that is
trying. The controls that actually hold are structural — the mode matrix, the
approval tiers, the blast-radius cap, the two-sided evaluation, and the fact
that a compromised component has to be compromised *specifically* to escape
them. The design bet is that an errant LLM is the far more likely failure than
a determined adversary, and that the system should be honest about which of the
two it is built to stop.

---

## 2. Trust boundaries and data flow

```
   operator                 node host                        managed host
   ────────                 ─────────                        ────────────
   CLI (cargo run,      ┌──────────────────────┐
   direct Postgres) ───►│  operator CLI        │
                        │  approvals, agents,  │
                        │  instructions, keys  │
                        └──────────┬───────────┘
                                   │
   browser (loopback)  ┌───────────▼──────────┐
   ───────────────────►│  web console :8445   │   ← loopback only, plain HTTP,
                        │  /api/ask, /agents…  │     required bearer token
                        └──────────┬───────────┘
                                   │
                        ┌──────────▼───────────┐
                        │  sessions/planner    │
                        └───┬──────────────┬───┘
        ┌───────────────────┘              └────────────────┐
        │ (B) plain HTTP, no auth          (C) node gate    │
        │     unless configured            evaluate()       │
┌───────▼────────┐                                          │
│ LLM planner    │  ← llama.cpp /v1/chat/completions        │
│ (llama | claude│    or `claude -p` subprocess             │
│  subprocess)   │                                          │
└───────┬────────┘                                          │
        │ (C) JSON contract: one command, one line          │
        └───────────────────────────────────────────────────┘
                                   │
                    ┌──────────────▼───────────────┐
                    │ instructions table (pending) │
                    └──────────────┬───────────────┘
                                   │ (D) mTLS :8443, client cert REQUIRED
                    ┌──────────────▼───────────────┐
                    │  agent check-in loop         │
                    │  (E) agent-side evaluate()   │
                    │      then executor           │
                    └──────────────┬───────────────┘
                                   │ (F) sh -c, as root
                              ┌────▼─────┐
                              │ root shell│
                              └──────────┘

   (A) enrollment: agent → node :8444, server-TLS only, binding key + CA pin
```

### Hop by hop

**(A) Enrollment — agent to node, port 8444.** The only hop with no client
authentication, because the client has no identity yet: the *binding key is the
credential* (`crates/node/src/api/enroll.rs`). The key is generated by
`ainguard-node key create`, stored only as a SHA-256 hash, is single-use, and
expires 72 hours after creation. Consumption is a single atomic
`UPDATE … WHERE used_at IS NULL AND expires_at > now() RETURNING id`. The agent
supplies a CSR; the node overrides the CSR's CN with a node-assigned UUID, so
the agent cannot choose its own identity. The agent verifies the node by
comparing the returned CA certificate against the `--ca-pin sha256:<hex>` the
operator passed on the command line, and aborts before writing anything if it
does not match. This listener is server-TLS with no client auth and is meant to
be firewalled outside provisioning windows — `serve.rs` logs exactly that.

**(B) Node to LLM planner.** This is the weakest hop and the one most easily
overlooked, because it does not look like a trust boundary. A `llama` backend
POSTs to `{base_url}/v1/chat/completions`, and the default `base_url` is
`http://127.0.0.1:8080` — **plain HTTP, no authentication**. The optional
`api_key` becomes a bearer header. If that endpoint is remote and the base URL
is `http://`, or if TLS termination in front of it is not pinned, then whoever
answers that endpoint writes the commands that will run as root. There is no
signature on the model's response and no pinning of the endpoint's certificate
the way agents pin the node's CA. The `claude` backend runs `claude -p` as a
subprocess, authenticated by the CLI's own credentials.

**(C) Node policy gate.** Every planner-proposed command passes
`PolicyEngine::evaluate` before an `instructions` row exists in a dispatchable
state. `Deny` inserts a `rejected` row and feeds the reason back as a correction;
`RequiresApproval` inserts `awaiting_approval`; `Allow` inserts `pending`. Change
work additionally passes the fleet-wide blast-radius admission
(`crates/node/src/blast.rs`), which **fails closed on a database error**.

**(D) Node to agent, port 8443.** mTLS. The node's custom accept loop
(`crates/node/src/serve.rs`) requires a client certificate and verifies it
against the node CA. The agent's identity is `sha256` of its leaf certificate
DER, looked up in `agents.cert_fingerprint`; if the row's status is not
`active`, the request is refused (`NotActive`). The database lookup *is* the
revocation mechanism — there is no CRL or OCSP, and there does not need to be,
because identity is re-derived from the certificate on every check-in. Bodies
are capped at 1 MiB. The protocol version is gated before the agent's liveness
is updated.

**(E) Agent-side re-evaluation.** The agent runs `evaluate` again, with its own
compiled-in copy of the ruleset and its own view of the agent's mode. A `Deny`
is reported back as `policy_rejected`; a `RequiresApproval` is refused outright
with the comment "Approval-gated commands must not arrive at the agent … Refuse
anyway — defense in depth against a confused or malicious node."

**(F) Root shell.** `sh -c` in a new process group (`setpgid(0,0)`), SIGKILLed
as a group on timeout, 256 KiB captured per stream, 2 s drain grace.

### Where the boundaries actually are

Four things cross a trust boundary in the "we do not control this" sense:

- **The LLM's output.** Untrusted text, structurally constrained but not
  verified for intent. Crosses at (C).
- **The managed host's command output.** Untrusted text that is stored, and
  then re-entered into the planner prompt on the next turn. Crosses at (E)→(C).
- **The node's instructions.** Trusted by the agent only because the node is
  the trust root; the agent's policy re-evaluation exists precisely because the
  agent does not fully believe it. Crosses at (D).
- **The operator's input.** Treated as trusted. This is a deliberate choice and
  is examined in §3.

The console (port 8445) sits outside the mTLS API entirely and is plain HTTP.
`serve::serve_web` refuses to start if `listen_web` is not a loopback address,
with the log line "refusing to expose the operator console on the network". Its
security therefore rests on host-level access control to the node, plus
a required operator token. `/healthz` and `/metrics` are merged in outside the bearer
check deliberately.

---

## 3. Threats and the controls against each

### 3.1 A compromised or hallucinating LLM

This is the threat the system is actually built for.

An LLM failure here is not "the model says something rude". It is: the model
proposes `rm -rf /`, or a command that reinstalls a package at the wrong
version on 400 hosts, or a command that quietly reads `/etc/shadow` and posts
it somewhere. The controls:

- **A strict output contract.** `parse_llm_response` accepts one command per
  turn, refuses a multi-line `next_command`, enforces `done`/empty-command
  consistency, and extracts the JSON object with a balanced-brace scanner so
  prose around the object does not smuggle a second command through. The model
  cannot emit a script; it can emit one line.
- **A denylist that runs in all modes.** Filesystem destruction (`rm -rf /`,
  `mkfs`, `dd` to a block device), fork bombs, pipe-to-shell (`curl … | sh`),
  direct `poweroff`, account and credential access (`/etc/shadow`, private
  keys, `sudoers`). See `config/policy.toml`.
- **Risk classification and the mode matrix.** Every command is classified
  `read_only`, `pkg_query`, `install`, `restart`, `reboot`, or `unknown`. The
  mode matrix in `Mode::auto_allows` is a security invariant written in code,
  not configuration: recon, package queries and installs auto-allow in every
  mode; restarts auto-allow from `moderate`; reboots only in `aggressive`; and
  **`unknown` never auto-allows in any mode** — it becomes `RequiresApproval`
  everywhere.
- **Sanity heuristics.** An install must be non-interactive (`-y` or
  `DEBIAN_FRONTEND=noninteractive`) or it is refused; a reboot is refused
  outright on a host the frame says is a container.
- **One command per turn, with turn and rejection caps.** `max_turns` 60,
  `max_rejections` 3; exceeding either stalls the session for an operator.
- **Node-enforced done rules.** The model cannot declare victory from a phase
  it has not earned: `done=true` is only accepted from `verify`/`secure`, and
  only after at least one verify-phase command has completed with exit 0.
- **The context frame is validated, not trusted.** The frame is an input to the
  prompt, the policy `EvalContext` and the ask-path grouping, so a frame that
  contradicts itself is refused and not stored at all, and the model gets a
  correction instead.
- **The Claude backend runs as a tool-free oracle.** `--system-prompt` fully
  replaces Claude Code's default agent prompt; every execution, read and
  mutation tool is passed to `--disallowed-tools`; `--dangerously-skip-permissions`
  is never used; `--max-turns 2`; the child runs in an empty scratch directory
  with no `--add-dir`; only the JSON envelope's `result` field is read.

**What this stops:** the model cannot destroy a filesystem, cannot reboot a
fleet in `passive` or `moderate`, cannot install anything non-interactively
without an operator, cannot run a command it cannot spell as one line, and
cannot declare a job done without evidence. **What it does not stop:** anything
the model can express that the regexes do not recognise. See §4 and §5.

### 3.2 A malicious or mistaken operator

The operator is treated as trusted, and this is a deliberate design position
rather than an oversight — the CLI connects directly to Postgres, and an
operator who can run it can already do anything the node can. What the system
does provide:

- **Every operator action is audited** with `actor = 'operator'`, including the
  `via` field distinguishing `cli` from `web_ask`/`web_probe`/`web_approve`.
  Rejections are written in the same transaction as the status change, on the
  reasoning that "a rejection that leaves no record is worse than one that
  failed outright".
- **Approvals are a state transition, not a flag.** `approve`/`reject` are
  conditional `UPDATE … WHERE status = 'awaiting_approval'`; a second attempt
  on the same instruction changes zero rows and is reported as such.
- **The blast-radius cap binds the operator too.** `[blast].max_concurrent_change`
  and `[blast].paused` are checked at dispatch, not only at plan time,
  precisely so an instruction enqueued by hand — before the cap was lowered, or
  by an ask — is still subject to it.
- **The console is loopback-only** and refuses to bind otherwise.

**What this stops:** an operator cannot quietly approve a reboot without an
audit row naming them, and cannot bypass the fleet-wide change cap by
enqueueing directly. **What it does not stop:** the operator *is* the trust
root's human interface. There is no per-operator identity, no RBAC and no
second-person rule for approving a reboot: the approval gate is a checkpoint,
not a quorum. The shared console token does not identify an individual operator.

### 3.3 A compromised agent host

Assume an attacker has root on a managed host. They already have what the agent
would give them, so the interesting question is not what they can do *there* —
it is what the node believes afterwards. The controls:

- **The agent's certificate is the only identity.** A stolen certificate is
  useless once the `agents` row says `suspended` or `revoked`, because the
  lookup happens on every check-in. That is a fast, database-only kill switch.
- **The agent's own policy is authoritative for the agent's own execution.** A
  compromised host cannot be *made* by the node to run a denied command: the
  agent re-evaluates locally and refuses, and this is precisely why that code
  path exists.
- **Idempotency.** Each instruction carries an `idempotency_key`, and the agent
  caches the last `MAX_STORED_RESULTS` (4) key/result pairs in `state.json`
  (mode 0600, atomic write). A redelivered instruction is answered from the
  cache rather than re-executed, so a lost result POST cannot turn one `apt-get
  upgrade` into two.
- **Result submission is ownership-checked and idempotent.** The node refuses a
  result whose `instruction_id` is not owned by the authenticated agent
  (`403 wrong_agent`), refuses a mismatched idempotency key
  (`409 idempotency_mismatch`), and the primary key on `instruction_id` makes
  resubmission a no-op.

**What this stops:** a host cannot escalate to its neighbours through the node;
it cannot replay instructions; it cannot forge another host's result. **What it
does not stop:** a compromised host can lie — fabricate output, withhold
output, report exit 0 for a command it never ran, or run something other than
what it reported. There is no attestation, no signed result, and no way for the
node to tell. A compromised host can also edit its own `state.json` to clear
its idempotency cache, and can read whatever the agent can read, including any
credential that appears in a command's output.

### 3.4 A network attacker

- **On the agent channel (8443):** defeated by mTLS. The node requires a client
  certificate verified against the node CA, and the agent pins the node's CA as
  its only root (`tls_certs_only`), with a minimum of TLS 1.2.
  An attacker without a private key cannot impersonate either side. A
  *stolen agent key* is a different matter — see §3.3.
- **On the enrollment channel (8444):** the channel is *not* authenticated
  before the binding key is presented, because it cannot be. What protects the
  key is that it is single-use, expiring, hashed at rest, rate-limited (10
  failures per IP per 10 minutes, in memory), and worthless once consumed. What
  protects the *agent* is the CA pin compared against the certificate the node
  returns. Note both sides of this: the agent's post-hoc chain validation
  (`verify_recorded_chain`) only **logs a warning** — the code says so — so a
  man-in-the-middle at enrollment is caught only by the pin, which must come to
  the operator out of band. If it does not, the enrollment is compromised and
  the warning is the only trace.
- **On the console (8445):** not defended at the network layer at all, by
  design. It is loopback-only; the reliance is on the node host's own network
  configuration plus the required `web_token`. `token_eq` is a constant-time
  byte comparison, so the token cannot be recovered by timing; a length
  difference does leak, and the comment in `web.rs` argues that is acceptable.
- **On the LLM hop:** see §3.1(B) above and §5. This is the one place where a
  network attacker wins.

### 3.5 A stolen CA key

The CA private key (`/var/lib/ainguard-node/ca/ca.key`, mode 0600) is the root of
trust for the whole fleet. AInguard is explicit about what its loss means;
`RUNBOOK.md §1` and `crates/node/src/ca.rs` both treat this as unrecoverable
without re-enrollment.

What a stolen CA key gets an attacker:

- **It can mint its own agent certificate — but that alone is not enough to
  impersonate an enrolled agent.** Agent identity is the certificate
  fingerprint recorded in the database, and the node looks that fingerprint up
  on every check-in. A freshly minted certificate has a fingerprint with no
  row, and is refused. This is a real and non-obvious mitigation, and it is
  worth stating plainly because it is the reason CA compromise is survivable at
  all for the *agent* direction.
- **It can impersonate the node to every agent.** This is the serious one.
  Agents pin the *CA*, not the node's specific server certificate, so any
  certificate signed by that CA and valid for the node's hostname is accepted.
  An attacker holding the CA key can stand up a rogue node, answer check-ins,
  and hand every enrolled agent arbitrary commands — subject to each agent's
  own policy re-evaluation, and to nothing else.

The compensating controls are procedural, not technical: the key is 0600, the
node unit is hardened (`ProtectSystem=strict`, `NoNewPrivileges=true`,
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`), the backup archive is
GPG-encrypted and self-verifying, and the runbook's rotation procedure exists.
A key that is exposed but not yet known to be exposed is not detectable — there
is no transparency log and no way for an agent to notice that it is talking to
a rogue node.

---

## 4. The policy engine's honest limits

The repository says this about itself, in two places, in almost identical
words:

> This is triage, not a sandbox: shell regexes are evadable. It exists to stop
> an errant LLM from doing obviously catastrophic things, not to make arbitrary
> shell safe.

(`crates/common/src/policy.rs` and `config/policy.toml`, header.)

That is not boilerplate. It is the accurate description. The denylist matches
regular expressions against command text. Shell is a language in which
`rm -rf /` can be spelled `rm -rf "$x"` with `x=/`, `R=rf; rm -$R /`,
`$(printf 'rm -rf /')`, `echo cm0gLXJmIC8= | base64 -d | sh`, or through any
number of quoting, whitespace, variable-expansion and encoding tricks. The
denylist recognises a handful of *spellings* of the dangerous operations, which
is useful against a model that is not trying and close to useless against one
that is — or against a human who is. The `Unknown` classification behaves the
same way from the other side: a command the classifier cannot place is held for
approval in every mode, which is right, but it means the classifier's coverage
is the ceiling of the automatic path's safety.

### The dual evaluation, and why it matters anyway

Every command is evaluated twice: once on the node before it is enqueued, and
once on the agent before it is executed. The node's copy comes from
`DEFAULT_POLICY_TOML`, compiled into both binaries via `include_str!`, so by
default both sides evaluate identical rules; the node advertises its
`policy_hash` and the agent warns when the hashes differ.

The redundancy is not ceremony, and it is not there because two weak checks are
stronger than one. It is there because **the two evaluations can differ in
input, in ruleset, and in who is asking**:

- **Different mode.** The agent's mode can be changed after an instruction was
  enqueued; the agent evaluates against the mode it knows at execution time.
- **Different ruleset.** The node accepts a `policy_path` override pointing at
  an arbitrary TOML file; the agent does not read the node's ruleset from the
  wire. A node that has been reconfigured — or compromised — to be more
  permissive finds an agent that still applies its own compiled-in rules.
- **Different trust.** The node is the trust root and can send anything. The
  agent's re-evaluation is the only thing that makes "the node told me to" an
  insufficient answer, and the code says exactly that in the comment on the
  `RequiresApproval` arm: refusing approval-gated commands at the agent is
  "defense in depth against a confused or malicious node".
- **Different failure mode.** The node's gate fails closed on a database error
  during blast-radius admission; the agent's gate is a pure function with no
  I/O to fail.

So the correct way to read the layering is: **the agent's gate is the one that
counts, and the node's gate is the one that keeps bad commands off the wire in
the first place.** Both are string matching. Neither is a sandbox. Together they
raise the cost of an escape from "one regex fails" to "two independent regexes
must fail the same way", which is a genuine increase, and also a bounded one.

One asymmetry worth noting, because it is easy to miss: the operator CLI's
`instructions enqueue` path does **not** run the node-side gate at all. It
inserts a `pending` instruction directly via `session::enqueue_instruction`,
with `llm_risk`/`effective_risk` both `'unknown'`. The console's `/api/ask`
path does gate (`ask_translate::gate_command`), and the planner path gates. So
a command enqueued by hand reaches the agent with its *agent-side* evaluation
as the only policy check it ever receives. That is defensible — the operator is
the trusted principal — but it means "every command passes two policy
evaluations" is not quite true, and it is the kind of gap a threat model exists
to name.

---

## 5. Explicitly out of scope / not defended

This is the section that decides whether the rest of the document is worth
anything. Each item below is a real property of the code as written, not a
hypothetical.

**1. Shell-regex evasion, full stop.** Covered in §4. The denylist is bypassable
by construction. If your threat model includes a motivated human authoring the
command string, or a model that has been prompted into one, AInguard's policy
engine does not stop you. It does not claim to.

**2. A compromised node.** The node is the trust root. It holds the CA private
key, it decides what is dispatched, it writes the audit log, and it owns the
database. A compromised node can: send any command to any agent (subject only
to the agents' own policy re-evaluation); create itself an agent row and a
matching certificate; mark a hostile agent `active`; rewrite or delete
instruction and audit rows directly in Postgres; mark instructions
`awaiting_approval` as approved in the database without an operator; and point
`policy_path` at a permissive ruleset that the agents' own compiled-in ruleset
may or may not catch. **Nothing in AInguard detects a compromised node.** There is
no second node, no quorum, no signing of instructions, and no append-only
audit. If the node is lost, the fleet is lost, and the only thing left is each
agent's own triage.

**3. Prompt injection via command output reaching the planner.** This is a real
channel, not a theoretical one. `crates/node/src/planner/prompt.rs` renders the
previous turns into the next prompt, including command output: up to 8192
characters of stdout and 1024 of stderr for the latest turn, 1024/512 for older
turns (`push_capped`). That text came from a managed host, was truncated but
never sanitised, and is not wrapped in any delimitation that would let the model
distinguish it from instructions. A compromised or merely unusual host can print
text that reads as a system instruction, a new policy, or a plausible reason to
run a specific command on the next turn. Defence against this is the policy
engine — the same evadable triage described above. The node stores the output it
re-prompted with (`instruction_results`, capped at 64 KiB), so the injection is
at least auditable after the fact.

**4. A compromised agent host is not detected, and cannot be — and the agent
binary is the thing trusted to enforce its own policy.** A host that ignores its
local policy, runs something other than what it reports, or reports success for
a command it never ran is indistinguishable from an honest one. There is no
attestation, no signed result, and no independent measurement.

**5. The node-to-LLM hop is unauthenticated by default.** `base_url` defaults to
`http://127.0.0.1:8080`; there is no TLS pinning, no signature on the response,
and `api_key` is optional and unverified. If that endpoint is remote and over
plain HTTP, or is fronted by a TLS terminator that is not pinned, an attacker on
that path writes the commands. The `claude` backend inherits whatever trust
model the local `claude` CLI's credentials have. This is the weakest link in the
chain that ends at a root shell, and it is worth weighing against the fact that
the agent-side policy still evaluates whatever comes out.

**6. The required console bearer token is shared; there is no individual operator identity.**
The
audit log records the actor as the literal string `operator` for every
console action, with no way to distinguish two people or a person from a cron
job. There is no RBAC, no second-person approval, and no rate limit on
fleet-wide asks.

**7. Enrollment's chain validation does not fail the enrollment.** The agent
verifies the node's CA against the operator-supplied pin, but the post-hoc
WebPKI re-check of the recorded chain only logs a warning, by explicit design.
If an operator enrolls in an uncontrolled network window and the pin check
somehow passes — a leaked pin, an operator who skips reading it, or a pin
supplied over the same channel — the enrollment succeeds and the only artefact
is a log line.

**8. The node parses untrusted text with the local shell.** `ask_translate::shell_syntax_ok`
runs `sh -n -c <command>` on the *node host* against text the LLM produced. This
is a syntax check, not execution — but it does hand attacker-influenced text to
a shell parser on the trust root, and if the check errors, the fallback is to
allow the command through rather than to refuse it. It is a small surface. It is
not zero, and it should not be described as a validator.

**9. Operator configuration files are unsigned.** `policy_path` and
`prompts_dir` in `node.toml` are read from disk with no integrity check. Whoever
can write to those paths changes what commands the planner produces and what the
node's gate allows, without touching the binary or the CA. The same is true of
`config/policy.toml` when it is used as an override, and of the `claude`
executable resolved from `claude_bin`.

**10. Command output is retained, and may contain secrets.** The agent captures
up to 256 KiB per stream; the node stores up to 64 KiB per result; the console
renders a further slice. A command that prints a credential, a token or a
config file's contents leaves it in `instruction_results` and in the audit
trail. Retention pruning is configurable and `audit_days = 0` (the default)
means *keep forever*. A command can also read secrets — the denylist blocks
`/etc/shadow`, private keys and `sudoers`, which is to say it blocks the
spellings of that idea it knows, not the idea.

**11. Policy-hash skew is warned about, never enforced.** When the node's
`policy_hash` differs from the agent's stored one, the agent logs "policy ruleset
skew between node and agent" — once — and continues running its own compiled-in
ruleset. This is the correct default for availability (the agent must not stop
working because an operator edited the node's policy), but it means a
divergence is invisible in the steady state and has no effect on behaviour.

**12. Revocation has no propagation path other than the database.** Suspending
an agent works instantly and correctly, because every check-in re-derives
identity from the certificate. But if the *agent* is offline, or the database is
unreachable, revocation is not enforced anywhere else; and a CA that is
compromised cannot be revoked at all without re-enrolling the fleet
(`RUNBOOK.md §1`).

**Not in scope at all:** anything about the managed hosts that is not the agent
— an attacker who already has root elsewhere on the box, other services, other
credentials. The node's own operating system hardening beyond the unit file.
The Postgres server's own security. The integrity of the LLM weights and of
whatever endpoint serves them. Supply-chain integrity of the Rust build.

---

### Shared operator data and browser state

Labels and advisory notes are plain text in PostgreSQL. All console operators share them. Do not enter secrets. External research is opt-in per request; the node sends a validated public advisory ID, not asset information or notes. Treat returned excerpts and imported feed text as untrusted evidence. Neither authorizes a command. Browser-local selections are not authorization boundaries.

**Convert Entry to Task** uses the saved advisory and a loopback model to draft a question. Review the text and target list before confirming. The initial command comes from a fixed inventory list, not the advisory or the model. Follow-ups still require a recognized query and must pass policy. The model's interpretation is not proof of vulnerability or protection; compare it with the original vendor notice and host evidence.

## 6. Operator responsibilities

AInguard delegates a specific, non-empty set of things to whoever runs it. These
are not "best practices"; each one is load-bearing for a control described
above.

**CA key custody.** `ca.key` is the root of trust. It must be mode 0600, owned
by the user the node runs as, on a host that is itself trusted, and it must not
be readable by the console's users or by anything else on the box. If it is
exposed, the fleet must be re-keyed: revoke every agent, destroy the CA, `ca
init` a new one, issue new binding keys, re-enroll. The runbook's rotation
procedure is in `RUNBOOK.md §1`; `ca init` refuses to overwrite an existing CA,
so a rotation is deliberate rather than accidental.

**Backup and the restore drill.** The CA and the database are useless apart — a
CA backup with no database restores a node that can issue certificates to
nobody. `deploy/backup.sh` takes both, encrypts the CA with GPG, and *verifies
what it wrote before reporting success*, deleting the archive and exiting
non-zero if verification fails. Two things are the operator's and cannot be
automated: the passphrase must live somewhere other than the node, and **the
restore drill must actually be run** — quarterly, and after any change to the
backup script, the schema or the CA layout. A backup that has never been
restored is an assumption. `RUNBOOK.md §1` has the full drill, including what
"pass" and "fail" look like, and it runs against a throwaway database and
directory rather than the live node.

**Mode selection, per host.** The mode is chosen when the binding key is created
and is the single most consequential security decision an operator makes. The
matrix is in §3.1 and in `README.md`. The honest reading: `passive` is the only
mode in which a model that goes wrong cannot restart or reboot anything without
a human; `moderate` is the usual default and gives up restart protection;
`aggressive` removes the human from reboot decisions on that host entirely and
should be reserved for hosts where a reboot is genuinely free. Mode is per
agent, and mixing modes across a fleet is the normal and correct thing to do.

**Watching the audit log.** The system's accountability rests on the audit
table, and nothing else reads it for you. The rows worth alerting on, and which
a small tail or a scheduled query can surface: `instruction.policy_rejected`
(the model is trying things the gate refuses, repeatedly, on one host),
`policy.deny_agent_side` (the agent refused something the node allowed — a
policy-skew or a compromised node), `instruction.failed`,
`agent.silent`/`agent.recovered`, `session.stalled`,
`enroll.failure`/`enroll.protocol_rejected` (someone is probing the enrollment
port), `instruction.held` (the blast-radius cap is throttling a roll), and
`agent.purged`. `audit_days = 0` keeps everything forever by default; if you
turn pruning on, size it against how far back you would need to investigate.
The console's History view is a convenience over the same data, not a substitute
for it.

**The rest.** Firewall the enrollment port outside provisioning windows; set
`web_token` whenever the console is enabled; keep the node's
LLM endpoint on a channel you actually control, and prefer a local one; suspend
rather than delete an agent when something looks wrong, because retirement is
designed not to destroy the forensic record and hard deletion (`?purge=true`) is
audited and permanent.

---

## 7. Reporting a vulnerability

Please do not open a public issue for a security problem. The reporting
process and disclosure expectations are in
[`SECURITY.md`](../SECURITY.md) at the repository root.

---

## Appendix: what would change this document

These are the assumptions that, if they stop holding, invalidate sections above
rather than merely weakening them. Stated so a future reader can tell whether
the document is still current.

- **The agent's policy evaluation is the last line, and it is in the agent's
  binary.** If the agent is ever built with a ruleset supplied by the node, §4's
  argument collapses and the node becomes a single point of failure in the
  strongest sense.
- **The mode matrix is in code, not configuration.** If `auto_allows` becomes
  configurable from `node.toml` or the database, §3.1's "security invariant"
  claim becomes false.
- **Agent identity is the certificate fingerprint in the database.** If identity
  ever moves to a field the agent asserts about itself, §3.5's mitigation
  against a stolen CA key disappears.
- **The console binds loopback and refuses otherwise.** If that check is
  relaxed, or if the token stops being compared in constant time, §3.4 changes
  completely.
