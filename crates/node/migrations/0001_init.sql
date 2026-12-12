-- AInguard node schema.
-- Enum sets are text + CHECK (validated in Rust too); avoids ALTER TYPE pain.

-- One-time keys operators create to bind a new agent to the node.
CREATE TABLE binding_keys (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash      bytea NOT NULL UNIQUE,          -- sha256 of the presented key
    mode          text  NOT NULL DEFAULT 'monitor' CHECK (mode IN ('monitor','passive','moderate','aggressive')),
    label         text  NOT NULL DEFAULT '',
    created_by    text  NOT NULL DEFAULT 'operator',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL DEFAULT now() + interval '72 hours',
    used_at       timestamptz,
    used_by_agent uuid
);

-- Enrolled assets. Identity = client-cert fingerprint; CN is the agent UUID.
CREATE TABLE agents (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname         text NOT NULL DEFAULT '',
    agent_version    text NOT NULL DEFAULT '',
    boot_id          text NOT NULL DEFAULT '',
    cert_fingerprint bytea NOT NULL UNIQUE,       -- sha256 of the leaf cert DER
    cert_not_after   timestamptz NOT NULL,
    mode             text NOT NULL DEFAULT 'monitor' CHECK (mode IN ('monitor','passive','moderate','aggressive')),
    status           text NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active','suspended','revoked')),
    last_seen_at     timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- The LLM-built context frame: the durable structured profile of the asset.
CREATE TABLE asset_context (
    agent_id   uuid PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    frame      jsonb NOT NULL DEFAULT '{}'::jsonb,
    version    integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- One patching session per agent at a time (partial unique index below).
CREATE TABLE sessions (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id        uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    phase           text NOT NULL DEFAULT 'recon'
                    CHECK (phase IN ('recon','assess','remediate','verify','secure','stalled')),
    summary         text NOT NULL DEFAULT '',
    turn_count      integer NOT NULL DEFAULT 0,
    llm_rejections  integer NOT NULL DEFAULT 0,
    stall_reason    text,
    context_version integer NOT NULL DEFAULT 0,  -- frame version the session started from
    force_recon     boolean NOT NULL DEFAULT false,
    initiated_by    text NOT NULL DEFAULT 'scheduler',
    started_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz,
    notified_at     timestamptz
);

CREATE UNIQUE INDEX one_active_session_per_agent
    ON sessions (agent_id) WHERE completed_at IS NULL;

CREATE INDEX sessions_agent_started ON sessions (agent_id, started_at DESC);

-- A single LLM-planned shell command. At most one dispatched per session.
CREATE TABLE instructions (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id      uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    agent_id        uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    seq             integer NOT NULL,
    phase           text NOT NULL
                    CHECK (phase IN ('recon','assess','remediate','verify','secure','stalled')),
    command         text NOT NULL,
    purpose         text NOT NULL DEFAULT '',
    llm_risk        text NOT NULL DEFAULT 'unknown',
    effective_risk  text NOT NULL DEFAULT 'unknown',
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','awaiting_approval','approved','dispatched',
                                      'completed','failed','rejected','expired','superseded')),
    idempotency_key uuid NOT NULL DEFAULT gen_random_uuid(),
    timeout_secs    integer NOT NULL DEFAULT 300,
    leash_secs      integer NOT NULL DEFAULT 900,  -- set at dispatch: expiry window
    expect_reboot   boolean NOT NULL DEFAULT false,
    policy_rule     text,
    decided_by      text,
    decided_at      timestamptz,
    decision_note   text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    dispatched_at   timestamptz,
    completed_at    timestamptz,
    UNIQUE (session_id, seq)
);

CREATE INDEX instructions_dispatch ON instructions (agent_id, status);
CREATE INDEX instructions_session ON instructions (session_id, seq);

-- One result per instruction (PK on instruction_id = idempotent submission).
CREATE TABLE instruction_results (
    instruction_id   uuid PRIMARY KEY REFERENCES instructions(id) ON DELETE CASCADE,
    exit_code        integer,
    timed_out        boolean NOT NULL DEFAULT false,
    stdout           text NOT NULL DEFAULT '',
    stderr           text NOT NULL DEFAULT '',
    truncated        boolean NOT NULL DEFAULT false,
    reboot_initiated boolean NOT NULL DEFAULT false,
    policy_rejected  text,
    duration_ms      bigint NOT NULL DEFAULT 0,
    agent_boot_id    text NOT NULL DEFAULT '',
    received_at      timestamptz NOT NULL DEFAULT now()
);

-- State changes only (checkins are too chatty to log).
CREATE TABLE audit_log (
    id             bigserial PRIMARY KEY,
    ts             timestamptz NOT NULL DEFAULT now(),
    actor          text NOT NULL,               -- node|operator|policy|llm|agent:<uuid>
    agent_id       uuid,
    session_id     uuid,
    instruction_id uuid,
    event          text NOT NULL,
    detail         jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_agent_ts ON audit_log (agent_id, ts DESC);
CREATE INDEX audit_session_ts ON audit_log (session_id, ts DESC);
