-- Add a table for user‑defined recurring procedures (patch, security, custom).
-- The `cron_expr` column stores a standard five‑field cron expression (minute hour day month weekday).
-- `question` holds the natural‑language prompt that will be sent to the LLM; the node will
-- translate it into per‑system commands just like a normal Ask.
CREATE TABLE procedures (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('patch', 'security', 'custom')),
    description   TEXT,
    question      TEXT NOT NULL,
    cron_expr     TEXT NOT NULL,
    enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    last_run_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Index to quickly find enabled procedures that match a cron schedule.
CREATE INDEX idx_procedures_enabled ON procedures (enabled);
