-- Operator "ask": one command fanned out to one or more agents, grouped so
-- the console can render the whole batch and its per-host results.

CREATE TABLE asks (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    command      text NOT NULL,
    target       text NOT NULL DEFAULT 'selected' CHECK (target IN ('all','selected')),
    created_by   text NOT NULL DEFAULT 'operator',
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','done')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz
);

-- Link each fanned-out instruction back to its ask. ON DELETE SET NULL keeps
-- an ask's history readable even if the asks row is later cleaned up.
ALTER TABLE instructions ADD COLUMN ask_id uuid REFERENCES asks(id) ON DELETE SET NULL;
CREATE INDEX instructions_ask ON instructions (ask_id);

-- One-shot ask session: created solely to run the ask's single instruction,
-- then closed instead of being handed back to the LLM planner.
ALTER TABLE sessions ADD COLUMN one_shot boolean NOT NULL DEFAULT false;