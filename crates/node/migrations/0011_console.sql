CREATE TABLE console_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
    evidence text NOT NULL,
    stage integer NOT NULL DEFAULT 0 CHECK (stage BETWEEN 0 AND 4),
    notes text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
