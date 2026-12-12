-- Persist the agent's last-seen IP (text, not inet, to avoid a sqlx type
-- feature) and give asks a kind so the console can filter operator questions
-- from periodic probes.

ALTER TABLE agents ADD COLUMN last_ip text;

ALTER TABLE asks ADD COLUMN kind text NOT NULL DEFAULT 'ask' CHECK (kind IN ('ask','probe'));
CREATE INDEX asks_kind_created ON asks (kind, created_at DESC);