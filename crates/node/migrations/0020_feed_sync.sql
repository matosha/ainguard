-- Only names are persisted; destinations stay in the node's trusted catalog.
CREATE TABLE feed_schedules (
    name text PRIMARY KEY,
    minutes int NOT NULL CHECK (minutes=0 OR minutes BETWEEN 15 AND 10080)
);
CREATE TABLE feed_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source text NOT NULL, trigger_kind text NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    records int NOT NULL, error text
);
CREATE INDEX feed_runs_source ON feed_runs(source,id DESC);
