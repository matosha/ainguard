-- Agent-reported process uptime at last check-in, not host uptime.
ALTER TABLE agents ADD COLUMN agent_uptime_secs bigint;

-- One aggregate per UTC minute. No prompts, payloads, names or addresses.
CREATE TABLE node_traffic_minutes (
    bucket timestamptz PRIMARY KEY,
    received bigint NOT NULL CHECK (received >= 0),
    sent bigint NOT NULL CHECK (sent >= 0),
    database_bytes bigint
);
