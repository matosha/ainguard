-- NULL is an explicit fleet scope. A stale selection must never become fleet-wide.
ALTER TABLE procedures
    ADD COLUMN agent_ids uuid[] CHECK (cardinality(agent_ids) > 0),
    ADD COLUMN update_check boolean NOT NULL DEFAULT false;
ALTER TABLE asks ADD COLUMN update_check boolean NOT NULL DEFAULT false;

INSERT INTO procedures (name, kind, description, question, cron_expr, update_check)
VALUES ('Hourly update review', 'patch', 'Report only. No installations or restarts.',
        'Check for pending OS security updates and application updates, including running applications. Report available versions without installing anything.',
        '0 * * * *', true);
