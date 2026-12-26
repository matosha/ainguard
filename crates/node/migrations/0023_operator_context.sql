-- Retire the manual tracker. Never discard historical operator evidence.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM console_findings) THEN
        ALTER TABLE console_findings RENAME TO archived_operator_records;
    ELSE
        DROP TABLE console_findings;
    END IF;
END $$;

ALTER TABLE agents ADD COLUMN context_refresh uuid;
ALTER TABLE advisory_cases ADD COLUMN additional_context text NOT NULL DEFAULT '';

-- Keep labels on their owners, so purge and retention never leave orphans.
ALTER TABLE agents ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE advisory_cases ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE mitigation_plans ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE asks ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE procedures ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE instructions ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE sessions ADD COLUMN labels text[] NOT NULL DEFAULT '{}';
ALTER TABLE binding_keys ADD COLUMN labels text[] NOT NULL DEFAULT '{}';

CREATE VIEW label_directory AS
    SELECT 'asset' AS kind, id::text, hostname AS title, labels FROM agents
    UNION ALL SELECT 'advisory', c.id, s.title, c.labels FROM advisory_cases c JOIN advisory_summary s USING(id)
    UNION ALL SELECT 'plan', id::text, advisory || ' · ' || recipe, labels FROM mitigation_plans
    UNION ALL SELECT 'task', id::text, left(question,160), labels FROM asks
    UNION ALL SELECT 'schedule', id::text, name, labels FROM procedures
    UNION ALL SELECT 'step', id::text, left(purpose,160), labels FROM instructions
    UNION ALL SELECT 'session', s.id::text, a.hostname || ' · ' || s.started_at::text, s.labels
      FROM sessions s JOIN agents a ON a.id=s.agent_id
    UNION ALL SELECT 'key', id::text, label, labels FROM binding_keys;
