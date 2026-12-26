-- Keep large inventory JSON and model context off the fleet read path.
CREATE INDEX fleet_host_cursor ON agents (lower(hostname) COLLATE "C", id);
CREATE INDEX fleet_ip ON agents (last_ip);
CREATE INDEX fleet_approval_queue ON instructions (created_at,id) WHERE status='awaiting_approval';
CREATE INDEX fleet_latest_summaries ON sessions(started_at DESC,id) WHERE summary<>'';
CREATE TABLE fleet_inventory (
    agent_id uuid PRIMARY KEY REFERENCES agents ON DELETE CASCADE,
    collected_at timestamptz, partial boolean, distribution text, release text
);
INSERT INTO fleet_inventory
SELECT id,(software_inventory->>'collected_at')::timestamptz,(software_inventory->>'partial')::boolean,
       software_inventory#>>'{distribution,id}',software_inventory#>>'{distribution,release}'
FROM agents WHERE software_inventory IS NOT NULL;
CREATE FUNCTION refresh_fleet_inventory() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.software_inventory IS NULL THEN
        DELETE FROM fleet_inventory WHERE agent_id=NEW.id;
    ELSE
        INSERT INTO fleet_inventory VALUES(NEW.id,(NEW.software_inventory->>'collected_at')::timestamptz,
            (NEW.software_inventory->>'partial')::boolean,NEW.software_inventory#>>'{distribution,id}',NEW.software_inventory#>>'{distribution,release}')
        ON CONFLICT(agent_id) DO UPDATE SET collected_at=excluded.collected_at,partial=excluded.partial,
            distribution=excluded.distribution,release=excluded.release;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER fleet_inventory_update AFTER UPDATE OF software_inventory ON agents
FOR EACH ROW WHEN (OLD.software_inventory IS DISTINCT FROM NEW.software_inventory) EXECUTE FUNCTION refresh_fleet_inventory();
CREATE TRIGGER fleet_inventory_insert AFTER INSERT ON agents FOR EACH ROW WHEN (NEW.software_inventory IS NOT NULL) EXECUTE FUNCTION refresh_fleet_inventory();
