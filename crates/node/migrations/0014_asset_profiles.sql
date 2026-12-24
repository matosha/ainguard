-- Last observed data only; the planner does not read these fields.
ALTER TABLE agents ADD COLUMN host_uptime_secs bigint;
ALTER TABLE agents ADD COLUMN system_profile jsonb;

-- Keep a compact timeline of changes. Do not copy inventory values or log
-- volatile measurements (RAM usage, free disk and uptime) on every poll.
CREATE FUNCTION record_inventory_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    changed text[];
BEGIN
    SELECT array_agg(k ORDER BY k) INTO changed
    FROM unnest(ARRAY['architecture','processor','logical_cpus','memory_bytes',
                      'storage_bytes','os_version','reboot_hint']) AS keys(k)
    WHERE OLD.system_profile->k IS DISTINCT FROM NEW.system_profile->k;
    IF changed IS NOT NULL THEN
        INSERT INTO audit_log(actor,agent_id,event,detail)
        VALUES ('node',NEW.id,CASE WHEN OLD.system_profile IS NULL THEN 'inventory.enabled'
                                  WHEN NEW.system_profile IS NULL THEN 'inventory.cleared'
                                  ELSE 'inventory.changed' END,
                jsonb_build_object('fields',changed));
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER agent_inventory_change AFTER UPDATE OF system_profile ON agents
    FOR EACH ROW WHEN (OLD.system_profile IS DISTINCT FROM NEW.system_profile)
    EXECUTE FUNCTION record_inventory_change();
