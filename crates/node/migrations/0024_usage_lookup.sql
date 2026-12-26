-- Search by one bounded prefix at a time. Cursor order follows the index.
-- Asset lookup uses fleet_host_cursor and the existing per-agent primary key.
ALTER TABLE software_usage ADD COLUMN install_path text;
CREATE INDEX usage_name_page ON software_usage
    (lower(name) COLLATE "C",agent_id,source,name,version);
CREATE INDEX usage_version_page ON software_usage
    (lower(version) COLLATE "C",agent_id,source,name,version);

-- Extend the snapshot upsert from 0017 without resetting observation history.
CREATE OR REPLACE FUNCTION record_software_usage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.software_inventory IS NULL THEN
        DELETE FROM software_usage WHERE agent_id=NEW.id;
        RETURN NEW;
    END IF;
    WITH samples AS (
        SELECT p.source,p.name,p.version, min(NULLIF(p.install_path,'')) AS install_path,
            COALESCE(array_agg(DISTINCT s.value) FILTER (WHERE s.value IS NOT NULL),'{}') AS signals
        FROM jsonb_to_recordset(NEW.software_inventory->'programs') AS p(source text,name text,version text,install_path text,signals jsonb)
        LEFT JOIN LATERAL jsonb_array_elements_text(p.signals) s ON true
        GROUP BY p.source,p.name,p.version
    )
    INSERT INTO software_usage AS oldrow (agent_id,source,name,version,install_path,signals,quiet_since,last_active)
    SELECT NEW.id,source,name,version,install_path,signals,
        CASE WHEN NOT (NEW.software_inventory->>'partial')::boolean AND signals=ARRAY['tracked'] THEN now() END,
        CASE WHEN signals && ARRAY['running','tcp','unix_socket','loaded_library'] THEN now() END
    FROM samples
    ON CONFLICT (agent_id,source,name,version) DO UPDATE SET
        observed=now(), install_path=excluded.install_path, signals=excluded.signals, sample_count=oldrow.sample_count+1, present=true,
        quiet_since=CASE WHEN excluded.quiet_since IS NOT NULL AND oldrow.present
              AND oldrow.observed >= now()-interval '30 minutes' THEN COALESCE(oldrow.quiet_since,now()) ELSE excluded.quiet_since END,
        last_active=COALESCE(excluded.last_active,oldrow.last_active),
        reactivated=CASE WHEN oldrow.quiet_since IS NOT NULL AND excluded.last_active IS NOT NULL THEN now() ELSE oldrow.reactivated END,
        prior_quiet_days=CASE WHEN oldrow.quiet_since IS NOT NULL AND excluded.last_active IS NOT NULL
            THEN floor(extract(epoch FROM (oldrow.observed-oldrow.quiet_since))/86400)::int ELSE oldrow.prior_quiet_days END;
    IF NOT (NEW.software_inventory->>'partial')::boolean THEN
        UPDATE software_usage SET present=false,quiet_since=NULL,install_path=NULL WHERE agent_id=NEW.id AND present AND observed < now();
    END IF;
    -- A partial snapshot may retain observations, but never a stale path.
    UPDATE software_usage SET install_path=NULL WHERE agent_id=NEW.id AND install_path IS NOT NULL AND observed < now();
    RETURN NEW;
END $$;
