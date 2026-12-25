-- History is summarized per installed version, not a stream of process data.
CREATE TABLE software_usage (
    agent_id uuid REFERENCES agents(id) ON DELETE CASCADE,
    source text NOT NULL, name text NOT NULL, version text NOT NULL,
    signals text[] NOT NULL, present boolean NOT NULL DEFAULT true,
    first_seen timestamptz NOT NULL DEFAULT now(), observed timestamptz NOT NULL DEFAULT now(),
    sample_count bigint NOT NULL DEFAULT 1, quiet_since timestamptz,
    last_active timestamptz, reactivated timestamptz, prior_quiet_days integer,
    PRIMARY KEY (agent_id,source,name,version)
);

CREATE FUNCTION record_software_usage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.software_inventory IS NULL THEN
        DELETE FROM software_usage WHERE agent_id=NEW.id;
        RETURN NEW;
    END IF;
    WITH samples AS (
        SELECT p.source,p.name,p.version, COALESCE(array_agg(DISTINCT s.value) FILTER (WHERE s.value IS NOT NULL),'{}') AS signals
        FROM jsonb_to_recordset(NEW.software_inventory->'programs') AS p(source text,name text,version text,signals jsonb)
        LEFT JOIN LATERAL jsonb_array_elements_text(p.signals) s ON true
        GROUP BY p.source,p.name,p.version
    )
    INSERT INTO software_usage AS oldrow (agent_id,source,name,version,signals,quiet_since,last_active)
    SELECT NEW.id,source,name,version,signals,
        CASE WHEN NOT (NEW.software_inventory->>'partial')::boolean AND signals=ARRAY['tracked'] THEN now() END,
        CASE WHEN signals && ARRAY['running','tcp','unix_socket','loaded_library'] THEN now() END
    FROM samples
    ON CONFLICT (agent_id,source,name,version) DO UPDATE SET
        observed=now(), signals=excluded.signals, sample_count=oldrow.sample_count+1, present=true,
        quiet_since=CASE WHEN excluded.quiet_since IS NOT NULL AND oldrow.present
              AND oldrow.observed >= now()-interval '30 minutes' THEN COALESCE(oldrow.quiet_since,now()) ELSE excluded.quiet_since END,
        last_active=COALESCE(excluded.last_active,oldrow.last_active),
        reactivated=CASE WHEN oldrow.quiet_since IS NOT NULL AND excluded.last_active IS NOT NULL THEN now() ELSE oldrow.reactivated END,
        prior_quiet_days=CASE WHEN oldrow.quiet_since IS NOT NULL AND excluded.last_active IS NOT NULL
            THEN floor(extract(epoch FROM (oldrow.observed-oldrow.quiet_since))/86400)::int ELSE oldrow.prior_quiet_days END;
    IF NOT (NEW.software_inventory->>'partial')::boolean THEN
        UPDATE software_usage SET present=false,quiet_since=NULL WHERE agent_id=NEW.id AND present AND observed < now();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER software_usage_snapshot AFTER UPDATE OF software_inventory ON agents
    FOR EACH ROW WHEN (OLD.software_inventory IS DISTINCT FROM NEW.software_inventory)
    EXECUTE FUNCTION record_software_usage();

CREATE FUNCTION usage_state(u software_usage, days integer) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN NOT u.present THEN 'removed'
        WHEN u.observed < now()-interval '24 hours' THEN 'unknown'
        WHEN u.signals && ARRAY['running','tcp','unix_socket','loaded_library'] THEN 'active'
        WHEN 'scheduled'=ANY(u.signals) THEN 'scheduled'
        WHEN 'service_enabled'=ANY(u.signals) THEN 'enabled'
        WHEN 'dependency'=ANY(u.signals) THEN 'dependency'
        WHEN 'service_disabled'=ANY(u.signals) THEN 'disabled'
        WHEN u.observed >= now()-interval '30 minutes' AND u.observed-u.quiet_since >= make_interval(days=>days) THEN 'dormant candidate'
        WHEN u.quiet_since IS NOT NULL THEN 'observing'
        ELSE 'unknown' END
$$;
