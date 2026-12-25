CREATE INDEX usage_product ON software_usage(lower(name),agent_id) WHERE present;
CREATE TABLE advisory_sources (
    name text PRIMARY KEY, checked_at timestamptz NOT NULL DEFAULT now(),
    successful_at timestamptz, records integer NOT NULL DEFAULT 0, error text
);
CREATE TABLE advisory_cases (
    id text PRIMARY KEY, opened_at timestamptz NOT NULL DEFAULT now(),
    product_override text, version_override text, reviewed_at timestamptz
);
CREATE TABLE advisory_reports (
    advisory text REFERENCES advisory_cases ON DELETE CASCADE,
    source text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
    report jsonb NOT NULL, PRIMARY KEY(advisory,source)
);
CREATE TABLE advisory_history (
    revision bigserial PRIMARY KEY, advisory text REFERENCES advisory_cases ON DELETE CASCADE,
    source text NOT NULL, received_at timestamptz NOT NULL, report jsonb NOT NULL
);
CREATE INDEX advisory_history_case ON advisory_history(advisory,revision DESC);
CREATE FUNCTION advisory_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO advisory_history(advisory,source,received_at,report)
    VALUES(NEW.advisory,NEW.source,NEW.received_at,NEW.report);
    RETURN NEW;
END $$;
CREATE TRIGGER record_revision AFTER INSERT OR UPDATE ON advisory_reports FOR EACH ROW EXECUTE FUNCTION advisory_revision();

-- Enrichment from a different feed cannot erase the vendor's product or patch data.
CREATE VIEW advisory_summary AS
SELECT c.id,c.opened_at,c.reviewed_at,max(r.received_at) AS updated_at,
    COALESCE((array_agg(NULLIF(report->>'title','') ORDER BY r.received_at DESC) FILTER(WHERE report->>'title' <> ''))[1],c.id) AS title,
    COALESCE(c.product_override,(array_agg(report->>'product' ORDER BY r.received_at DESC) FILTER(WHERE report->>'product' <> ''))[1]) AS product,
    COALESCE(c.version_override,(array_agg(report->>'version' ORDER BY r.received_at DESC) FILTER(WHERE report->>'product' <> ''))[1]) AS version,
    COALESCE((array_agg(report->>'patch' ORDER BY r.received_at DESC) FILTER(WHERE report->>'patch' IN ('available','unavailable')))[1],'unknown') AS patch,
    bool_or((report->>'kev')::boolean) AS kev,
    max((report->>'cvss')::float8) AS cvss,
    (array_agg((report->>'epss')::float8 ORDER BY r.received_at DESC) FILTER(WHERE report->>'epss' IS NOT NULL))[1] AS epss,
    bool_or(report->>'mitigation' <> '') AS guidance, count(*) AS sources
FROM advisory_cases c JOIN advisory_reports r ON r.advisory=c.id GROUP BY c.id;
