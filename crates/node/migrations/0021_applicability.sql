-- Only reviewed operator mappings may define a version boundary. Imported
-- product/version strings continue to be candidates, never a fixed verdict.
ALTER TABLE advisory_cases ADD COLUMN version_rules jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN generation bigint NOT NULL DEFAULT 0,
    ADD COLUMN rules_current boolean NOT NULL DEFAULT false;

CREATE FUNCTION invalidate_advisory_review() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE advisory_cases SET generation=generation+1,rules_current=false
        WHERE id=COALESCE(NEW.advisory,OLD.advisory);
    RETURN NULL;
END $$;
CREATE TRIGGER invalidate_review AFTER INSERT OR UPDATE OR DELETE ON advisory_reports
    FOR EACH ROW EXECUTE FUNCTION invalidate_advisory_review();

-- Debian's binary:Package may include a multiarch suffix. Never strip
-- punctuation from arbitrary application names or their version strings.
CREATE FUNCTION inventory_product(source text, name text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT lower(CASE WHEN source='dpkg' THEN split_part(name,':',1) ELSE name END)
$$;
CREATE INDEX usage_package ON software_usage(inventory_product(source,name),agent_id) WHERE present;
