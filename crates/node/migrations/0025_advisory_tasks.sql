-- Keep the source ID and the query-only constraint even if a feed is retired.
ALTER TABLE asks ADD COLUMN advisory_id text
    CHECK (advisory_id IS NULL OR (kind = 'ask' AND NOT update_check));
