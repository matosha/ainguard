-- Only profile names and non-secret generation preferences belong here.
CREATE TABLE provider_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision uuid NOT NULL,
    preferences jsonb
);
INSERT INTO provider_settings (revision) VALUES (gen_random_uuid());
