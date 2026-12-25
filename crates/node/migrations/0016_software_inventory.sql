-- Measured inventory is not writable by the planner. Keep only the latest snapshot.
ALTER TABLE agents ADD COLUMN software_inventory jsonb;
