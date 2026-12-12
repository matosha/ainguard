-- Edge-triggered `instruction.held` audits are probed by instruction on every
-- held poll (see api/checkin.rs::audit_held_once), so the existence check needs
-- to be a lookup. Without it that probe is a sequential scan of audit_log —
-- the table that grows fastest and, with `audit_days = 0`, the one thing here
-- that is never pruned. Partial, because only held rows are ever probed for,
-- which keeps the index a few entries rather than one per audit row.
CREATE INDEX audit_log_instruction_held ON audit_log (instruction_id)
  WHERE event = 'instruction.held';
