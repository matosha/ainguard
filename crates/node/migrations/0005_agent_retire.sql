-- Agent retirement: unlinking a host must not destroy its forensic record.
--
-- Every child table references agents(id) ON DELETE CASCADE (asset_context,
-- sessions, instructions, and through instructions the instruction_results),
-- so the old `DELETE /api/agents/{id}` — an affordance an operator reaches for
-- to tidy a list — threw away every command the host ever ran and every result
-- it ever returned, leaving audit_log pointing at an agent_id that no longer
-- exists. For a system whose value is auditable remediation, that evidence
-- must not disappear as a side effect of housekeeping.
--
-- Retirement is the new default: the agent row and everything hanging off it
-- stay put, and `status` becomes 'retired'. The status *value* is the single
-- representation deliberately chosen over a separate `retired_at` column:
--
--   * `status` is already the field the mTLS layer gates on — auth.rs refuses
--     any agent whose status is not 'active' — so retirement takes effect on
--     the very next request with no auth change and no second source of truth
--     that could disagree with it;
--   * every "who is in this fleet" query (the console's ask/probe fan-out, the
--     scheduler, the CLI) already filters on status = 'active', so a retired
--     host drops out of all of them for free;
--   * "when was it retired" needs no column: the audit_log agent.retired row
--     carries the timestamp, and audit_log is the record of operator actions.
--
-- Hard delete survives only as an explicit opt-in (`DELETE ...?purge=true`)
-- and is audited distinctly as agent.purged.

-- Postgres auto-names a column CHECK `<table>_<column>_check`, so this is the
-- `CHECK (status IN (...))` written inline in 0001_init.sql.
ALTER TABLE agents DROP CONSTRAINT agents_status_check;
ALTER TABLE agents ADD CONSTRAINT agents_status_check
    CHECK (status IN ('active','suspended','revoked','retired'));

COMMENT ON COLUMN agents.status IS
    'active = may check in. suspended/revoked/retired are all refused at the mTLS layer (auth.rs); retired is the soft unlink that keeps the agent''s full history.';

-- Retired agents are excluded by every `status = 'active'` filter, but the
-- console still lists them, so keep the lookup cheap as the retired set grows.
CREATE INDEX agents_status ON agents (status);
