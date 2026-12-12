-- Retention pruning ([retention] in node.toml).
--
-- The pruning task deletes in bounded batches (LIMIT) so that a backlog never
-- becomes one long transaction holding locks on the busiest tables, which
-- means every delete needs to *find* its batch by age without a sequential
-- scan. Nothing in 0001_init.sql indexed these columns: the existing indexes
-- are keyed on identity (agent_id, session_id), not on time, because until now
-- nothing ever asked "what is older than X?".

-- instruction_results is the fastest-growing table (one row per executed
-- command, up to 256 KiB of stdout + 256 KiB of stderr — see
-- crates/agent/src/executor.rs OUTPUT_CAP). `received_at` is its own clock;
-- the parent instruction's `completed_at` is the same event one join away.
CREATE INDEX instruction_results_received_at ON instruction_results (received_at);

-- instructions.created_at is the row's own age. The prune also filters on
-- status (in-flight instructions are never eligible), but that predicate
-- excludes a handful of rows rather than selecting many, so it is left as a
-- filter over this index instead of a partial index that would have to be
-- kept in sync with the query.
CREATE INDEX instructions_created_at ON instructions (created_at);

-- audit_log is pruned only when an operator sets [retention].audit_days away
-- from its keep-forever default. The existing audit indexes are keyed on
-- agent_id/session_id, so a global age-based sweep would otherwise scan the
-- whole compliance record to find its batch.
CREATE INDEX audit_log_ts ON audit_log (ts);
