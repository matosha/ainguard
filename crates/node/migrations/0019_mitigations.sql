-- Each campaign pins an administrator-reviewed recipe. Neither feed text nor
-- provider output is executable. A new revision requires a new campaign.
CREATE TABLE mitigation_plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), advisory text NOT NULL REFERENCES advisory_cases,
    recipe text NOT NULL, definition jsonb NOT NULL, canary uuid NOT NULL,
    phase text NOT NULL DEFAULT 'canary' CHECK(phase IN ('canary','rollout','paused')),
    created_at timestamptz NOT NULL DEFAULT now(), review_at timestamptz NOT NULL,
    poll_secs integer NOT NULL CHECK(poll_secs>0)
);
CREATE TABLE mitigation_targets (
    plan uuid REFERENCES mitigation_plans ON DELETE CASCADE,
    agent_id uuid REFERENCES agents ON DELETE CASCADE,
    next_check timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(plan,agent_id)
);
CREATE TABLE mitigation_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), plan uuid NOT NULL, agent_id uuid NOT NULL,
    kind text NOT NULL CHECK(kind IN ('preflight','apply','verify','permanent','rollback')),
    created_at timestamptz NOT NULL DEFAULT now(), boot_id text NOT NULL,
    steps integer NOT NULL CHECK(steps BETWEEN 1 AND 12),
    FOREIGN KEY(plan,agent_id) REFERENCES mitigation_targets ON DELETE CASCADE
);
CREATE INDEX mitigation_runs_lookup ON mitigation_runs(plan,agent_id,created_at DESC);
ALTER TABLE instructions ADD COLUMN mitigation_run uuid REFERENCES mitigation_runs ON DELETE SET NULL,
    ADD COLUMN expected_output text;
CREATE INDEX mitigation_run_steps ON instructions(mitigation_run) WHERE mitigation_run IS NOT NULL;

-- A change completing successfully is not control evidence. All mandatory
-- checks must independently pass; expired, purged and truncated output fails closed.
CREATE VIEW mitigation_results AS
SELECT r.*, max(i.completed_at) AS finished_at,
    COALESCE(bool_or(i.status IN ('pending','approved','awaiting_approval','dispatched')),false) AS busy,
    count(i.id)=r.steps AND count(*) FILTER(WHERE i.status='completed' AND o.exit_code=0
        AND NOT o.timed_out AND NOT o.truncated AND o.policy_rejected IS NULL
        AND r.boot_id<>'' AND o.agent_boot_id=r.boot_id AND btrim(o.stderr,E' \r\n\t')=''
        AND btrim(o.stdout,E' \r\n\t')<>'DRY-RUN'
        AND (r.kind IN ('apply','rollback') OR (i.expected_output IS NOT NULL AND
            btrim(o.stdout,E' \r\n\t')=i.expected_output))) = r.steps AS passed
FROM mitigation_runs r LEFT JOIN instructions i ON i.mitigation_run=r.id
LEFT JOIN instruction_results o ON o.instruction_id=i.id GROUP BY r.id;

CREATE VIEW mitigation_posture AS
SELECT t.plan,t.agent_id,a.hostname,t.next_check, p.canary=t.agent_id AS canary,
    last_run.kind AS latest_action, last_run.busy, last_run.finished_at AS last_result,
    v.finished_at AS last_check, v.kind AS check_kind, v.passed AS check_passed,
    CASE
        WHEN p.phase='paused' THEN 'paused'
        WHEN p.review_at<=now() THEN 'review due'
        WHEN p.phase='canary' AND p.canary<>t.agent_id THEN 'waiting for canary'
        WHEN a.status<>'active' OR a.mode='monitor' OR a.last_seen_at IS NULL OR a.last_seen_at < now()-make_interval(secs=>3*p.poll_secs) THEN 'unknown'
        WHEN last_run.busy THEN 'pending'
        WHEN v.id IS NULL OR change.created_at>v.created_at THEN 'unverified'
        WHEN a.boot_id<>v.boot_id OR v.created_at<now()-make_interval(mins=>2*(p.definition->>'interval_minutes')::int) THEN 'stale'
        WHEN v.passed AND v.kind='permanent' THEN 'permanent fix verified'
        WHEN v.passed THEN 'mitigated'
        WHEN EXISTS (SELECT 1 FROM mitigation_results prev WHERE prev.plan=t.plan AND prev.agent_id=t.agent_id AND prev.kind IN ('verify','permanent') AND prev.passed AND prev.created_at<v.created_at) THEN 'drift'
        ELSE 'failed' END AS posture
FROM mitigation_targets t JOIN mitigation_plans p ON p.id=t.plan JOIN agents a ON a.id=t.agent_id
LEFT JOIN LATERAL (SELECT * FROM mitigation_results r WHERE r.plan=t.plan AND r.agent_id=t.agent_id ORDER BY created_at DESC LIMIT 1) last_run ON true
LEFT JOIN LATERAL (SELECT * FROM mitigation_results r WHERE r.plan=t.plan AND r.agent_id=t.agent_id AND r.kind IN ('verify','permanent') ORDER BY created_at DESC LIMIT 1) v ON true
LEFT JOIN LATERAL (SELECT created_at FROM mitigation_runs r WHERE r.plan=t.plan AND r.agent_id=t.agent_id AND r.kind IN ('apply','rollback') ORDER BY created_at DESC LIMIT 1) change ON true;

-- Do not dispatch a queued instruction after its campaign has been stopped
-- or its short approval window has elapsed. The scheduler supersedes it.
CREATE FUNCTION guard_mitigation_dispatch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM mitigation_runs r JOIN mitigation_plans p ON p.id=r.plan
        JOIN agents a ON a.id=r.agent_id WHERE r.id=NEW.mitigation_run AND p.phase<>'paused'
        AND p.review_at>now() AND r.created_at>now()-interval '30 minutes'
        AND a.boot_id<>'' AND a.boot_id=r.boot_id AND a.status='active' AND a.mode<>'monitor'
        AND (r.kind<>'apply' OR (OLD.status='approved'
            AND (p.canary=r.agent_id OR (p.phase='rollout' AND EXISTS (
                SELECT 1 FROM mitigation_posture WHERE plan=p.id AND canary AND posture='mitigated')))
            AND COALESCE((SELECT prior.kind='preflight' AND prior.passed AND prior.boot_id=r.boot_id
                AND prior.created_at>now()-interval '30 minutes' FROM mitigation_results prior
                WHERE prior.plan=r.plan AND prior.agent_id=r.agent_id AND prior.created_at<r.created_at
                ORDER BY prior.created_at DESC LIMIT 1),false)))
        AND (r.kind<>'rollback' OR OLD.status='approved')) THEN RETURN NULL; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER mitigation_dispatch BEFORE UPDATE OF status ON instructions FOR EACH ROW
    WHEN (NEW.status='dispatched' AND NEW.mitigation_run IS NOT NULL) EXECUTE FUNCTION guard_mitigation_dispatch();
