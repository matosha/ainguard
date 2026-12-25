-- NULL is legacy or out of scope. Never re-run historical tasks on upgrade.
ALTER TABLE instructions
    ADD COLUMN verification text CHECK (verification IN ('pending','passed','expected','failed','unverified')),
    ADD COLUMN verification_note text;

-- Abort, retirement and other session termination paths must not leave the
-- console waiting for an assessment that can no longer be committed.
CREATE FUNCTION end_pending_verifications() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE instructions SET verification='unverified',
        verification_note='Session ended before verification completed.'
    WHERE session_id=NEW.id AND verification='pending';
    RETURN NEW;
END $$;
CREATE TRIGGER session_end_verifications AFTER UPDATE OF completed_at ON sessions
    FOR EACH ROW WHEN (OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL)
    EXECUTE FUNCTION end_pending_verifications();
