-- The audit log is in `audit_entries` from here on. An entry that waits for it is moved in
-- one transaction, so no writer claims one any more.
DO $$
DECLARE
    recorded RECORD;
    stored RECORD;
BEGIN
    SELECT seq, hash INTO recorded FROM audit_head WHERE id = 1 AND seq > 0;
    SELECT seq, hash INTO stored FROM audit_entries ORDER BY seq DESC LIMIT 1;
    IF recorded IS DISTINCT FROM stored THEN
        RAISE EXCEPTION 'the audit log does not end with the last entry warden recorded: import it with warden-server audit import first';
    END IF;
END;
$$;
ALTER TABLE unwritten_audit DROP COLUMN claim, DROP COLUMN claimed_at;
