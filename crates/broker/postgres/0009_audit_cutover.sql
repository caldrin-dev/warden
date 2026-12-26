-- The audit log is in `audit_entries` from here on. An entry that waits for it is moved in
-- one transaction, so no writer claims one any more. All of this is one statement, so that a
-- refusal leaves the table as it is however this file is run.
--
-- `counted` is NULL for an entry that is always kept: how access ended, or what a trigger
-- stored. It is 0 for one about what already happened, of which a limited number waits, and
-- otherwise the number of those past the limit that the entry stands for.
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
    ALTER TABLE unwritten_audit DROP COLUMN claim, DROP COLUMN claimed_at,
        ADD COLUMN counted BIGINT CHECK (counted >= 0);
    -- The audience is stored when the database is made, and the catalog at the first start.
    -- Neither value changes here: signed agents pin the audience.
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_check;
END;
$$;
