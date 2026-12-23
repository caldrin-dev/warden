-- Whether the publish step of a release grant, once claimed, has its audit entries. A
-- claimed publish without an outcome when the server starts was cut by a stop or a crash.
ALTER TABLE release_steps ADD COLUMN publish_recorded_at INTEGER;
ALTER TABLE release_steps ADD COLUMN publish_outcome_at INTEGER;

-- The outcome, as its audit entry in JSON, for as long as the owner is still to be told of
-- it. Null when there is nothing to tell, or a channel took the notice.
ALTER TABLE release_steps ADD COLUMN publish_untold TEXT;

-- When the notice was last tried, and when it first failed, which has its audit entry. One
-- that no channel took is tried again an hour later.
ALTER TABLE release_steps ADD COLUMN publish_notice_tried_at INTEGER;
ALTER TABLE release_steps ADD COLUMN publish_notice_failed_at INTEGER;

-- What became of the earlier ones was not kept here, so none of them is reported.
UPDATE release_steps SET publish_outcome_at = publish_claimed_at
WHERE publish_claimed_at IS NOT NULL;
