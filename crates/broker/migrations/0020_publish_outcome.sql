-- Whether the publish step of a release grant, once claimed, has its audit entries. A
-- claimed publish without an outcome when the server starts was cut by a stop or a crash.
ALTER TABLE release_steps ADD COLUMN publish_recorded_at INTEGER;
ALTER TABLE release_steps ADD COLUMN publish_outcome_at INTEGER;

-- What became of the earlier ones was not kept here, so none of them is reported.
UPDATE release_steps SET publish_outcome_at = publish_claimed_at
WHERE publish_claimed_at IS NOT NULL;
