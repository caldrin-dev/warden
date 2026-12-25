-- Only the broker can derive a step from a completed deployment plan.
ALTER TABLE proxy_operations ADD COLUMN parent TEXT REFERENCES proxy_operations(operation);
CREATE INDEX proxy_children ON proxy_operations(parent) WHERE parent IS NOT NULL;
