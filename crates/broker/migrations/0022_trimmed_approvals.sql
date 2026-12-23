-- Whether the client that made the request said it can use a grant with fewer
-- repositories than it asked for. Older clients revoke such a grant, so the owner
-- cannot leave a repository out of their requests.
ALTER TABLE requests ADD COLUMN accepts_partial INTEGER NOT NULL DEFAULT 0;

-- The default permissions a renewal does not ask for again, because the owner left them
-- out of the grant it renews: `name:level` joined with `,`, or the empty string.
ALTER TABLE github_permissions ADD COLUMN left_out TEXT NOT NULL DEFAULT '';

-- What the owner allowed of a request, when that was less than it asked for. Written in
-- the transaction that stores the grant; a request with no row here was approved whole.
-- The request itself never changes, so what was asked stays on record.
--
-- `permissions` and `extras` are in their written form and `repository_ids` is a JSON
-- array: a grant that differs from them is refused. `withheld` is what the agent is
-- told it did not get, in JSON. The first three are null for an API request, and
-- `extras` also for a GitHub token grant left with none.
CREATE TABLE trimmed_approvals (
    request_id     TEXT PRIMARY KEY REFERENCES requests(id),
    permissions    TEXT,
    extras         TEXT,
    repository_ids TEXT,
    withheld       TEXT NOT NULL
);
