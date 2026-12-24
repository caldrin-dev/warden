-- Whether the client that made the request said it can use a grant with fewer
-- repositories than it asked for. Older clients revoke such a grant, so the owner
-- cannot leave a repository out of their requests.
ALTER TABLE requests ADD COLUMN accepts_partial INTEGER NOT NULL DEFAULT 0;

-- What a renewal does not ask for again, because the owner left it out of the grant it
-- renews or of one before that, whether the default held it then or not: `name:level` as
-- it was asked, joined with `,` in name order, or the empty string.
ALTER TABLE github_permissions ADD COLUMN left_out TEXT NOT NULL DEFAULT '';

-- What the owner allowed of a request, when that was less than it asked for. Written in
-- the transaction that stores the grant; a request with no row here was approved whole.
-- The request itself never changes, so what was asked stays on record.
--
-- `permissions` and `extras` are in their written form and `repository_ids` is a JSON
-- array: a grant that differs from them is refused. `withheld` is what the agent is
-- told it did not get, in JSON. Of a GitHub token request, only `extras` can be null, when
-- none was left: a grant with another null one is refused. Of an API request, only
-- `withheld` is set: with the methods of the grant it must make what was asked, and a grant
-- with any other column set is refused. No other kind of request has a row.
CREATE TABLE trimmed_approvals (
    request_id     TEXT PRIMARY KEY REFERENCES requests(id),
    permissions    TEXT,
    extras         TEXT,
    repository_ids TEXT,
    withheld       TEXT NOT NULL
);
