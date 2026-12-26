-- Whether a client has waited on the request with a long poll. Such a request ends once nobody
-- waits for it any more. A broker that starts reads this to begin that time again.
ALTER TABLE requests ADD COLUMN listened BOOLEAN NOT NULL DEFAULT false;
