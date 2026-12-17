-- The signed scope stays immutable. Only a new passkey revision resets a cut.
ALTER TABLE automatic_rules ADD COLUMN file_limit TEXT;
