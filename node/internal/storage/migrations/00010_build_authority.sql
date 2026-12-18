-- +goose Up
-- Only explicit local provisioning can establish the first build head.
-- The audience is checked against the enrolled peer in the same transaction.
CREATE TABLE build_authority (
    network TEXT PRIMARY KEY NOT NULL CHECK (length(network) BETWEEN 1 AND 64),
    owner BLOB NOT NULL CHECK (length(owner) = 32),
    audience BLOB NOT NULL CHECK (length(audience) = 32 AND audience <> owner),
    generation INTEGER NOT NULL CHECK (generation > 0),
    head BLOB NOT NULL CHECK (length(head) = 32),
    signed_head BLOB NOT NULL CHECK (length(signed_head) BETWEEN 1 AND 65536)
) STRICT;

-- +goose Down
DROP TABLE build_authority;
