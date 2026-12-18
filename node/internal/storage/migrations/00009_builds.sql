-- +goose Up
-- Per-revision spending survives changes of author, builder or grant.
CREATE TABLE build_quota (
    network TEXT NOT NULL CHECK (length(network) BETWEEN 1 AND 64),
    owner BLOB NOT NULL CHECK (length(owner) = 32),
    revision BLOB NOT NULL CHECK (length(revision) = 32),
    ceiling INTEGER NOT NULL CHECK (ceiling BETWEEN 1 AND 2),
    spent INTEGER NOT NULL CHECK (spent BETWEEN 1 AND ceiling),
    PRIMARY KEY (network, owner, revision)
) STRICT;

CREATE TABLE build_reservation (
    network TEXT NOT NULL,
    owner BLOB NOT NULL,
    revision BLOB NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 2),
    author BLOB NOT NULL CHECK (length(author) = 32),
    operation_id BLOB NOT NULL CHECK (length(operation_id) = 32),
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (network, owner, revision, ordinal),
    UNIQUE (network, owner, author, operation_id),
    FOREIGN KEY (network, owner, revision) REFERENCES build_quota(network, owner, revision)
) STRICT;

-- +goose Down
DROP TABLE build_reservation;
DROP TABLE build_quota;
