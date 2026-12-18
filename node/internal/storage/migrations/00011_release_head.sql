-- +goose Up
-- One local decision per network and stable agent. The owner is part of the
-- immutable binding, never an alternate key for a competing chain.
CREATE TABLE release_head (
    network TEXT NOT NULL CHECK (length(network) BETWEEN 1 AND 63),
    agent BLOB NOT NULL CHECK (length(agent) = 32 AND agent <> zeroblob(32)),
    owner BLOB NOT NULL CHECK (length(owner) = 32 AND owner <> zeroblob(32)),
    generation INTEGER NOT NULL CHECK (generation > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32 AND digest <> zeroblob(32)),
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    PRIMARY KEY (network, agent)
) STRICT;

-- +goose Down
DROP TABLE release_head;
