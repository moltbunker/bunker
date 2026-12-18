-- +goose Up
-- Trust for outbound public reads cannot grant staging or serving rights.
CREATE TABLE reader_head (
    network TEXT NOT NULL CHECK (length(network) BETWEEN 1 AND 63),
    agent BLOB NOT NULL CHECK (length(agent) = 32 AND agent <> zeroblob(32)),
    owner BLOB NOT NULL CHECK (length(owner) = 32 AND owner <> zeroblob(32)),
    generation INTEGER NOT NULL CHECK (generation > 0),
    issued INTEGER NOT NULL CHECK (issued > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32 AND digest <> zeroblob(32)),
    activation BLOB NOT NULL CHECK (length(activation) = 32 AND activation <> zeroblob(32) AND activation <> digest),
    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
    PRIMARY KEY (network, agent)
) STRICT;

-- +goose Down
DROP TABLE reader_head;
