-- +goose Up
CREATE TABLE peer_pin (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32)
) STRICT;

-- +goose Down
DROP TABLE peer_pin;
