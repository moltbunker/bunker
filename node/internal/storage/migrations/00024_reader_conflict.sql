-- +goose Up
-- At most one verified proof per reader member. Reports alone never persist.
CREATE TABLE reader_conflict (
    network TEXT NOT NULL,
    agent BLOB NOT NULL CHECK (length(agent) = 32),
    activation BLOB NOT NULL CHECK (length(activation) = 32 AND activation <> zeroblob(32)),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 4),
    observed_ms INTEGER NOT NULL CHECK (observed_ms > 0),
    clock_error_ms INTEGER NOT NULL CHECK (clock_error_ms BETWEEN 0 AND 86400000),
    evidence BLOB NOT NULL CHECK (length(evidence) BETWEEN 1 AND 12288),
    PRIMARY KEY (network, agent, ordinal),
    FOREIGN KEY (network, agent) REFERENCES reader_head(network, agent)
) STRICT;

-- +goose Down
-- Do not remove a reader's verified exclusion by downgrading the profile.
CREATE TEMP TABLE no_conflicts (remaining INTEGER CHECK (remaining = 0));
INSERT INTO no_conflicts SELECT EXISTS(SELECT 1 FROM reader_conflict);
DROP TABLE no_conflicts;
DROP TABLE reader_conflict;
