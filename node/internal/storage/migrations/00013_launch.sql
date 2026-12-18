-- +goose Up
-- Persist the exact public proposal before it leaves the requester. It
-- conveys no serving rights, including after a requester process crash.
CREATE TABLE launch_proposal (
    deployment_id TEXT PRIMARY KEY NOT NULL REFERENCES deployment_intent(deployment_id),
    digest BLOB NOT NULL CHECK (length(digest) = 32 AND digest <> zeroblob(32)),
    schedule BLOB NOT NULL CHECK (length(schedule) BETWEEN 1 AND 3840)
) STRICT;

-- The requester can restore the exact signed activation after a lost reply.
-- A row is historical evidence only. Always recheck the separate live pins.
CREATE TABLE launch (
    deployment_id TEXT PRIMARY KEY NOT NULL REFERENCES deployment_intent(deployment_id),
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 4096)
) STRICT;

-- +goose Down
DROP TABLE launch;
DROP TABLE launch_proposal;
