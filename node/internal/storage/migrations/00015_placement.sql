-- +goose Up
-- An immutable local operator decision. No lease, release checkpoint,
-- build approval or serving permission can be reconstructed from this row.
CREATE TABLE placement_selection (
    deployment_id TEXT PRIMARY KEY NOT NULL REFERENCES deployment_intent(deployment_id),
    digest BLOB NOT NULL CHECK (length(digest) = 32 AND digest <> zeroblob(32)),
    owner BLOB NOT NULL CHECK (length(owner) = 32 AND owner <> zeroblob(32)),
    plan_approval BLOB NOT NULL CHECK (length(plan_approval) BETWEEN 1 AND 4096),
    members BLOB NOT NULL CHECK (length(members) BETWEEN 1 AND 8192)
) STRICT;

-- Claim lease IDs with the selection, including across simultaneous or
-- cancelled deployments. The namespace belongs to one requester profile.
CREATE TABLE placement_slot (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    deployment_id TEXT NOT NULL REFERENCES placement_selection(deployment_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 3),
    UNIQUE (deployment_id, ordinal)
) STRICT;

-- +goose Down
DROP TABLE placement_slot;
DROP TABLE placement_selection;
