-- +goose Up
CREATE TABLE deployment_intent (
    deployment_id TEXT PRIMARY KEY NOT NULL CHECK (length(deployment_id) = 36),
    caller TEXT NOT NULL CHECK (length(caller) BETWEEN 1 AND 128),
    request_id TEXT NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    plan_digest BLOB NOT NULL CHECK (length(plan_digest) = 32),
    approval_id TEXT NOT NULL UNIQUE CHECK (length(approval_id) = 64 AND approval_id NOT GLOB '*[^0-9a-f]*'),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    phase TEXT NOT NULL CHECK (phase IN ('pending', 'cancelled')),
    UNIQUE (caller, request_id)
) STRICT;

-- A reserved ID belongs to one intent. The ordinal preserves insertion order
-- even after cancellation. No rows here grant or activate a lease.
CREATE TABLE deployment_lease (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    deployment_id TEXT NOT NULL REFERENCES deployment_intent(deployment_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 256),
    UNIQUE (deployment_id, ordinal)
) STRICT;

-- +goose Down
DROP TABLE deployment_lease;
DROP TABLE deployment_intent;
