-- +goose Up
-- The ordinal is the selection order. The fourth reservation takes over
-- logical slot one later, without reusing the original lease identifier.
ALTER TABLE placement_slot RENAME TO placement_slot_v17;
CREATE TABLE placement_slot (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    deployment_id TEXT NOT NULL REFERENCES placement_selection(deployment_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 4),
    UNIQUE (deployment_id, ordinal)
) STRICT;
INSERT INTO placement_slot (lease_id, deployment_id, ordinal)
SELECT lease_id, deployment_id, ordinal FROM placement_slot_v17;
DROP TABLE placement_slot_v17;

-- +goose Down
-- Copy every reservation under the original bound. Any fourth row, even
-- for a cancelled deployment, aborts the transaction and preserves v18.
ALTER TABLE placement_slot RENAME TO placement_slot_v18;
CREATE TABLE placement_slot (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    deployment_id TEXT NOT NULL REFERENCES placement_selection(deployment_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 1 AND 3),
    UNIQUE (deployment_id, ordinal)
) STRICT;
INSERT INTO placement_slot (lease_id, deployment_id, ordinal)
SELECT lease_id, deployment_id, ordinal FROM placement_slot_v18;
DROP TABLE placement_slot_v18;
