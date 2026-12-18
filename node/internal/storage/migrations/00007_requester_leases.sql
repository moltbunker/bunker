-- +goose Up
-- Keep the exact requester signature before sending anything. A provider's
-- acknowledgement and deployment_lease link are committed together later.
CREATE TABLE requester_lease (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    deployment_id TEXT NOT NULL REFERENCES deployment_intent(deployment_id),
    proposal BLOB NOT NULL CHECK (length(proposal) BETWEEN 1 AND 4096),
    receipt BLOB CHECK (receipt IS NULL OR length(receipt) BETWEEN 1 AND 1024)
) STRICT;

-- +goose Down
DROP TABLE requester_lease;
