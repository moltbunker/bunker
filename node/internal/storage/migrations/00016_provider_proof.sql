-- +goose Up
-- Older providers may have issued a proof without recording it. Only a
-- new acceptance can establish that no proof has left this provider.
CREATE TABLE provider_proof (
    lease_id TEXT PRIMARY KEY NOT NULL REFERENCES provider_lease(lease_id),
    receipt_sha256 BLOB NOT NULL CHECK (length(receipt_sha256) = 32 AND receipt_sha256 <> zeroblob(32)),
    status TEXT NOT NULL CHECK (status IN ('unissued', 'sealed'))
) STRICT;

-- +goose Down
DROP TABLE provider_proof;
