-- +goose Up
-- Keep the operator's release decision distinct from voluntary withdrawal,
-- expiry or a local revocation. Never infer retirement from an old row.
CREATE TABLE provider_retirement (
    lease_id TEXT PRIMARY KEY NOT NULL REFERENCES provider_lease(lease_id),
    receipt_sha256 BLOB NOT NULL CHECK (length(receipt_sha256) = 32 AND receipt_sha256 <> zeroblob(32)),
    envelope BLOB NOT NULL CHECK (length(envelope) BETWEEN 1 AND 256)
) STRICT;

-- +goose Down
DROP TABLE provider_retirement;
