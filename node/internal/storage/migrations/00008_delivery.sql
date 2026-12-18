-- +goose Up
-- Signed, zero-price public storage extensions only. Never persist bearer
-- credentials, private prompts or tool results in these fields.
CREATE TABLE action_delivery (
    operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation)=32),
    voucher BLOB NOT NULL CHECK(length(voucher) BETWEEN 1 AND 2048),
    attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 3),
    observed_ms INTEGER NOT NULL CHECK(observed_ms>0),
    phase TEXT NOT NULL CHECK(phase IN ('ready','uncertain','accepted','reconcile')),
    evidence BLOB CHECK(length(evidence) BETWEEN 1 AND 1024),
    CHECK((phase='accepted')=(evidence IS NOT NULL))
) STRICT;

-- +goose Down
DROP TABLE action_delivery;
