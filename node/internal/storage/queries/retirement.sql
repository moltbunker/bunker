-- name: GetProviderRetirement :one
SELECT * FROM provider_retirement WHERE lease_id = ?;

-- name: RecordProviderRetirement :execrows
INSERT INTO provider_retirement (lease_id, receipt_sha256, envelope)
VALUES (?, ?, ?) ON CONFLICT DO NOTHING;
