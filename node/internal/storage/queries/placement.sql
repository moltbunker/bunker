-- name: GetSelection :one
SELECT * FROM placement_selection WHERE deployment_id = ?;

-- name: SaveSelection :execrows
INSERT INTO placement_selection (deployment_id, digest, owner, plan_approval, members)
VALUES (?, ?, ?, ?, ?) ON CONFLICT(deployment_id) DO NOTHING;

-- name: ClaimSelectionSlot :execrows
INSERT INTO placement_slot (lease_id, deployment_id, ordinal)
VALUES (?, ?, ?) ON CONFLICT DO NOTHING;

-- name: LeaseIDUsed :one
SELECT EXISTS(SELECT 1 FROM requester_lease WHERE requester_lease.lease_id=sqlc.arg(lease_id)
              UNION ALL SELECT 1 FROM deployment_lease WHERE deployment_lease.lease_id=sqlc.arg(lease_id)
              UNION ALL SELECT 1 FROM provider_lease WHERE provider_lease.lease_id=sqlc.arg(lease_id));

-- name: SelectionSlots :many
SELECT lease_id, ordinal FROM placement_slot WHERE deployment_id = ? ORDER BY ordinal LIMIT 4;

-- name: SelectionClock :one
SELECT observed_ms FROM provider_lease_clock WHERE singleton = 1;

-- name: SelectionForHold :one
SELECT deployment_id, ordinal FROM placement_slot WHERE lease_id = ?;
