-- name: InsertDeployment :execrows
INSERT INTO deployment_intent (deployment_id, caller, request_id, plan_digest, approval_id, revision, phase)
VALUES (?, ?, ?, ?, ?, 1, 'pending') ON CONFLICT (approval_id) DO NOTHING;

-- name: IntentByRequest :one
SELECT * FROM deployment_intent WHERE caller = ? AND request_id = ?;

-- name: IntentByID :one
SELECT * FROM deployment_intent WHERE caller = ? AND deployment_id = ?;

-- name: IntentLeases :many
SELECT l.lease_id, l.ordinal
FROM deployment_lease AS l
JOIN deployment_intent AS i ON i.deployment_id = l.deployment_id
WHERE i.caller = ? AND i.deployment_id = ?
ORDER BY l.ordinal LIMIT 257;

-- name: CancelDeployment :execrows
UPDATE deployment_intent SET phase = 'cancelled', revision = revision + 1
WHERE caller = ? AND deployment_id = ? AND phase = 'pending' AND revision = ?;

-- name: InsertLease :execrows
INSERT INTO deployment_lease (lease_id, deployment_id, ordinal) VALUES (?, ?, ?)
ON CONFLICT (lease_id) DO NOTHING;

-- name: AdvanceLeaseRevision :execrows
UPDATE deployment_intent SET revision = revision + 1
WHERE caller = ? AND deployment_id = ? AND phase = 'pending' AND revision = ?;
