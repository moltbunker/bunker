-- name: BuildByOperation :one
SELECT revision, ordinal, request_digest FROM build_reservation
WHERE network = ? AND owner = ? AND author = ? AND operation_id = ?;

-- name: BuildQuotaForRevision :one
SELECT ceiling, spent FROM build_quota
WHERE network = ? AND owner = ? AND revision = ?;

-- name: BuildOrdinals :many
SELECT ordinal FROM build_reservation
WHERE network = ? AND owner = ? AND revision = ?
ORDER BY ordinal LIMIT 3;

-- name: ChargeBuild :execrows
INSERT INTO build_quota (network, owner, revision, ceiling, spent)
VALUES (?, ?, ?, ?, 1)
ON CONFLICT (network, owner, revision) DO UPDATE SET spent = spent + 1
WHERE ceiling = excluded.ceiling AND spent < ceiling;

-- name: RecordBuild :execrows
INSERT INTO build_reservation (network, owner, revision, ordinal, author, operation_id, request_digest)
VALUES (?, ?, ?, ?, ?, ?, ?);
