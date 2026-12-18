-- name: GetReleaseHead :one
SELECT * FROM release_head WHERE network = ? AND agent = ?;

-- name: InitializeReleaseHead :execrows
INSERT INTO release_head (network, agent, owner, generation, digest, revoked)
VALUES (?, ?, ?, 1, ?, 0) ON CONFLICT(network, agent) DO NOTHING;

-- name: AdvanceReleaseHead :execrows
UPDATE release_head SET generation = generation + 1, digest = sqlc.arg(next_digest), revoked = 0, activation = NULL
WHERE network = sqlc.arg(network) AND agent = sqlc.arg(agent) AND owner = sqlc.arg(owner)
  AND generation = sqlc.arg(generation) AND digest = sqlc.arg(digest);

-- name: RevokeReleaseHead :execrows
UPDATE release_head SET revoked = 1
WHERE network = ? AND agent = ? AND owner = ? AND generation = ? AND digest = ? AND revoked = 0;

-- name: PinActivation :execrows
UPDATE release_head SET activation = ?
WHERE network = ? AND agent = ? AND owner = ? AND generation = ? AND digest = ?
  AND revoked = 0 AND activation IS NULL;

-- name: ReleaseEventsEnabled :one
SELECT EXISTS (SELECT 1 FROM pragma_table_info('release_event'));

-- name: AppendReleaseEvent :execrows
INSERT INTO release_event (network, agent, generation, digest, kind)
VALUES (?, ?, ?, ?, ?);

-- name: TrimReleaseEvents :exec
DELETE FROM release_event WHERE sequence <= (
  SELECT sequence FROM release_event ORDER BY sequence DESC LIMIT 1 OFFSET 16
);
