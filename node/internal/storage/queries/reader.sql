-- name: InitializeReader :exec
INSERT INTO reader_head (network, agent, owner, generation, issued, digest, activation, revoked)
VALUES (?, ?, ?, ?, ?, ?, ?, 0) ON CONFLICT(network, agent) DO NOTHING;

-- name: ReaderCheckpoint :one
SELECT * FROM reader_head WHERE network = ? AND agent = ?;

-- name: AdvanceReader :execrows
UPDATE reader_head SET generation = sqlc.arg(next_generation), issued = sqlc.arg(next_issued), digest = sqlc.arg(next_digest),
    activation = sqlc.arg(next_activation), revoked = 0
WHERE network = sqlc.arg(network) AND agent = sqlc.arg(agent) AND owner = sqlc.arg(owner)
  AND generation = sqlc.arg(generation) AND digest = sqlc.arg(digest)
  AND generation < sqlc.arg(next_generation) AND issued <= sqlc.arg(next_issued);

-- name: RevokeReader :exec
UPDATE reader_head SET revoked = 1
WHERE network = ? AND agent = ? AND owner = ? AND generation = ? AND digest = ? AND activation = ?;

-- name: MatchReader :one
SELECT r.revoked, r.issued FROM reader_head AS r
WHERE r.network = ? AND r.agent = ? AND r.owner = ? AND r.generation = ? AND r.digest = ? AND r.activation = ?
  AND (r.revoked = 1 OR NOT EXISTS (
    SELECT 1 FROM release_head AS p
    WHERE p.network = r.network AND p.agent = r.agent
      AND (p.owner <> r.owner OR p.generation <> r.generation OR p.digest <> r.digest
        OR p.revoked <> 0 OR (p.activation IS NOT NULL AND p.activation <> r.activation))
  ));
