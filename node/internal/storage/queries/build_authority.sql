-- name: GetBuildAuthority :one
SELECT * FROM build_authority WHERE network = ?;

-- name: InitializeBuildAuthority :exec
INSERT INTO build_authority (network, owner, audience, generation, head, signed_head)
VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(network) DO NOTHING;

-- name: AdvanceBuildAuthority :execrows
UPDATE build_authority
SET generation = generation + 1, head = sqlc.arg(next_head), signed_head = sqlc.arg(next_signature)
WHERE network = sqlc.arg(network) AND owner = sqlc.arg(owner)
  AND audience = sqlc.arg(audience) AND generation = sqlc.arg(generation)
  AND head = sqlc.arg(head);
