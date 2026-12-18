-- name: SaveConflict :execrows
INSERT INTO reader_conflict (network, agent, activation, ordinal, observed_ms, clock_error_ms, evidence)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(network, agent, ordinal) DO NOTHING;

-- name: ReaderConflicts :many
SELECT activation, ordinal, observed_ms, clock_error_ms, evidence FROM reader_conflict
WHERE network = ? AND agent = ?
ORDER BY ordinal LIMIT 5;

-- name: ForgetSupersededConflicts :exec
DELETE FROM reader_conflict WHERE network = ? AND agent = ? AND activation <> ?;
