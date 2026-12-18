-- name: OwnerHead :one
SELECT * FROM owner_event WHERE stream=? ORDER BY revision DESC LIMIT 1;

-- name: OwnerByInbox :one
SELECT * FROM owner_event WHERE stream=? AND inbox_id=?;

-- name: SaveOwnerEvent :exec
INSERT INTO owner_event
(stream, revision, inbox_id, payload_digest, program, authority, generation,
 state_box, input_box, reply_box, effect_count)
VALUES (?,?,?,?,?,?,?,?,?,?,?);

-- name: QueueOwnerCommand :exec
INSERT INTO owner_outbox
(operation_id, stream, revision, ordinal, command_box, phase)
VALUES (?,?,?,?,?, 'pending');

-- name: OwnerCommands :many
SELECT * FROM owner_outbox WHERE stream=? AND revision=? ORDER BY ordinal LIMIT 65;

-- name: CountOwnerPrefix :one
SELECT count(*) FROM owner_event WHERE stream=? AND revision<=?;
