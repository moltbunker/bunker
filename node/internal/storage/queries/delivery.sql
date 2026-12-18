-- name: GetDelivery :one
SELECT * FROM action_delivery WHERE operation=?;

-- name: InsertDelivery :exec
INSERT INTO action_delivery (operation, voucher, attempts, observed_ms, phase)
VALUES (?,?,0,?,'ready') ON CONFLICT(operation) DO NOTHING;

-- name: UpdateDelivery :execrows
UPDATE action_delivery SET attempts=?, observed_ms=?, phase=?, evidence=?
WHERE operation=? AND voucher=? AND observed_ms<=sqlc.arg(clock_ms) AND phase<>'accepted';

-- name: MarkOutboxDelivery :exec
UPDATE owner_outbox SET phase=? WHERE operation_id=? AND phase<>'accepted';

-- name: GetPendingCommand :one
SELECT * FROM owner_outbox WHERE operation_id=?;

-- name: GetOwnerRevision :one
SELECT * FROM owner_event WHERE stream=? AND revision=?;
