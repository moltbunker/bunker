-- name: RecordLaunch :exec
INSERT INTO launch (deployment_id, envelope) VALUES (?, ?)
ON CONFLICT(deployment_id) DO NOTHING;

-- name: GetLaunch :one
SELECT envelope FROM launch WHERE deployment_id = ?;

-- name: LaunchRecorded :one
SELECT EXISTS(SELECT 1 FROM launch WHERE launch.deployment_id = sqlc.arg(deployment_id)
              UNION ALL SELECT 1 FROM launch_proposal WHERE launch_proposal.deployment_id = sqlc.arg(deployment_id));

-- name: SaveLaunchProposal :exec
INSERT INTO launch_proposal (deployment_id,digest,schedule) VALUES (?,?,?)
ON CONFLICT(deployment_id) DO NOTHING;

-- name: GetLaunchProposal :one
SELECT digest,schedule FROM launch_proposal WHERE deployment_id = ?;
