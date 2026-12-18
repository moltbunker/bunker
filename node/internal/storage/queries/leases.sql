-- name: AdvanceLeaseClock :execrows
UPDATE provider_lease_clock SET observed_ms = sqlc.arg(now_ms)
WHERE singleton = 1 AND observed_ms <= sqlc.arg(now_ms);

-- name: GetProviderLease :one
SELECT * FROM provider_lease WHERE lease_id = ?;

-- name: HeldProviderLeases :many
SELECT * FROM provider_lease WHERE phase = 'held' ORDER BY lease_id LIMIT 257;

-- name: ExpireProviderLeases :exec
UPDATE provider_lease SET phase = 'expired' WHERE phase = 'held' AND ends_ms <= ?;

-- name: ReleaseProviderLease :execrows
UPDATE provider_lease SET phase = 'released' WHERE lease_id = ? AND receipt = ? AND phase = 'held';

-- name: LeaseTotals :one
SELECT COUNT(*) AS leases,
       CAST(COALESCE(SUM(jobs),0) AS INTEGER) AS jobs,
       CAST(COALESCE(SUM(memory_bytes),0) AS INTEGER) AS memory_bytes,
       CAST(COALESCE(SUM(storage_bytes),0) AS INTEGER) AS storage_bytes,
       CAST(COALESCE(SUM(traffic_bps),0) AS INTEGER) AS traffic_bps
FROM provider_lease WHERE phase = 'held';

-- name: LeaseHistoryCount :one
SELECT COUNT(*) FROM provider_lease;

-- name: ConflictingProviderSlots :one
SELECT COUNT(*) FROM provider_lease
WHERE network_id = ? AND agent = ? AND slot = ?
  AND (generation >= sqlc.arg(new_generation)
       OR (phase = 'held' AND starts_ms < sqlc.arg(new_end) AND ends_ms > sqlc.arg(new_start)));

-- name: InsertProviderLease :execrows
INSERT INTO provider_lease (lease_id, network_id, provider, requester, agent, deployment_id, job_id,
                           slot, generation, starts_ms, ends_ms, accepted_ms, jobs, memory_bytes,
                           storage_bytes, traffic_bps, offer_hash, proposal, receipt, phase)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'held')
ON CONFLICT DO NOTHING;

-- name: GetRequesterLease :one
SELECT * FROM requester_lease WHERE deployment_id = ? AND lease_id = ?;

-- name: CountRequesterLeases :one
SELECT COUNT(*) FROM requester_lease WHERE deployment_id = ?;

-- name: StageRequesterLease :execrows
INSERT INTO requester_lease (deployment_id, lease_id, proposal) VALUES (?, ?, ?)
ON CONFLICT DO NOTHING;

-- name: ConfirmRequesterLease :execrows
UPDATE requester_lease SET receipt = ? WHERE deployment_id = ? AND lease_id = ? AND proposal = ? AND receipt IS NULL;
