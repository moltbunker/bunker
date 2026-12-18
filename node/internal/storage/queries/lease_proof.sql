-- name: GetProviderProof :one
SELECT lease_id, receipt_sha256, status FROM provider_proof WHERE lease_id = ?;

-- name: InitializeProviderProof :execrows
INSERT INTO provider_proof (lease_id, receipt_sha256, status) VALUES (?, ?, 'unissued');

-- name: SealProviderProof :execrows
INSERT INTO provider_proof (lease_id, receipt_sha256, status) VALUES (?, ?, 'sealed')
ON CONFLICT (lease_id) DO UPDATE SET status = 'sealed'
WHERE provider_proof.receipt_sha256 = excluded.receipt_sha256
  AND provider_proof.status IN ('unissued', 'sealed');
