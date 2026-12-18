-- name: GetBackupCopy :one
SELECT * FROM backup_copy WHERE hold=?
  AND typeof(hold)='blob' AND length(hold)=32
  AND typeof(object)='blob' AND length(object) BETWEEN 46 AND 3569514
  AND typeof(expires)='integer' AND expires>0;

-- name: StoreBackupCopy :exec
INSERT INTO backup_copy (hold, object, expires) VALUES (?,?,?);

-- name: BackupUsage :one
SELECT count(*) AS copies, CAST(COALESCE(sum(length(object)),0) AS INTEGER) AS used FROM backup_copy;

-- name: BackupEvidenceFor :many
SELECT * FROM backup_evidence WHERE stream=? AND revision=?
  AND typeof(stream)='blob' AND length(stream)=32
  AND typeof(revision)='integer' AND revision>0
  AND typeof(slot)='integer' AND slot IN (2,3)
  AND typeof(placement)='blob' AND length(placement)=32
  AND typeof(challenge)='blob' AND length(challenge)=32
  AND typeof(receipt)='blob' AND length(receipt) BETWEEN 1 AND 1024
  AND typeof(observed)='integer' AND observed>0
ORDER BY slot LIMIT 3;

-- name: RecordBackupEvidence :execrows
INSERT INTO backup_evidence (stream, revision, slot, placement, challenge, receipt, observed)
VALUES (?,?,?,?,?,?,?)
ON CONFLICT(stream, revision, slot) DO UPDATE SET
    placement=excluded.placement,
    challenge=excluded.challenge,
    receipt=excluded.receipt,
    observed=excluded.observed
WHERE excluded.observed>=backup_evidence.observed;
