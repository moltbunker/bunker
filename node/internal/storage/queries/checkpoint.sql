-- name: CheckpointByRevision :one
SELECT * FROM owner_checkpoint WHERE stream=? AND revision=?
  AND typeof(stream)='blob' AND length(stream)=32
  AND typeof(revision)='integer' AND revision>0
  AND typeof(proposal)='blob' AND length(proposal) BETWEEN 1 AND 4096
  AND typeof(ciphertext)='blob' AND length(ciphertext) BETWEEN 41 AND 3565158
  AND typeof(seal)='blob' AND length(seal)=40
  AND (signature IS NULL OR (typeof(signature)='blob' AND length(signature) BETWEEN 1 AND 4352));

-- name: FreezeCheckpoint :exec
INSERT INTO owner_checkpoint (stream, revision, proposal, ciphertext, seal)
VALUES (?,?,?,?,?);

-- name: SignCheckpoint :execrows
UPDATE owner_checkpoint SET signature=?
WHERE stream=? AND revision=? AND proposal=? AND signature IS NULL;

-- name: LatestCheckpoint :one
SELECT CAST(CASE WHEN typeof(revision)='integer' AND revision>0 THEN revision ELSE -1 END AS INTEGER) AS revision
FROM owner_checkpoint WHERE stream=? ORDER BY owner_checkpoint.revision DESC LIMIT 1;
