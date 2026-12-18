-- +goose Up
-- The provider retains the opaque object under a hold. Only the requester
-- relates observations to a local checkpoint and its two remote slots.
CREATE TABLE backup_copy (
    hold BLOB PRIMARY KEY NOT NULL CHECK (length(hold)=32),
    object BLOB NOT NULL CHECK (length(object) BETWEEN 46 AND 3569514),
    expires INTEGER NOT NULL CHECK (expires>0)
) STRICT;

CREATE TABLE backup_evidence (
    stream BLOB NOT NULL CHECK (length(stream)=32),
    revision INTEGER NOT NULL CHECK (revision>0),
    slot INTEGER NOT NULL CHECK (slot IN (2,3)),
    placement BLOB NOT NULL CHECK (length(placement)=32),
    challenge BLOB NOT NULL CHECK (length(challenge)=32),
    receipt BLOB NOT NULL CHECK (length(receipt) BETWEEN 1 AND 1024),
    observed INTEGER NOT NULL CHECK (observed>0),
    PRIMARY KEY (stream, revision, slot),
    FOREIGN KEY (stream, revision) REFERENCES owner_checkpoint(stream, revision)
) STRICT;

-- +goose Down
-- Validate both guards in the migration transaction before dropping
-- either table. A downgrade must preserve outstanding holds and evidence.
ALTER TABLE backup_copy ADD COLUMN downgrade_guard INTEGER CHECK (0);
ALTER TABLE backup_evidence ADD COLUMN downgrade_guard INTEGER CHECK (0);
DROP TABLE backup_evidence;
DROP TABLE backup_copy;
