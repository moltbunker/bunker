-- +goose Up
-- Freeze one encrypted recovery proposal per committed event. A signature
-- belongs to that exact proposal and supplies no remote retention evidence.
CREATE TABLE owner_checkpoint (
    stream BLOB NOT NULL CHECK (length(stream)=32),
    revision INTEGER NOT NULL CHECK (revision>0),
    proposal BLOB NOT NULL CHECK (length(proposal) BETWEEN 1 AND 4096),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 41 AND 3565158),
    seal BLOB NOT NULL CHECK (length(seal)=40),
    signature BLOB DEFAULT NULL CHECK (length(signature) BETWEEN 1 AND 4352),
    PRIMARY KEY (stream, revision),
    FOREIGN KEY (stream, revision) REFERENCES owner_event(stream, revision)
) STRICT;

-- +goose Down
-- SQLite checks added constraints against every row. Abort the downgrade
-- if even an unsigned draft exists, since signing may already have started.
ALTER TABLE owner_checkpoint ADD COLUMN downgrade_guard INTEGER CHECK (0);
DROP TABLE owner_checkpoint;
