-- +goose Up
-- One row per opaque slot and local role. A verified sender confirmation
-- replaces its outbound bytes in place, keeping that slot occupied.
CREATE TABLE mailbox (
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 4),
    slot BLOB NOT NULL CHECK (length(slot)=32 AND slot<>zeroblob(32)),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed=0 OR (kind=1 AND confirmed=1)),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 64 AND
        CASE WHEN kind IN (1,2) AND confirmed=0 THEN 32768 ELSE 4096 END),
    PRIMARY KEY (kind, slot)
) STRICT;

-- +goose Down
-- Do not lose a retained submission, a relay obligation or a terminal slot.
ALTER TABLE mailbox ADD COLUMN downgrade_guard INTEGER CHECK (0);
DROP TABLE mailbox;
