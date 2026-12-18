-- +goose Up
-- A stable operation ID remains spent even across a change of authority.
-- The authenticated head detects missing journal suffixes on local reads.
CREATE TABLE workflow_slot (
    operation BLOB PRIMARY KEY CHECK (length(operation)=32 AND operation<>zeroblob(32)),
    scope BLOB NOT NULL CHECK (length(scope)=32 AND scope<>zeroblob(32)),
    head BLOB NOT NULL CHECK (length(head)=40)
) STRICT;

-- Each step is immutable. A completed operation has exactly one receipt.
CREATE TABLE workflow_event (
    operation BLOB NOT NULL REFERENCES workflow_slot(operation),
    phase INTEGER NOT NULL CHECK (phase BETWEEN 1 AND 4),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 40 AND 36920),
    PRIMARY KEY (operation, phase)
) STRICT;

-- +goose Down
-- Never drop a live or previously claimed operation on downgrade.
ALTER TABLE workflow_slot ADD COLUMN downgrade_guard INTEGER CHECK (0);
DROP TABLE workflow_event;
DROP TABLE workflow_slot;
