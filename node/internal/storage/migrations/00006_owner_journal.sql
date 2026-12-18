-- +goose Up
-- One row per accepted owner event. The latest committed row is the head.
-- Application bytes use a local owner key which never enters SQLite.
CREATE TABLE owner_event (
    stream BLOB NOT NULL CHECK (length(stream)=32),
    revision INTEGER NOT NULL CHECK (revision>0),
    inbox_id BLOB NOT NULL CHECK (length(inbox_id)=32),
    payload_digest BLOB NOT NULL CHECK (length(payload_digest)=32),
    program BLOB NOT NULL CHECK (length(program)=32),
    authority BLOB NOT NULL CHECK (length(authority)=32),
    generation INTEGER NOT NULL CHECK (generation>0),
    state_box BLOB NOT NULL CHECK (length(state_box) BETWEEN 40 AND 1048616),
    input_box BLOB NOT NULL CHECK (length(input_box) BETWEEN 40 AND 262184),
    reply_box BLOB NOT NULL CHECK (length(reply_box) BETWEEN 41 AND 1048617),
    effect_count INTEGER NOT NULL CHECK (effect_count BETWEEN 0 AND 64),
    PRIMARY KEY (stream, revision),
    UNIQUE (stream, inbox_id)
) STRICT;

CREATE TABLE owner_outbox (
    operation_id BLOB PRIMARY KEY NOT NULL CHECK (length(operation_id)=32),
    stream BLOB NOT NULL,
    revision INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 0 AND 63),
    command_box BLOB NOT NULL CHECK (length(command_box) BETWEEN 40 AND 1048616),
    phase TEXT NOT NULL CHECK (phase IN ('pending','accepted','reconcile')),
    UNIQUE (stream, revision, ordinal),
    FOREIGN KEY (stream, revision) REFERENCES owner_event(stream, revision)
) STRICT;

-- +goose Down
DROP TABLE owner_outbox;
DROP TABLE owner_event;
