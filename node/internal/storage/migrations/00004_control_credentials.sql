-- +goose Up
-- Only SHA-256 fingerprints of independently random credentials are persisted.
CREATE TABLE control_credentials (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    cli_pin BLOB NOT NULL CHECK (length(cli_pin) = 32),
    desktop_pin BLOB NOT NULL CHECK (length(desktop_pin) = 32 AND desktop_pin <> cli_pin),
    lifecycle_pin BLOB CHECK (
        lifecycle_pin IS NULL OR
        (length(lifecycle_pin) = 32 AND lifecycle_pin <> cli_pin AND lifecycle_pin <> desktop_pin)
    )
) STRICT;

-- +goose Down
DROP TABLE control_credentials;
