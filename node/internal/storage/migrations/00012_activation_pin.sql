-- +goose Up
-- No activation is inherited from a preexisting release checkpoint.
ALTER TABLE release_head ADD COLUMN activation BLOB
    CHECK (activation IS NULL OR (length(activation) = 32 AND activation <> zeroblob(32)));

-- +goose Down
ALTER TABLE release_head DROP COLUMN activation;
