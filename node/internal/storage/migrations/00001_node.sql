-- +goose Up
CREATE TABLE lifecycle (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    clean INTEGER NOT NULL CHECK (clean IN (0, 1))
) STRICT;
INSERT INTO lifecycle(singleton,generation,clean) VALUES(1,0,1);

-- +goose Down
DROP TABLE lifecycle;
