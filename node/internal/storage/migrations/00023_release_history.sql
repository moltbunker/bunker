-- +goose Up
-- Bounded local diagnostic history. Neither a release signature nor a grant.
CREATE TABLE release_event (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    network TEXT NOT NULL CHECK (length(CAST(network AS BLOB)) BETWEEN 1 AND 63),
    agent BLOB NOT NULL CHECK (length(agent) = 32 AND agent <> zeroblob(32)),
    generation INTEGER NOT NULL CHECK (generation > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32 AND digest <> zeroblob(32)),
    kind TEXT NOT NULL CHECK (kind IN ('imported','approved','activated','revoked'))
) STRICT;

-- Preserve up to sixteen existing checkpoints in deterministic key order.
-- Their earlier generations and the order of those decisions are unknown.
INSERT INTO release_event (network, agent, generation, digest, kind)
SELECT network, agent, generation, digest,
       CASE WHEN revoked = 1 THEN 'revoked'
            WHEN activation IS NOT NULL THEN 'activated'
            ELSE 'imported' END
FROM release_head ORDER BY network, agent LIMIT 16;

-- +goose Down
-- No release, activation or revocation is removed from release_head.
DROP TABLE release_event;
