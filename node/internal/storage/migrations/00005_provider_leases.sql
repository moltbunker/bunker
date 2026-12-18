-- +goose Up
-- These rows are provider reservations. An author-side deployment_lease link
-- tracks intent independently and does not confer any serving authority.
CREATE TABLE provider_lease_clock (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    observed_ms INTEGER NOT NULL CHECK (observed_ms >= 0)
) STRICT;

INSERT INTO provider_lease_clock (singleton, observed_ms) VALUES (1, 0);

CREATE TABLE provider_lease (
    lease_id TEXT PRIMARY KEY NOT NULL CHECK (length(lease_id) BETWEEN 1 AND 128),
    network_id TEXT NOT NULL CHECK (length(network_id) BETWEEN 1 AND 64),
    provider BLOB NOT NULL CHECK (length(provider) = 32),
    requester BLOB NOT NULL CHECK (length(requester) = 32),
    agent BLOB NOT NULL CHECK (length(agent) = 32),
    deployment_id TEXT NOT NULL CHECK (length(deployment_id) = 36),
    job_id TEXT NOT NULL CHECK (length(job_id) BETWEEN 1 AND 128),
    slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND 64),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    starts_ms INTEGER NOT NULL CHECK (starts_ms > 0),
    ends_ms INTEGER NOT NULL CHECK (ends_ms > starts_ms AND ends_ms - starts_ms <= 86400000),
    accepted_ms INTEGER NOT NULL CHECK (accepted_ms > 0 AND accepted_ms < ends_ms),
    jobs INTEGER NOT NULL CHECK (jobs BETWEEN 1 AND 64),
    memory_bytes INTEGER NOT NULL CHECK (memory_bytes BETWEEN 1 AND 1099511627776),
    storage_bytes INTEGER NOT NULL CHECK (storage_bytes BETWEEN 1 AND 1125899906842624),
    traffic_bps INTEGER NOT NULL CHECK (traffic_bps BETWEEN 1 AND 1099511627776),
    offer_hash BLOB UNIQUE NOT NULL CHECK (length(offer_hash) = 32),
    proposal BLOB NOT NULL CHECK (length(proposal) BETWEEN 1 AND 4096),
    receipt BLOB NOT NULL CHECK (length(receipt) BETWEEN 1 AND 1024),
    phase TEXT NOT NULL CHECK (phase IN ('held', 'released', 'expired')),
    UNIQUE (network_id, agent, generation, slot),
    UNIQUE (network_id, requester, job_id)
) STRICT;

-- +goose Down
DROP TABLE provider_lease;
DROP TABLE provider_lease_clock;
