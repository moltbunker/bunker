-- name: GetPeerPin :one
SELECT public_key FROM peer_pin WHERE singleton=1;

-- name: PinFirstPeer :exec
INSERT INTO peer_pin(singleton,public_key) VALUES (1,?) ON CONFLICT(singleton) DO NOTHING;
