-- name: ControlPins :one
SELECT cli_pin, desktop_pin, lifecycle_pin FROM control_credentials WHERE singleton=1;

-- name: EnrollControl :execrows
INSERT INTO control_credentials (singleton, cli_pin, desktop_pin, lifecycle_pin)
VALUES (1, ?, ?, ?) ON CONFLICT (singleton) DO NOTHING;

-- name: AddLifecyclePin :execrows
UPDATE control_credentials SET lifecycle_pin=? WHERE singleton=1 AND lifecycle_pin IS NULL;

-- name: OtherIntentCaller :one
SELECT EXISTS(SELECT 1 FROM deployment_intent WHERE caller <> ?) AS other_caller;
