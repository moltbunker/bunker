-- name: GetLifecycle :one
SELECT generation, clean FROM lifecycle WHERE singleton=1;

-- name: BeginBoot :execrows
UPDATE lifecycle SET generation=generation+1, clean=0
WHERE singleton=1 AND generation=? AND generation<9223372036854775807;

-- name: EndBoot :execrows
UPDATE lifecycle SET clean=1 WHERE singleton=1 AND generation=? AND clean=0;
