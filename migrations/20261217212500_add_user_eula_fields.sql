-- +goose Up
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS eula_version VARCHAR(32),
    ADD COLUMN IF NOT EXISTS eula_accepted_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE users
    DROP COLUMN IF EXISTS eula_accepted_at,
    DROP COLUMN IF EXISTS eula_version;
