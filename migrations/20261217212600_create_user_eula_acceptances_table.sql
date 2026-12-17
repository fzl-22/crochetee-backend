-- +goose Up
CREATE TABLE IF NOT EXISTS user_eula_acceptances (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    eula_version VARCHAR(32) NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address VARCHAR(64) NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_user_eula_acceptances_user_id
    ON user_eula_acceptances (user_id, accepted_at DESC);

-- +goose Down
DROP TABLE IF EXISTS user_eula_acceptances;
