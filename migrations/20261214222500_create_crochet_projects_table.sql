-- +goose Up
CREATE TABLE IF NOT EXISTS crochet_projects (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(200) NOT NULL,
    category VARCHAR(32) NOT NULL DEFAULT 'custom',
    hook_id VARCHAR(64) NOT NULL,
    yarn_weight_id VARCHAR(64) NOT NULL,
    gauge_override JSONB,
    parts JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_crochet_projects_user_updated
    ON crochet_projects (user_id, updated_at DESC);

-- +goose Down
DROP TABLE IF EXISTS crochet_projects;
