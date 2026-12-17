-- +goose Up
CREATE TABLE IF NOT EXISTS eula_documents (
    version        VARCHAR(32) PRIMARY KEY,
    title          VARCHAR(200) NOT NULL,
    effective_date VARCHAR(32) NOT NULL,
    content        TEXT NOT NULL,
    content_sha256 VARCHAR(64) NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_eula_documents_single_active
    ON eula_documents (is_active)
    WHERE is_active = TRUE;

-- +goose Down
DROP TABLE IF EXISTS eula_documents;
