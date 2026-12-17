-- +goose Up
ALTER TABLE user_eula_acceptances
    DROP CONSTRAINT IF EXISTS fk_user_eula_acceptances_version;

ALTER TABLE user_eula_acceptances
    ADD CONSTRAINT fk_user_eula_acceptances_version
    FOREIGN KEY (eula_version) REFERENCES eula_documents(version);

-- +goose Down
ALTER TABLE user_eula_acceptances
    DROP CONSTRAINT IF EXISTS fk_user_eula_acceptances_version;
