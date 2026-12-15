-- +goose Up
-- AI providers an administrator can connect: one row per supported provider. Nothing uses them yet;
-- this stores their configuration and the result of the last connection check.
CREATE TABLE ai_providers (
    provider           text PRIMARY KEY CHECK (provider IN ('claude', 'openrouter', 'ollama', 'venice')),
    enabled            boolean NOT NULL DEFAULT false,
    is_default         boolean NOT NULL DEFAULT false CHECK (NOT is_default OR enabled),
    base_url           text NOT NULL DEFAULT '',   -- only Ollama's is set; the others use their fixed address
    model              text NOT NULL DEFAULT '',
    secret             bytea,                      -- envelope-encrypted API key; NULL = none stored
    hint               text NOT NULL DEFAULT '',
    -- Connection check. The API has no internet access, so it queues the check and a worker runs it.
    check_state        text NOT NULL DEFAULT 'NONE' CHECK (check_state IN ('NONE', 'PENDING', 'RUNNING', 'OK', 'FAILED')),
    check_requested_at timestamptz,
    check_lease_until  timestamptz,
    checked_at         timestamptz,
    check_detail       text NOT NULL DEFAULT '',
    models             jsonb NOT NULL DEFAULT '[]', -- model names the provider reported at the last check
    updated_by         uuid REFERENCES users (id) ON DELETE SET NULL,
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ai_providers_one_default ON ai_providers (is_default) WHERE is_default;
INSERT INTO ai_providers (provider) VALUES ('claude'), ('openrouter'), ('ollama'), ('venice');

-- +goose Down
DROP TABLE ai_providers;
