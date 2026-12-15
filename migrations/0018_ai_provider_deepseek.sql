-- +goose Up
-- Add DeepSeek as a connectable AI provider (OpenAI-compatible API). Like the other providers,
-- nothing uses it until an administrator connects it on the AI Providers page.
ALTER TABLE ai_providers DROP CONSTRAINT ai_providers_provider_check;
ALTER TABLE ai_providers ADD CONSTRAINT ai_providers_provider_check
    CHECK (provider IN ('claude', 'openrouter', 'ollama', 'venice', 'deepseek'));
INSERT INTO ai_providers (provider) VALUES ('deepseek') ON CONFLICT (provider) DO NOTHING;

-- +goose Down
DELETE FROM ai_providers WHERE provider = 'deepseek';
ALTER TABLE ai_providers DROP CONSTRAINT ai_providers_provider_check;
ALTER TABLE ai_providers ADD CONSTRAINT ai_providers_provider_check
    CHECK (provider IN ('claude', 'openrouter', 'ollama', 'venice'));
