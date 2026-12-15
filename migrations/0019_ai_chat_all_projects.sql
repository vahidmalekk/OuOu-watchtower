-- +goose Up
-- A conversation with the assistant can be about every project at once: it then has no project.
-- Such a conversation is not deleted with any project; it goes with its user.
ALTER TABLE ai_conversations ALTER COLUMN project_id DROP NOT NULL;

-- +goose Down
DELETE FROM ai_conversations WHERE project_id IS NULL;
ALTER TABLE ai_conversations ALTER COLUMN project_id SET NOT NULL;
