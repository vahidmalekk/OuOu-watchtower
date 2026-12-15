-- +goose Up
-- The assistant: conversations a user has with an AI provider about one project. A conversation
-- belongs to the user who started it and is visible to nobody else.
CREATE TABLE ai_conversations (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    title      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_conversations_user_idx ON ai_conversations (user_id, updated_at DESC);

-- One row per message. A question is stored together with an empty answer in state PENDING; a
-- worker (the API has no internet access) asks the provider and fills the answer in.
CREATE TABLE ai_messages (
    id              uuid PRIMARY KEY,
    conversation_id uuid NOT NULL REFERENCES ai_conversations (id) ON DELETE CASCADE,
    role            text NOT NULL CHECK (role IN ('user', 'assistant')),
    content         text NOT NULL DEFAULT '',
    state           text NOT NULL DEFAULT 'DONE' CHECK (state IN ('PENDING', 'RUNNING', 'DONE', 'FAILED')),
    error           text NOT NULL DEFAULT '',
    provider        text NOT NULL DEFAULT '',   -- which provider and model answered
    model           text NOT NULL DEFAULT '',
    input_tokens    integer,
    output_tokens   integer,
    lease_until     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz
);
CREATE INDEX ai_messages_conversation_idx ON ai_messages (conversation_id, created_at, id);
CREATE INDEX ai_messages_waiting_idx ON ai_messages (created_at) WHERE state IN ('PENDING', 'RUNNING');

-- +goose Down
DROP TABLE ai_messages;
DROP TABLE ai_conversations;
