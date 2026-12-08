-- +goose Up
CREATE TABLE roles (
    name        text PRIMARY KEY,
    description text NOT NULL,
    rank        integer NOT NULL UNIQUE
);

INSERT INTO roles (name, description, rank) VALUES
    ('viewer',   'Read-only access',                         10),
    ('operator', 'Manage projects, scans and notifications', 20),
    ('admin',    'Full administration',                      30);

CREATE TABLE users (
    id                  uuid PRIMARY KEY,
    email               text NOT NULL,
    display_name        text NOT NULL,
    password_hash       text NOT NULL,
    role                text NOT NULL REFERENCES roles (name),
    status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    failed_logins       integer NOT NULL DEFAULT 0,
    locked_until        timestamptz,
    last_login_at       timestamptz,
    password_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));

-- Reserved for OIDC (not used yet).
CREATE TABLE identities (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer     text NOT NULL,
    subject    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE sessions (
    id                  uuid PRIMARY KEY,
    user_id             uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash          bytea NOT NULL UNIQUE,
    csrf_token          text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    idle_expires_at     timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    ip                  text NOT NULL DEFAULT '',
    user_agent          text NOT NULL DEFAULT '',
    revoked_at          timestamptz
);
CREATE INDEX sessions_user_id_idx ON sessions (user_id);
CREATE INDEX sessions_absolute_expires_at_idx ON sessions (absolute_expires_at);

CREATE TABLE api_tokens (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text NOT NULL,
    prefix       text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX api_tokens_user_id_idx ON api_tokens (user_id);

-- Append-only: the application role gets INSERT and SELECT only (see internal/migrate).
CREATE TABLE audit_logs (
    id             uuid PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    actor_user_id  uuid REFERENCES users (id),
    actor_type     text NOT NULL CHECK (actor_type IN ('user', 'token', 'system', 'anonymous')),
    actor_label    text NOT NULL DEFAULT '',
    action         text NOT NULL,
    object_type    text NOT NULL DEFAULT '',
    object_id      text NOT NULL DEFAULT '',
    outcome        text NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    ip             text NOT NULL DEFAULT '',
    correlation_id text NOT NULL DEFAULT '',
    details        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_logs_action_idx ON audit_logs (action, id DESC);

-- +goose Down
DROP TABLE audit_logs;
DROP TABLE api_tokens;
DROP TABLE sessions;
DROP TABLE identities;
DROP TABLE users;
DROP TABLE roles;
