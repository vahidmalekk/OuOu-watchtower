-- +goose Up
-- An AI provider's opinion on something a scanner reported. At most one per subject; asking again
-- replaces it. It is a note beside the finding: it never changes a finding's state or triage.
--   kind 'finding':  a row of vulnerabilities (a Nuclei finding, or one raised from Nmap's checks)
--   kind 'services': a host's Nmap service scan (host_profiles.port_services)
CREATE TABLE ai_reviews (
    id               uuid PRIMARY KEY,
    kind             text NOT NULL CHECK (kind IN ('finding', 'services')),
    project_id       uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    vulnerability_id uuid REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    asset_id         uuid REFERENCES assets (id) ON DELETE CASCADE,
    state            text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'RUNNING', 'DONE', 'FAILED')),
    -- finding: likely_real | likely_false_positive | needs_manual_check; services: attention | nothing_notable
    verdict          text NOT NULL DEFAULT '',
    content          text NOT NULL DEFAULT '',
    error            text NOT NULL DEFAULT '',
    provider         text NOT NULL DEFAULT '',
    model            text NOT NULL DEFAULT '',
    input_tokens     integer,
    output_tokens    integer,
    requested_by     uuid REFERENCES users (id) ON DELETE SET NULL,
    requested_at     timestamptz NOT NULL DEFAULT now(),
    lease_until      timestamptz,
    finished_at      timestamptz,
    CHECK ((kind = 'finding' AND vulnerability_id IS NOT NULL AND asset_id IS NULL)
        OR (kind = 'services' AND asset_id IS NOT NULL AND vulnerability_id IS NULL))
);
CREATE UNIQUE INDEX ai_reviews_finding_key ON ai_reviews (vulnerability_id) WHERE kind = 'finding';
CREATE UNIQUE INDEX ai_reviews_services_key ON ai_reviews (asset_id) WHERE kind = 'services';
CREATE INDEX ai_reviews_waiting_idx ON ai_reviews (requested_at) WHERE state IN ('PENDING', 'RUNNING');
CREATE INDEX ai_reviews_requester_idx ON ai_reviews (requested_by, requested_at);

-- +goose Down
DROP TABLE ai_reviews;
