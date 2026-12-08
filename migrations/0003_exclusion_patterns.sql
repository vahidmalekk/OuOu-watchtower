-- +goose Up
-- Exclusions can be name patterns with "*" (for example review-*), not only exact domains.
ALTER TABLE scope_exclusions DROP CONSTRAINT scope_exclusions_kind_check;
ALTER TABLE scope_exclusions ADD CONSTRAINT scope_exclusions_kind_check CHECK (kind IN ('domain', 'ip', 'cidr', 'pattern'));

-- +goose Down
DELETE FROM scope_exclusions WHERE kind = 'pattern';
ALTER TABLE scope_exclusions DROP CONSTRAINT scope_exclusions_kind_check;
ALTER TABLE scope_exclusions ADD CONSTRAINT scope_exclusions_kind_check CHECK (kind IN ('domain', 'ip', 'cidr'));
