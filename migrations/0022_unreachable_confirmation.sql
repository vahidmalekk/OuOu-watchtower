-- +goose Up
-- A port that a port scan does not find, or a web server that does not answer, is not reported as
-- closed or gone on the strength of one scan: a host that is briefly unreachable, or that blocks the
-- scanner for a while, would be reported as closed and, one scan later, as opened again. The rule is
-- the one a hostname already follows in DNS: the change is reported after the project's "inactive
-- after" number of completed scans in a row that did not find the port or get an answer.
--
-- port_misses: port number -> scans in a row that did not find a port which was open before.
-- http_misses: scans in a row in which a host that answered before did not answer.
ALTER TABLE host_profiles
    ADD COLUMN port_misses jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN http_misses integer NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE host_profiles DROP COLUMN port_misses, DROP COLUMN http_misses;
