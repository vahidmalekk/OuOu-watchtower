-- +goose Up
-- assetfinder was integrated and removed again on 2026-12-08 (it added nothing over Subfinder and
-- crt.sh). Its traces are deleted so that no page refers to a tool that no longer exists. Assets it
-- reported are kept; they stay attributed to the other tools that also found them.
DELETE FROM project_tools WHERE tool_id = 'assetfinder';
DELETE FROM tool_status WHERE tool_id = 'assetfinder';
DELETE FROM tool_executions WHERE tool_id = 'assetfinder';
DELETE FROM asset_sources WHERE tool_id = 'assetfinder';
DELETE FROM observations WHERE tool_id = 'assetfinder';
DELETE FROM tools WHERE id = 'assetfinder';

-- +goose Down
SELECT 1;
