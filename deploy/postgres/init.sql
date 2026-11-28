-- The gateway connects as a non-superuser so row-level security applies
-- (superusers and BYPASSRLS roles skip RLS entirely).
CREATE ROLE agentshield LOGIN PASSWORD 'agentshield-local-only' NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE agentshield OWNER agentshield;
