export const SQL_GUIDE_URI = 'nano://sql-guide';
export const SQL_GUIDE_RESOURCE = {
  uri: SQL_GUIDE_URI,
  name: 'SQL & Agent Lane Query Guide',
  description: 'Query guide for nano/spool native Agent Lane (DuckDB SQL / OCSF 1.10.0), hosted Security Lake (lake_sql), and ClickHouse deployments',
  mimeType: 'text/markdown',
};

export const SPOOL_SKILL_PACK_URI = 'nano://agentlane/skill-pack';
export const SPOOL_SKILL_PACK_RESOURCE = {
  uri: SPOOL_SKILL_PACK_URI,
  name: 'nano/spool Agent Lane Skill Pack (OCSF 1.10.0)',
  description: 'Live nano/spool OCSF 1.10.0 Skill Pack (skill_markdown) when connected to nano/spool, or static DuckDB SQL + OCSF 1.10.0 reference when offline',
  mimeType: 'text/markdown',
};

export const SPOOL_SKILL_PACK_STATIC_CONTENT = `# nano/spool Native Agent Lane (OCSF 1.10.0 / DuckDB SQL)

Call \`agentlane_schema\` (\`GET /api/agentlane/schema\`) first to retrieve the live \`nano-agentlane-native-schema/1\` inventory (\`active_source_types\`, \`active_classes\`, materialized DuckDB \`views\`, \`promoted_columns\`, \`quota\`, and \`skill_pack.skill_markdown\`).

## Endpoints & Tools
- \`agentlane_schema\` (\`GET /api/agentlane/schema\`) — Live inventory, views, columns, quotas, and Skill Pack.
- \`agentlane_npl\` (\`POST /api/agentlane/npl\`) — Fast piped OCSF 1.10.0 nPL hunts inside the isolated Agent Lane pool (audit logs excluded).
- \`agentlane_sql\` (\`POST /api/agentlane/sql\`) — Strictly read-only DuckDB \`SELECT\` / \`WITH ... SELECT\` over materialized OCSF 1.10.0 views.

## Materialized DuckDB Views (Unqualified Names Only)
- \`ocsf_events\` — Unified view of all RBAC-permitted OCSF 1.10.0 events
- \`ocsf_process_activity\` (1007), \`ocsf_file_activity\` (1001), \`ocsf_module_activity\` (1005)
- \`ocsf_detection_finding\` (2004 — requires \`detections:view\`)
- \`ocsf_authentication\` (3002), \`ocsf_authorize_session\` (3003)
- \`ocsf_network_activity\` (4001), \`ocsf_http_activity\` (4002), \`ocsf_dns_activity\` (4003)
- \`ocsf_api_activity\` (6003)
- \`ocsf_registry_key_activity\` (201001), \`ocsf_registry_value_activity\` (201002)

Prefer per-class views so nano/spool pre-prunes hot and cold segments before DuckDB materialization.

## DuckDB SQL Idioms & Sandbox Rules
1. **Quote dotted OCSF 1.10.0 columns with double quotes**: \`"src_endpoint.ip"\`, \`"dst_endpoint.ip"\`, \`"device.hostname"\`, \`"process.name"\`, \`"process.cmd_line"\`, \`"actor.user.name"\`, \`"user.name"\`, \`"query.hostname"\`.
2. **Class-aware identity**: Authentication (\`ocsf_authentication\`, 3002) and Authorize Session (\`ocsf_authorize_session\`, 3003) store the account in \`"user.name"\`.
   Process, File, Network, HTTP, DNS, and API views store the initiating user in \`"actor.user.name"\`.
3. **Unpromoted JSON attributes**: Use DuckDB \`json_extract_string(raw_event_json, '$.path.to.field')\` — never ClickHouse \`JSONExtract*\`.
4. **Time bucketing**: Use \`date_trunc('hour', CAST("timestamp" AS TIMESTAMP))\` or \`time_bucket(INTERVAL '5 minutes', CAST("timestamp" AS TIMESTAMP))\` — never ClickHouse \`toStartOfInterval\`.
5. **Strict sandbox**: Single \`SELECT\` or \`WITH ... SELECT\` only. No schema prefixes (never \`main.ocsf_events\`), no legacy \`events\` table, no \`system.*\` or \`information_schema.*\`, no SQL comments (\`--\`, \`/* */\`, \`#\`), no multi-statement \`;\`, no backticks, no \`$\` quoting, and no file/URL table functions (\`read_csv\`, \`read_parquet\`, \`httpfs\`). Always pass \`start_time\`/\`end_time\` and \`LIMIT\`.

## Examples
\`\`\`sql
SELECT "process.name", "actor.user.name", COUNT(*) AS execs
FROM ocsf_process_activity
GROUP BY 1, 2
ORDER BY execs DESC
LIMIT 50
\`\`\`

\`\`\`sql
SELECT date_trunc('hour', CAST("timestamp" AS TIMESTAMP)) AS hour_utc,
       "user.name", "src_endpoint.ip", COUNT(*) AS failures
FROM ocsf_authentication
WHERE status_id = 2
GROUP BY 1, 2, 3
ORDER BY failures DESC
LIMIT 50
\`\`\`
`;

export const SQL_GUIDE_CONTENT = `# SQL & Agent Lane Query Guide

Choose the SQL dialect and tool matching the connected deployment:

## 1. nano/spool Native Agent Lane (\`storage_backend: "nanostore"\`, OCSF 1.10.0, DuckDB SQL)
Call \`agentlane_schema\` (\`GET /api/agentlane/schema\`) first to inspect \`format: "nano-agentlane-native-schema/1"\`, \`active_source_types\`, materialized DuckDB \`views\`, \`promoted_columns\`, \`quota\`, and \`skill_pack.skill_markdown\`.
- Use \`agentlane_npl\` for fast piped OCSF 1.10.0 queries and \`agentlane_sql\` for read-only DuckDB \`SELECT\` / \`WITH ... SELECT\` analytics inside the isolated Agent Lane pool.
- Query ONLY unqualified OCSF 1.10.0 views: \`ocsf_events\` or per-class views (\`ocsf_process_activity\`, \`ocsf_authentication\`, \`ocsf_authorize_session\`, \`ocsf_network_activity\`, \`ocsf_http_activity\`, \`ocsf_dns_activity\`, \`ocsf_file_activity\`, \`ocsf_module_activity\`, \`ocsf_api_activity\`, \`ocsf_detection_finding\`, \`ocsf_registry_key_activity\`, \`ocsf_registry_value_activity\`).
- Wrap dotted OCSF 1.10.0 columns in double quotes (\`"src_endpoint.ip"\`, \`"process.cmd_line"\`, \`"actor.user.name"\`, \`"user.name"\`).
- Extract unpromoted fields via \`json_extract_string(raw_event_json, '$.path.to.field')\` and bucket time via \`date_trunc('hour', CAST("timestamp" AS TIMESTAMP))\` or \`time_bucket(INTERVAL '5 minutes', CAST("timestamp" AS TIMESTAMP))\`.
- NEVER use ClickHouse-specific constructs on nano/spool: no \`JSONExtract*\`, no \`toStartOfInterval\`, no \`uniqExact\`, no \`events\` table, no schema-qualified \`main.ocsf_events\`, no \`system.*\` / \`information_schema.*\`, no comments, no multi-statement \`;\`, and no \`read_csv\`/\`read_parquet\`/\`httpfs\`.
- Always pass \`start_time\`/\`end_time\` (for segment pruning) and \`LIMIT\`. Audit logs are excluded server-side.

## 2. Hosted Security Lake (\`lake_sql\` + guarded cell tools)
Use lake_sql for sealed-hour investigations and search (nPL) for recent unsealed events. Omit sql on lake_sql to discover authorized tables. Use a single authorized table and WHERE {window}; do not add your own time predicate or a subquery.
Read get_schema for canonical OCSF fields. Never assume legacy database tables, JSON storage layouts or aggregate functions exist.
Examples (nPL):
actor.user.name="admin" | stats count by device.hostname | sort -count | head 20
src_endpoint.ip="192.0.2.1" | table time, dst_endpoint.ip, dst_endpoint.port
Supply start_time and end_time. Results are bounded to 1000 rows. Aggregate before returning data, and sort before head for meaningful top-N results.
Use bounded lake_sql to inspect prevalence and IOC ingest stamps first, labeled prevalence at ingest time (stamp). Heavy cell tools are narrow exceptions: prevalence only for current counts or unstamped (65535) artifacts already found; risk_scores for a specific suspicious entity; resolve_identity at the event timestamp; lookup for a specific current snapshot question. Each requires a one-sentence reason, explicit entities (max 10), default 24 h and cap 7 d unless widen_reason. Echo the effective window. Budgets: 6/API key/rolling hour, 30/tenant/UTC day, one concurrent/tool/tenant; back off on budget without retry.

## 3. ClickHouse Deployments (\`search_sql\` / ClickHouse Agent Lane)
\`search_sql\` remains available for ClickHouse deployments that support it, subject to \`search:sql\` permission. Call \`get_schema\` first and use only the ClickHouse tables and SQL dialect advertised by that deployment — do not mix ClickHouse SQL with nano/spool DuckDB views.
`;
