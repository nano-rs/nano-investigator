---
name: nano-spool-agentlane
description: >-
  Use when investigating or threat-hunting against a nano/spool deployment (`storage_backend: "nanostore"`,
  `format: "nano-agentlane-native-schema/1"`, OCSF 1.10.0) over the native Agent Lane tools
  (`agentlane_schema`, `agentlane_npl`, `agentlane_sql`). Enforces OCSF 1.10.0 field placement,
  DuckDB SQL idioms over materialized `ocsf_*` views, strict read-only sandbox rules, and clean
  handling of nano/spool error codes (`AGENTLANE_DISABLED`, `AGENTLANE_SQL_REJECTED`,
  `AGENTLANE_IP_DENIED`, `allowlist_required`).
---

# nano/spool Native Agent Lane (OCSF 1.10.0 & DuckDB SQL)

**Principle: on nano/spool, always discover the live inventory with `agentlane_schema` first, write OCSF 1.10.0 paths only, and use DuckDB SQL over unqualified `ocsf_*` views — never ClickHouse SQL.**

## Step 1 — Discover Live Inventory First

Call `agentlane_schema` (`GET /api/agentlane/schema`) before querying:
- Confirms `format: "nano-agentlane-native-schema/1"`, `storage_backend: "nanostore"`, `ocsf_version: "1.10.0"`, and `sql_dialect: "duckdb"`.
- Lists `active_source_types` with event counts and time coverage, `active_classes`, materialized `views`, `promoted_columns`, active `quota` caps, and `skill_pack.skill_markdown`.
- Never guess source types or columns when `agentlane_schema` gives the exact live catalog.

## Step 2 — Choose nPL vs DuckDB SQL

- Use `agentlane_npl` (`POST /api/agentlane/npl`) for fast piped OCSF 1.10.0 hunts (`stats`, `timechart`, `table`, `where`, `sort`, `head`).
- Use `agentlane_sql` (`POST /api/agentlane/sql`) for multi-column analytical DuckDB `SELECT` / `WITH ... SELECT` queries, joins across OCSF views, or nested JSON extraction via `json_extract_string(raw_event_json, '$.path')`.
- Both endpoints run in the isolated Agent Lane pool and always exclude `audit` logs server-side.

## DuckDB SQL Sandbox Rules (nano/spool)

1. **Unqualified views only**: Query `ocsf_events` or per-class views (`ocsf_process_activity`, `ocsf_file_activity`, `ocsf_module_activity`, `ocsf_detection_finding`, `ocsf_authentication`, `ocsf_authorize_session`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_api_activity`, `ocsf_registry_key_activity`, `ocsf_registry_value_activity`). Per-class views pre-prune segments faster.
2. **Never schema-qualify or query ClickHouse/system tables**: `main.ocsf_events`, `events`, `system.*`, `information_schema.*`, and `pg_catalog.*` are rejected with `AGENTLANE_SQL_REJECTED`.
3. **Double-quote dotted OCSF 1.10.0 columns**: `"src_endpoint.ip"`, `"dst_endpoint.ip"`, `"device.hostname"`, `"process.name"`, `"process.cmd_line"`, `"actor.user.name"`, `"user.name"`, `"query.hostname"`.
4. **Class-aware identity**:
   - Authentication (`ocsf_authentication`, 3002) and Authorize Session (`ocsf_authorize_session`, 3003) store the account in `"user.name"`.
   - Process (1007), File (1001), Network (4001), HTTP (4002), DNS (4003), and API (6003) store the initiating user in `"actor.user.name"`.
5. **DuckDB functions (NOT ClickHouse)**:
   - Unpromoted JSON: `json_extract_string(raw_event_json, '$.path.to.field')` (never `JSONExtract*`).
   - Time bucketing: `date_trunc('hour', CAST("timestamp" AS TIMESTAMP))` or `time_bucket(INTERVAL '5 minutes', CAST("timestamp" AS TIMESTAMP))` (never `toStartOfInterval`).
   - Distinct counts: `COUNT(DISTINCT "device.hostname")` (never `uniqExact`).
6. **Strictly read-only**: Single `SELECT` / `WITH ... SELECT` only. No DDL/DML, no SQL comments (`--`, `/* */`, `#`), no multi-statement `;`, no backticks, no `$` quoting, and no file/URL functions (`read_csv`, `read_parquet`, `httpfs`).
7. **Always pass `start_time`/`end_time` and `LIMIT`** to prune nano/spool segments and stay within `quota.max_rows`.

## Templates

```sql
-- Top process executions by executable & actor (OCSF 1007)
SELECT "process.name", "actor.user.name", COUNT(*) AS execs
FROM ocsf_process_activity
GROUP BY 1, 2
ORDER BY execs DESC
LIMIT 50

-- Failed authentications by hour (OCSF 3002)
SELECT date_trunc('hour', CAST("timestamp" AS TIMESTAMP)) AS hour_utc,
       "user.name", "src_endpoint.ip", COUNT(*) AS failures
FROM ocsf_authentication
WHERE status_id = 2
GROUP BY 1, 2, 3
ORDER BY failures DESC
LIMIT 50

-- Unpromoted JSON attribute extraction
SELECT json_extract_string(raw_event_json, '$.metadata.product.name') AS product,
       COUNT(*) AS events
FROM ocsf_events
GROUP BY 1
ORDER BY events DESC
LIMIT 25
```

Note: remove `--` comment lines before passing SQL to `agentlane_sql` (SQL comments are rejected by the sandbox).

## Error Codes & Actionable Remediation

| Code | Meaning | Remediation |
|---|---|---|
| `AGENTLANE_DISABLED` | Agent Lane disabled in administrator settings | Enable in nano/spool Settings → Agent Lane (`PUT /api/settings/agentlane` with `{"enabled": true}`) and confirm Enterprise license. |
| `AGENTLANE_IP_DENIED` | Caller IP outside CIDR allowlist | Add caller IP/CIDR to the `nal_*` token `ip_allowlist` or Settings → Agent Lane → Network allowlist (`PUT /api/settings/agentlane/network`). |
| `AGENTLANE_SQL_REJECTED` | Sandbox validation failed | Fix SQL: single unqualified `SELECT`/`WITH`, no comments, no `main.*`/`system.*`/`events`, no file functions, double-quoted dotted columns. |
| `allowlist_required` | External `nal_*` mint refused with empty allowlist | Configure at least one specific CIDR (not `0.0.0.0/0`) on the install or token allowlist before minting. |
| `AGENTLANE_RATE_LIMITED` / `AGENTLANE_POOL_BUSY` | QPM or concurrency ceiling hit | Back off per `Retry-After` and reduce parallel queries. |

## Related skills
- `case-temporal-scoping` — expand lead-up and follow-up windows cleanly.
- `entity-baseline-comparison` — compare entity behavior against historical baseline.
- `benign-business-ruleout` — rule out legitimate admin/business activity before a TP call.
