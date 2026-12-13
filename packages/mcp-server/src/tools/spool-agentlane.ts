/**
 * Native nano/spool Agent Lane MCP tools (`/api/agentlane/{schema,npl,sql}`).
 *
 * Isolated execution plane over nano/spool (`storage_backend: "nanostore"`,
 * `format: "nano-agentlane-native-schema/1"`, OCSF 1.10.0) with strictly
 * read-only DuckDB SQL over materialized OCSF views and piped nPL hunts.
 */

import {
  detectAgentLaneBackend,
  isNanoSpoolNativeSchema,
  NANO_SPOOL_OCSF_VERSION,
  NANO_SPOOL_SCHEMA_FORMAT,
  NANO_SPOOL_VIEWS,
  type NanosiemClient,
} from '@nano-rs/investigator-core';
import { bareStarRefusal } from './query-scope.js';
import { parseRelativeTime } from './search.js';
import { err, ok, type ToolResult } from './utils.js';

const DEFAULT_MCP_RESULT_LIMIT = 100;
const MAX_MCP_RESULT_LIMIT = 1_000;

const SPOOL_DUCKDB_DIALECT_RULES = [
  'Single read-only SELECT or WITH ... SELECT only against unqualified OCSF 1.10.0 views (ocsf_events, ocsf_process_activity, ocsf_authentication, ocsf_authorize_session, ocsf_network_activity, ocsf_http_activity, ocsf_dns_activity, ocsf_file_activity, ocsf_module_activity, ocsf_api_activity, ocsf_detection_finding, ocsf_registry_key_activity, ocsf_registry_value_activity).',
  'Never schema-qualify views (no main.ocsf_events) and never query legacy tables (events) or catalog schemas (system.*, information_schema.*, pg_catalog.*).',
  'Wrap dotted OCSF 1.10.0 column names in double quotes: "src_endpoint.ip", "dst_endpoint.ip", "device.hostname", "process.name", "process.cmd_line", "actor.user.name", "user.name".',
  'Authentication (3002, ocsf_authentication) and Authorize Session (3003, ocsf_authorize_session) place the account in "user.name".',
  'Process (1007), File (1001), Network (4001), HTTP (4002), DNS (4003), and API (6003) events place the initiating user in "actor.user.name".',
  'Extract unpromoted nested OCSF JSON attributes with DuckDB json_extract_string(raw_event_json, \'$.path.to.field\') — never ClickHouse JSONExtract*.',
  'Bucket timestamps with date_trunc(\'hour\', CAST("timestamp" AS TIMESTAMP)) or time_bucket(INTERVAL \'5 minutes\', CAST("timestamp" AS TIMESTAMP)) — never ClickHouse toStartOfInterval.',
  'No SQL comments (--, /* */, #), no multi-statement semicolons, no backticks, no dollar-quoted strings, and no external file/URL table functions (read_csv, read_parquet, httpfs).',
  'Always pass start_time/end_time to prune nano/spool hot and cold segments before DuckDB materialization, and include a LIMIT.',
];

function validateLimit(value: unknown, toolName: string): number {
  const limit = value === undefined ? DEFAULT_MCP_RESULT_LIMIT : value;
  if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1) {
    throw new Error(`${toolName} limit must be a positive integer.`);
  }
  if (limit > MAX_MCP_RESULT_LIMIT) {
    throw new Error(
      `${toolName} limit ${limit} exceeds the MCP safety ceiling of ${MAX_MCP_RESULT_LIMIT} rows. ` +
        'Narrow the query, aggregate first, or lower limit.',
    );
  }
  return limit;
}

function formatClientError(
  error: { code: string; message: string } | undefined,
  fallback: string,
): ToolResult {
  if (!error) return err(fallback);
  return err(`[${error.code}] ${error.message}`);
}

export const TOOLS = [
  {
    name: 'agentlane_schema',
    annotations: { readOnlyHint: true },
    description:
      'Discover the live nano/spool native Agent Lane schema (`GET /api/agentlane/schema`, `format: "nano-agentlane-native-schema/1"`, `storage_backend: "nanostore"`, OCSF 1.10.0). ' +
      'Call this FIRST before writing `agentlane_sql` or `agentlane_npl` queries on nano/spool: returns active `source_types` with event counts and time coverage, active OCSF 1.10.0 classes, ' +
      'materialized DuckDB views (`ocsf_events`, `ocsf_process_activity`, `ocsf_authentication`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_api_activity`, `ocsf_detection_finding`, etc.), ' +
      'promoted columns, active quota caps, and the ready-to-use `skill_pack` (`skill_markdown` + query examples). ' +
      'Also reports `sql_dialect` (`duckdb` on nano/spool vs `clickhouse` on ClickHouse Agent Lane) so queries match the connected backend.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        category: {
          type: 'string',
          description:
            'Optional case-insensitive filter on `promoted_columns` category (e.g. "Network", "Process", "Identity", "DNS", "HTTP", "Cloud/API", "Finding"). Omit to return all columns.',
        },
        include_columns: {
          type: 'boolean',
          description: 'Whether to include the `promoted_columns` catalog. Defaults to true.',
        },
        include_skill_pack: {
          type: 'boolean',
          description: 'Whether to include `skill_pack` (`skill_markdown` and query examples). Defaults to true.',
        },
      },
      required: [],
      additionalProperties: false,
    },
  },
  {
    name: 'agentlane_npl',
    annotations: { readOnlyHint: true },
    description:
      'Execute a piped OCSF 1.10.0 nPL query inside the isolated nano/spool Agent Lane pool (`POST /api/agentlane/npl`). ' +
      'Runs in a dedicated concurrency and QPM pool so automated agent queries never impact interactive SOC analysts; audit logs are excluded server-side. ' +
      'Call `agentlane_schema` first to discover active `source_types` and OCSF 1.10.0 classes. ' +
      'Scope first (source, class_uid, entity, or keyword); bare `*` aggregations over 4h are refused unless rollup-served (such as `* | stats count by source_type` or `* | stats count by metadata.log_source`) or `allow_bare_star=true`. ' +
      'Results are strictly bounded to at most 1000 rows and clamped by the token quota.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        query: {
          type: 'string',
          description: 'OCSF 1.10.0 piped nPL query (e.g. `class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | sort -count | head 25`).',
        },
        start_time: {
          type: 'string',
          description: 'Start of the search window. Relative ("-15m", "-24h", "-7d"), "now", or ISO 8601 timestamp. Defaults to "-24h".',
        },
        end_time: {
          type: 'string',
          description: 'End of the search window. Relative, "now", or ISO 8601 timestamp. Defaults to "now".',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: MAX_MCP_RESULT_LIMIT,
          description: `Maximum returned rows (1..${MAX_MCP_RESULT_LIMIT}, clamped to server quota.max_rows). Defaults to ${DEFAULT_MCP_RESULT_LIMIT}.`,
        },
        dataset: {
          type: 'string',
          enum: ['logs', 'signals', 'risk', 'spans', 'metrics'],
          description: 'Optional dataset selector (`logs`, `signals`, `risk`, `spans`, `metrics`).',
        },
        allow_bare_star: {
          type: 'boolean',
          description: 'Allow a bare `*` aggregation over more than 4h when explicitly requested across all sources.',
        },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
  {
    name: 'agentlane_sql',
    annotations: { readOnlyHint: true },
    description:
      'Execute a strictly read-only DuckDB `SELECT` or `WITH ... SELECT` query over materialized nano/spool OCSF 1.10.0 views (`POST /api/agentlane/sql`). ' +
      'Call `agentlane_schema` first to inspect active `views`, `promoted_columns`, `time_coverage`, and `quota` caps.\n\n' +
      'DUCKDB SANDBOX RULES (nano/spool — NOT ClickHouse):\n' +
      '- Query ONLY unqualified OCSF 1.10.0 views: `ocsf_events` or per-class views (`ocsf_process_activity`, `ocsf_authentication`, `ocsf_authorize_session`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_file_activity`, `ocsf_module_activity`, `ocsf_api_activity`, `ocsf_detection_finding`, `ocsf_registry_key_activity`, `ocsf_registry_value_activity`). Per-class views pre-prune segments faster.\n' +
      '- NEVER schema-qualify views (`main.ocsf_events` is rejected), NEVER reference ClickHouse `events` or `system.*` / `information_schema.*` tables.\n' +
      '- Wrap dotted OCSF 1.10.0 columns in double quotes: `"src_endpoint.ip"`, `"dst_endpoint.ip"`, `"device.hostname"`, `"process.name"`, `"process.cmd_line"`, `"actor.user.name"`, `"user.name"`.\n' +
      '- Identity placement: Authentication (`ocsf_authentication`) and Authorize Session (`ocsf_authorize_session`) use `"user.name"`; Process, File, Network, HTTP, DNS, and API views use `"actor.user.name"`.\n' +
      '- Extract unpromoted nested fields via DuckDB `json_extract_string(raw_event_json, \'$.path.to.field\')` (NOT ClickHouse `JSONExtract*`).\n' +
      '- Bucket time via `date_trunc(\'hour\', CAST("timestamp" AS TIMESTAMP))` or `time_bucket(INTERVAL \'5 minutes\', CAST("timestamp" AS TIMESTAMP))` (NOT ClickHouse `toStartOfInterval`).\n' +
      '- Single statement only; no DDL/DML, no SQL comments (`--`, `/* */`, `#`), no multi-statement `;`, no backticks, no `$` quoting, and no file/URL table functions (`read_csv`, `read_parquet`, `httpfs`).\n' +
      '- Always pass `start_time` / `end_time` (prunes nano/spool segments before materialization) and `LIMIT`. Audit logs are excluded server-side; querying `ocsf_detection_finding` requires `detections:view`.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        sql: {
          type: 'string',
          description:
            'Strictly read-only DuckDB `SELECT` or `WITH ... SELECT` against unqualified OCSF 1.10.0 views (e.g. `SELECT "process.name", "actor.user.name", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1, 2 ORDER BY execs DESC LIMIT 50`).',
        },
        start_time: {
          type: 'string',
          description: 'Start of the segment-pruning window. Relative ("-1h", "-24h", "-7d"), "now", or ISO 8601 timestamp. Defaults to "-24h".',
        },
        end_time: {
          type: 'string',
          description: 'End of the segment-pruning window. Relative, "now", or ISO 8601 timestamp. Defaults to "now".',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: MAX_MCP_RESULT_LIMIT,
          description: `Maximum returned rows (1..${MAX_MCP_RESULT_LIMIT}, clamped to server quota.max_rows). Defaults to ${DEFAULT_MCP_RESULT_LIMIT}.`,
        },
      },
      required: ['sql'],
      additionalProperties: false,
    },
  },
];

export async function handleSpoolAgentLaneTool(
  name: string,
  args: Record<string, unknown>,
  client: NanosiemClient,
): Promise<ToolResult> {
  try {
    switch (name) {
      case 'agentlane_schema': {
        const category = args.category as string | undefined;
        const includeColumns = (args.include_columns as boolean | undefined) ?? true;
        const includeSkillPack = (args.include_skill_pack as boolean | undefined) ?? true;

        const res = await client.getAgentLaneSchema();
        if (!res.success || !res.data) {
          if (res.error?.code === 'HTTP_404' || res.error?.code === 'NOT_AVAILABLE') {
            return err(
              `[${res.error.code}] Native nano/spool Agent Lane schema endpoint (/api/agentlane/schema) is not available on this deployment. ` +
                'For hosted Security Lake deployments use get_schema and lake_sql; for ClickHouse deployments use get_schema, search, and search_sql.',
            );
          }
          return formatClientError(res.error, 'Failed to load Agent Lane schema');
        }

        const rawData: unknown = res.data;
        const backend = detectAgentLaneBackend(rawData);
        if (!isNanoSpoolNativeSchema(rawData)) {
          const fallbackObj =
            rawData && typeof rawData === 'object' && !Array.isArray(rawData)
              ? (rawData as Record<string, unknown>)
              : { schema: rawData };
          return ok({
            ...fallbackObj,
            detected_backend: backend,
            sql_dialect: backend === 'clickhouse' ? 'clickhouse' : 'unknown',
          });
        }
        const data = rawData;

        const allColumns = Array.isArray(data.promoted_columns) ? data.promoted_columns : [];
        const categoryCounts = allColumns.reduce<Record<string, number>>((acc, col) => {
          acc[col.category] = (acc[col.category] ?? 0) + 1;
          return acc;
        }, {});
        const filteredColumns = category
          ? allColumns.filter((c) => c.category.toLowerCase() === category.toLowerCase())
          : allColumns;

        const views = Array.isArray(data.views) ? data.views : [];
        const allowedViews = views.length > 0
          ? views.map((v) => v.name)
          : [...NANO_SPOOL_VIEWS];

        const response: Record<string, unknown> = {
          format: data.format || NANO_SPOOL_SCHEMA_FORMAT,
          storage_backend: data.storage_backend,
          detected_backend: 'nanostore',
          ocsf_version: data.ocsf_version || NANO_SPOOL_OCSF_VERSION,
          sql_dialect: 'duckdb',
          generated_at: data.generated_at,
          endpoints: data.endpoints,
          total_segments: data.total_segments,
          total_rows: data.total_rows,
          store_generation: data.store_generation,
          time_coverage: data.time_coverage,
          active_source_types: data.active_source_types,
          active_classes: data.active_classes,
          views,
          allowed_views: allowedViews,
          all_categories: Object.entries(categoryCounts)
            .map(([cat, count]) => ({ name: cat, count }))
            .sort((a, b) => b.count - a.count),
          quota: data.quota,
          dialect_rules: SPOOL_DUCKDB_DIALECT_RULES,
        };

        if (includeColumns) {
          response.promoted_columns = filteredColumns;
          response.promoted_column_count = filteredColumns.length;
        }
        if (includeSkillPack && data.skill_pack) {
          response.skill_pack = data.skill_pack;
        }

        return ok(response);
      }

      case 'agentlane_npl': {
        const query = args.query as string;
        if (typeof query !== 'string' || !query.trim()) {
          return err('agentlane_npl requires a non-empty `query` string.');
        }
        const endTime = parseRelativeTime((args.end_time as string) ?? 'now');
        const startTime = parseRelativeTime((args.start_time as string) ?? '-24h');
        const limit = validateLimit(args.limit, 'agentlane_npl');
        const dataset = args.dataset as string | undefined;

        if (args.allow_bare_star !== true) {
          const refusal = bareStarRefusal(query, startTime, endTime, 'agentlane_npl');
          if (refusal) return err(refusal);
        }

        const res = await client.agentLaneNpl({
          query,
          time_range: { start: startTime, end: endTime },
          limit,
          ...(dataset ? { dataset } : {}),
        });

        if (!res.success || !res.data) {
          return formatClientError(res.error, 'Agent Lane nPL query failed');
        }

        return ok({
          ...res.data,
          time_range: { start: startTime, end: endTime },
        });
      }

      case 'agentlane_sql': {
        const sql = args.sql as string;
        if (typeof sql !== 'string' || !sql.trim()) {
          return err('agentlane_sql requires a non-empty `sql` string.');
        }
        const endTime = parseRelativeTime((args.end_time as string) ?? 'now');
        const startTime = parseRelativeTime((args.start_time as string) ?? '-24h');
        const limit = validateLimit(args.limit, 'agentlane_sql');

        const res = await client.agentLaneSql({
          sql,
          time_range: { start: startTime, end: endTime },
          limit,
        });

        if (!res.success || !res.data) {
          return formatClientError(res.error, 'Agent Lane DuckDB SQL query failed');
        }

        return ok({
          ...res.data,
          sql_dialect: res.data.storage_backend === 'nanostore' ? 'duckdb' : undefined,
          time_range: { start: startTime, end: endTime },
        });
      }

      default:
        return err(`Unknown nano/spool Agent Lane tool: ${name}`);
    }
  } catch (error) {
    return err(error instanceof Error ? error.message : String(error));
  }
}
