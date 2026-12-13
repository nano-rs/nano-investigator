/**
 * Backend-aware OCSF 1.10.0 + DuckDB SQL guidance for MCP prompts.
 *
 * When connected to nano/spool (`storage_backend === "nanostore"` /
 * `format === "nano-agentlane-native-schema/1"`), teaches OCSF 1.10.0 fields
 * and DuckDB SQL idioms over materialized `ocsf_*` views without ClickHouse
 * assumptions. When connected to ClickHouse, preserves ClickHouse compatibility.
 */

import {
  detectAgentLaneBackend,
  isNanoSpoolNativeSchema,
  NANO_SPOOL_OCSF_VERSION,
  NANO_SPOOL_SCHEMA_FORMAT,
  type AgentLaneBackendKind,
  type AgentLaneLiveSchema,
} from '@nano-rs/investigator-core';

export interface PromptBackendContext {
  backend?: AgentLaneBackendKind;
  schema?: AgentLaneLiveSchema | null;
}

export function resolvePromptBackend(
  args: Record<string, string | undefined>,
  context?: PromptBackendContext,
): AgentLaneBackendKind {
  const explicit = args.backend?.trim().toLowerCase();
  if (explicit === 'nanostore' || explicit === 'spool' || explicit === 'nano/spool') {
    return 'nanostore';
  }
  if (explicit === 'clickhouse') return 'clickhouse';
  if (explicit === 'lake' || explicit === 'hosted') return 'lake';
  if (context?.schema && isNanoSpoolNativeSchema(context.schema)) return 'nanostore';
  if (context?.schema) return detectAgentLaneBackend(context.schema);
  return context?.backend ?? 'unknown';
}

/** Detailed OCSF 1.10.0 + DuckDB SQL guidance for nano/spool (`nanostore`). */
export function buildSpoolDuckDbGuidance(schema?: AgentLaneLiveSchema | null): string {
  const lines: string[] = [
    `NANO/SPOOL NATIVE AGENT LANE (storage_backend: nanostore, format: ${schema?.format ?? NANO_SPOOL_SCHEMA_FORMAT}, OCSF ${schema?.ocsf_version ?? NANO_SPOOL_OCSF_VERSION}, DuckDB SQL):`,
    '- Call `agentlane_schema` first to inspect live `active_source_types`, active OCSF 1.10.0 classes, materialized DuckDB views, promoted columns, quota caps, and `skill_pack.skill_markdown`.',
    '- Use `agentlane_npl` for fast piped OCSF 1.10.0 hunts and `agentlane_sql` for strictly read-only DuckDB `SELECT` / `WITH ... SELECT` analytics. Audit logs are always excluded server-side.',
    '- Query ONLY unqualified OCSF 1.10.0 views: `ocsf_events` or per-class views (`ocsf_process_activity`, `ocsf_file_activity`, `ocsf_module_activity`, `ocsf_detection_finding`, `ocsf_authentication`, `ocsf_authorize_session`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_api_activity`, `ocsf_registry_key_activity`, `ocsf_registry_value_activity`). Prefer per-class views for faster segment pruning.',
    '- Wrap dotted OCSF 1.10.0 column names in double quotes in DuckDB SQL: `"src_endpoint.ip"`, `"dst_endpoint.ip"`, `"device.hostname"`, `"process.name"`, `"process.cmd_line"`, `"actor.user.name"`, `"user.name"`, `"query.hostname"`, `"http_request.url.hostname"`, `"api.operation"`.',
    '- Identity placement: Authentication (`ocsf_authentication`, 3002) and Authorize Session (`ocsf_authorize_session`, 3003) put the account in `"user.name"`.',
    '- Process (1007), File (1001), Network (4001), HTTP (4002), DNS (4003), and API (6003) put the initiating user in `"actor.user.name"`.',
    '- Compare OCSF 1.10.0 enums by integer code: `status_id` (1 Success, 2 Failure), `disposition_id` (1 Allowed, 2 Blocked), `action_id` (1 Allowed, 2 Denied), `logon_type_id` (2 Interactive, 3 Network, 8 Cleartext, 10 Remote Interactive), `rcode_id` (0 NoError, 3 NXDomain).',
    '- DuckDB SQL idioms: extract unpromoted nested attributes via `json_extract_string(raw_event_json, \'$.path.to.field\')`, bucket time via `date_trunc(\'hour\', CAST("timestamp" AS TIMESTAMP))` or `time_bucket(INTERVAL \'5 minutes\', CAST("timestamp" AS TIMESTAMP))`, and count uniques via `COUNT(DISTINCT "device.hostname")`.',
    '- Sandbox constraints: single `SELECT` / `WITH ... SELECT` only; NO schema-qualified names (never `main.ocsf_events`), NO legacy `events` table, NO `system.*` / `information_schema.*`, NO ClickHouse functions (`JSONExtract*`, `toStartOfInterval`, `uniqExact`), NO SQL comments (`--`, `/* */`, `#`), NO multi-statement `;`, NO backticks, and NO file/URL table functions (`read_csv`, `read_parquet`, `httpfs`). Always supply `start_time`/`end_time` and `LIMIT`.',
  ];

  if (schema && isNanoSpoolNativeSchema(schema)) {
    if (schema.time_coverage?.min_time && schema.time_coverage?.max_time) {
      lines.push(
        `- Live store coverage: ${schema.time_coverage.min_time} .. ${schema.time_coverage.max_time} (${schema.total_rows} rows across ${schema.total_segments} segments).`,
      );
    }
    if (schema.active_source_types?.length) {
      const topSources = schema.active_source_types
        .slice(0, 12)
        .map((st) => `${st.source_type} (${st.row_count})`)
        .join(', ');
      lines.push(`- Live active source_types: ${topSources}.`);
    }
    if (schema.active_classes?.length) {
      const classSummary = schema.active_classes
        .slice(0, 12)
        .map((c) => `${c.view_name} [class ${c.class_uid}: ${c.row_count} rows]`)
        .join(', ');
      lines.push(`- Live OCSF 1.10.0 views with data: ${classSummary}.`);
    }
    if (schema.quota) {
      lines.push(
        `- Active quota (${schema.quota.tier_name}): max_rows=${schema.quota.max_rows}, max_concurrent_queries=${schema.quota.max_concurrent_queries}, max_queries_per_minute=${schema.quota.max_queries_per_minute}, timeout_secs=${schema.quota.timeout_secs}s.`,
      );
    }
  }

  return lines.join('\n');
}

/** ClickHouse-compatible SQL guidance when connected to a ClickHouse Agent Lane. */
export function buildClickHouseGuidance(): string {
  return [
    'CLICKHOUSE AGENT LANE BACKEND (storage_backend: clickhouse):',
    '- Prefer `search` (nPL) with canonical OCSF field paths first; use `search_sql` (requires `search:sql`) or the ClickHouse Agent Lane when analytical SQL is needed.',
    '- Call `get_schema` before writing ClickHouse SQL to verify active columns and tables on this deployment.',
    '- Do not assume nano/spool DuckDB materialized views (`ocsf_events`, `ocsf_process_activity`) or `json_extract_string(raw_event_json, ...)` exist on a ClickHouse backend.',
  ].join('\n');
}

/** Select backend-appropriate query guidance for MCP prompts. */
export function buildBackendQueryGuidance(
  backend: AgentLaneBackendKind | undefined,
  schema?: AgentLaneLiveSchema | null,
): string {
  if (backend === 'nanostore' || (schema && isNanoSpoolNativeSchema(schema))) {
    return buildSpoolDuckDbGuidance(schema);
  }
  if (backend === 'clickhouse') {
    return buildClickHouseGuidance();
  }
  return [
    'BACKEND QUERY ROUTING (nano/spool vs hosted lake vs ClickHouse):',
    '- On nano/spool (`storage_backend: "nanostore"`, `format: "nano-agentlane-native-schema/1"`, OCSF 1.10.0): call `agentlane_schema` first, then run `agentlane_npl` or `agentlane_sql` using DuckDB SQL over unqualified views (`ocsf_events`, `ocsf_process_activity`, `ocsf_authentication`, `ocsf_network_activity`, `ocsf_http_activity`, `ocsf_dns_activity`, `ocsf_api_activity`, `ocsf_detection_finding`) with double-quoted dotted columns (`"src_endpoint.ip"`), `json_extract_string(raw_event_json, \'$.path\')`, and `date_trunc` / `time_bucket` — never ClickHouse `JSONExtract*`, `toStartOfInterval`, `main.ocsf_events`, or `system.*`.',
    '- On hosted Security Lake: use `lake_sql` for sealed hours (`WHERE {window}`) and `search` for recent unsealed hours.',
    '- On ClickHouse deployments: verify tables and dialect with `get_schema` before using `search_sql`.',
  ].join('\n');
}

export const AGENTLANE_INVESTIGATE_PROMPT = {
  name: 'agentlane_investigate',
  description:
    'Investigate or threat-hunt on nano/spool native Agent Lane using OCSF 1.10.0 fields, `agentlane_schema`, `agentlane_npl`, and sandboxed DuckDB `agentlane_sql` (also supports ClickHouse backend mode).',
  arguments: [
    {
      name: 'goal',
      description: 'Investigation or hunt objective (e.g., "failed logons and lateral movement from 198.51.100.42")',
      required: true,
    },
    {
      name: 'time_range',
      description: 'Relative lookback or ISO 8601 window (default: "-24h")',
      required: false,
    },
    {
      name: 'backend',
      description: 'Optional backend hint: "nanostore" (nano/spool DuckDB SQL, default), "clickhouse", or "lake"',
      required: false,
    },
  ],
};

export function getAgentLaneInvestigatePrompt(
  args: Record<string, string | undefined>,
  context?: PromptBackendContext,
): {
  description: string;
  messages: Array<{ role: 'user'; content: { type: 'text'; text: string } }>;
} {
  const goal = args.goal ?? 'Investigate recent security activity';
  const timeRange = args.time_range ?? '-24h';
  const explicitOrDetected = resolvePromptBackend(args, context);
  const backend: AgentLaneBackendKind = explicitOrDetected === 'unknown' ? 'nanostore' : explicitOrDetected;
  const backendGuidance = buildBackendQueryGuidance(backend, context?.schema);

  const workflow =
    backend === 'clickhouse'
      ? `## Workflow (ClickHouse Agent Lane)
1. Call \`get_schema\` and \`get_source_types\` to discover available fields and sources.
2. Start with scoped \`search\` (nPL) over \`${timeRange}\` using canonical OCSF field paths.
3. Use \`search_sql\` only when nPL cannot express the query, matching the ClickHouse schema returned by \`get_schema\`.
4. Present findings with explicit time bounds, evidence rows, and next-step recommendations.`
      : `## Workflow (nano/spool Native Agent Lane — OCSF 1.10.0)
1. **Discover live inventory**: Call \`agentlane_schema\` first to read \`active_source_types\`, \`active_classes\`, materialized DuckDB \`views\`, \`time_coverage\`, \`quota\`, and \`skill_pack.skill_markdown\`.
2. **Scope with nPL**: Run targeted OCSF 1.10.0 queries via \`agentlane_npl\` over \`${timeRange}\` (e.g. \`class_uid=3002 status_id=2 | stats count by user.name, src_endpoint.ip | sort -count | head 25\`).
3. **Analyze with DuckDB SQL**: Use \`agentlane_sql\` over unqualified views (\`ocsf_events\` or per-class views like \`ocsf_process_activity\`, \`ocsf_authentication\`, \`ocsf_network_activity\`, \`ocsf_http_activity\`, \`ocsf_dns_activity\`, \`ocsf_api_activity\`, \`ocsf_detection_finding\`) with explicit \`start_time\`/\`end_time\` and \`LIMIT\`.
   - Example process summary:
     \`SELECT "process.name", "actor.user.name", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1, 2 ORDER BY execs DESC LIMIT 50\`
   - Example failed auth burst by hour:
     \`SELECT date_trunc('hour', CAST("timestamp" AS TIMESTAMP)) AS hr, "user.name", "src_endpoint.ip", COUNT(*) AS failures FROM ocsf_authentication WHERE status_id = 2 GROUP BY 1, 2, 3 ORDER BY failures DESC LIMIT 50\`
   - Example nested unpromoted field:
     \`SELECT json_extract_string(raw_event_json, '$.metadata.product.name') AS product, COUNT(*) AS cnt FROM ocsf_events GROUP BY 1 ORDER BY cnt DESC LIMIT 25\`
4. **Handle Agent Lane errors cleanly**: If \`AGENTLANE_DISABLED\`, \`AGENTLANE_IP_DENIED\`, \`AGENTLANE_SQL_REJECTED\`, or \`allowlist_required\` occurs, report the exact actionable remediation without retrying blindly.
5. **Present findings**: Echo the absolute time window, list key entities and evidence rows, note any truncation or quota caps, and recommend next steps.`;

  return {
    description: `Agent Lane investigation (${backend}): ${goal}`,
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `${backendGuidance}

Investigation goal: ${goal}
Requested lookback: ${timeRange}

${workflow}`,
        },
      },
    ],
  };
}
