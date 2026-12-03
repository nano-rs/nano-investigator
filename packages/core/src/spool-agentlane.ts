/**
 * Native nano/spool Agent Lane types, backend detection, and error formatting.
 *
 * Matches the wire contract of `nanosiem-search` (`nano_ocsf::agentlane`,
 * `handlers::agentlane`, and `agentlane_gate`):
 *   - GET  /api/agentlane/schema  -> AgentLaneLiveSchema (`nano-agentlane-native-schema/1`)
 *   - POST /api/agentlane/npl     -> AgentLaneNplResponse
 *   - POST /api/agentlane/sql     -> AgentLaneSqlResponse (sandboxed DuckDB SQL over OCSF 1.10.0 views)
 */

import type { TimeRange } from './types.js';

export const NANO_SPOOL_SCHEMA_FORMAT = 'nano-agentlane-native-schema/1';
export const NANO_SPOOL_OCSF_VERSION = '1.10.0';
export const NANO_SPOOL_STORAGE_BACKEND = 'nanostore';

/** Canonical OCSF 1.10.0 DuckDB views exposed by the nano/spool native Agent Lane sandbox. */
export const NANO_SPOOL_VIEWS = [
  'ocsf_events',
  'ocsf_file_activity',
  'ocsf_module_activity',
  'ocsf_process_activity',
  'ocsf_detection_finding',
  'ocsf_authentication',
  'ocsf_authorize_session',
  'ocsf_network_activity',
  'ocsf_http_activity',
  'ocsf_dns_activity',
  'ocsf_api_activity',
  'ocsf_registry_key_activity',
  'ocsf_registry_value_activity',
] as const;

export type AgentLaneBackendKind = 'nanostore' | 'clickhouse' | 'lake' | 'unknown';

export interface AgentLaneQuota {
  tier_name: string;
  max_concurrent_queries: number;
  max_queries_per_minute: number;
  max_rows: number;
  timeout_secs: number;
  max_memory_mb: number;
  duckdb_threads: number;
  max_scan_rows: number;
}

export interface AgentLaneEndpoints {
  npl: string;
  sql: string;
  schema: string;
}

export interface LiveTimeCoverage {
  min_event_time_ms: number | null;
  max_event_time_ms: number | null;
  min_time: string | null;
  max_time: string | null;
}

export interface LiveSourceTypeInfo {
  source_type: string;
  row_count: number;
  segment_count: number;
  class_uids: number[];
  min_time: string | null;
  max_time: string | null;
}

export interface LiveOcsfClassInfo {
  class_uid: number;
  class_name: string;
  view_name: string;
  row_count: number;
  segment_count: number;
  ocsf_versions: string[];
  key_fields: string[];
}

export interface AgentLaneViewInfo {
  name: string;
  class_uid: number | null;
  description: string;
  row_count: number;
}

export interface AgentLaneColumnSpec {
  name: string;
  duckdb_type: string;
  category: string;
  description: string;
}

export interface AgentLaneQueryExample {
  title: string;
  mode: string;
  query: string;
  description: string;
}

export interface AgentLaneSkillPack {
  name: string;
  ocsf_version: string;
  skill_markdown: string;
  examples: AgentLaneQueryExample[];
}

/** Response payload for `GET /api/agentlane/schema` on nano/spool. */
export interface AgentLaneLiveSchema {
  format: string;
  storage_backend: string;
  ocsf_version: string;
  generated_at: string;
  endpoints: AgentLaneEndpoints;
  total_segments: number;
  total_rows: number;
  store_generation: number;
  time_coverage: LiveTimeCoverage;
  active_source_types: LiveSourceTypeInfo[];
  active_classes: LiveOcsfClassInfo[];
  views: AgentLaneViewInfo[];
  promoted_columns: AgentLaneColumnSpec[];
  quota: AgentLaneQuota;
  skill_pack: AgentLaneSkillPack;
}

/** Request payload for `POST /api/agentlane/npl`. */
export interface AgentLaneNplRequest {
  query: string;
  time_range?: TimeRange;
  limit?: number;
  dataset?: string;
}

/** Response payload for `POST /api/agentlane/npl`. */
export interface AgentLaneNplResponse {
  storage_backend: string;
  ocsf_version: string;
  results: Record<string, unknown>[];
  row_count: number;
  total_count: number;
  truncated: boolean;
  execution_time_ms: number;
  quota: AgentLaneQuota;
}

/** Request payload for `POST /api/agentlane/sql`. */
export interface AgentLaneSqlRequest {
  sql: string;
  time_range?: TimeRange;
  limit?: number;
}

/** Response payload for `POST /api/agentlane/sql`. */
export interface AgentLaneSqlResponse {
  storage_backend: string;
  ocsf_version: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  truncated: boolean;
  rows_scanned: number;
  segments_scanned: number;
  execution_time_ms: number;
  quota: AgentLaneQuota;
}

/** Structured error codes emitted by nano/spool Agent Lane data & control plane. */
export type AgentLaneErrorCode =
  | 'AGENTLANE_DISABLED'
  | 'AGENTLANE_LICENSE_SUSPENDED'
  | 'AGENTLANE_SQL_REJECTED'
  | 'AGENTLANE_IP_DENIED'
  | 'AGENTLANE_RATE_LIMITED'
  | 'AGENTLANE_POOL_BUSY'
  | 'AGENTLANE_QUERY_TIMEOUT'
  | 'AGENTLANE_BACKEND_UNAVAILABLE'
  | 'AGENTLANE_UNAVAILABLE'
  | 'allowlist_required';

const KNOWN_AGENTLANE_ERROR_CODES = new Set<string>([
  'AGENTLANE_DISABLED',
  'AGENTLANE_LICENSE_SUSPENDED',
  'AGENTLANE_SQL_REJECTED',
  'AGENTLANE_IP_DENIED',
  'AGENTLANE_RATE_LIMITED',
  'AGENTLANE_POOL_BUSY',
  'AGENTLANE_QUERY_TIMEOUT',
  'AGENTLANE_BACKEND_UNAVAILABLE',
  'AGENTLANE_UNAVAILABLE',
  'allowlist_required',
]);

/** Type guard for nano/spool native Agent Lane live schema documents. */
export function isNanoSpoolNativeSchema(value: unknown): value is AgentLaneLiveSchema {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const doc = value as Record<string, unknown>;
  return (
    doc.format === NANO_SPOOL_SCHEMA_FORMAT ||
    doc.storage_backend === NANO_SPOOL_STORAGE_BACKEND
  );
}

/** Classify the backend advertised by a schema or settings payload. */
export function detectAgentLaneBackend(value: unknown): AgentLaneBackendKind {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return 'unknown';
  const doc = value as Record<string, unknown>;
  if (
    doc.format === NANO_SPOOL_SCHEMA_FORMAT ||
    doc.storage_backend === NANO_SPOOL_STORAGE_BACKEND ||
    doc.topology === NANO_SPOOL_STORAGE_BACKEND
  ) {
    return 'nanostore';
  }
  if (
    doc.storage_backend === 'clickhouse' ||
    doc.topology === 'clickhouse' ||
    doc.dialect === 'clickhouse' ||
    doc.sql_dialect === 'clickhouse'
  ) {
    return 'clickhouse';
  }
  if (doc.storage_backend === 'lake' || doc.topology === 'lake') {
    return 'lake';
  }
  return 'unknown';
}

/**
 * Extract a known nano/spool Agent Lane error code from either:
 * - Data-plane envelope: `{ "error": { "code": "AGENTLANE_...", "message": "..." } }`
 * - Control-plane envelope: `{ "error": "allowlist_required", "message"?: "..." }`
 */
export function extractSpoolAgentLaneErrorCode(
  errorBody: Record<string, unknown>,
): AgentLaneErrorCode | undefined {
  const errField = errorBody.error;
  if (typeof errField === 'string' && KNOWN_AGENTLANE_ERROR_CODES.has(errField)) {
    return errField as AgentLaneErrorCode;
  }
  if (errField && typeof errField === 'object' && !Array.isArray(errField)) {
    const code = (errField as { code?: unknown }).code;
    if (typeof code === 'string' && KNOWN_AGENTLANE_ERROR_CODES.has(code)) {
      return code as AgentLaneErrorCode;
    }
  }
  const topCode = errorBody.code;
  if (typeof topCode === 'string' && KNOWN_AGENTLANE_ERROR_CODES.has(topCode)) {
    return topCode as AgentLaneErrorCode;
  }
  return undefined;
}

/**
 * Build an actionable error message for a nano/spool Agent Lane error code.
 * Preserves the server message and HTTP diagnostics while explaining the exact fix.
 */
export function formatSpoolAgentLaneError(
  code: AgentLaneErrorCode,
  serverMessage: string | undefined,
  opts?: { retryAfter?: string | null; diagnostics?: string[] },
): string {
  const retry = opts?.retryAfter?.trim();
  const base = serverMessage?.trim();

  let guidance: string;
  switch (code) {
    case 'AGENTLANE_DISABLED':
      guidance =
        'Agent Lane is disabled on this nano/spool instance. An administrator must enable it in Settings → Agent Lane (PUT /api/settings/agentlane with {"enabled": true}) with an active Enterprise license.';
      break;
    case 'AGENTLANE_LICENSE_SUSPENDED':
      guidance =
        'Agent Lane access is suspended due to license status. Restore or renew the nano/spool Enterprise license to re-enable Agent Lane queries.';
      break;
    case 'AGENTLANE_IP_DENIED':
      guidance =
        'This client IP is not permitted by the Agent Lane CIDR allowlist. Add the caller IP/CIDR to the nal_* token ip_allowlist or the installation allowlist in nano/spool Settings → Agent Lane (PUT /api/settings/agentlane/network).';
      break;
    case 'AGENTLANE_SQL_REJECTED':
      guidance =
        'nano/spool Agent Lane SQL runs inside a strictly read-only DuckDB sandbox: use a single SELECT or WITH ... SELECT against unqualified OCSF 1.10.0 views (ocsf_events, ocsf_process_activity, ocsf_authentication, ocsf_network_activity, ocsf_http_activity, ocsf_dns_activity, ocsf_api_activity, ocsf_detection_finding), double-quote dotted column names ("src_endpoint.ip"), and omit schema prefixes (no main.ocsf_events or system.*), SQL comments, multi-statement semicolons, backticks, file/table functions (read_csv, read_parquet, httpfs), or ClickHouse functions (JSONExtract*, toStartOfInterval).';
      break;
    case 'allowlist_required':
      guidance =
        'Minting an external Agent Lane nal_* token requires a non-empty CIDR allowlist (fail-closed). Configure at least one specific CIDR (0.0.0.0/0 is rejected) in nano/spool Settings → Agent Lane → Network allowlist (PUT /api/settings/agentlane/network) or supply a non-empty ip_allowlist on the token.';
      break;
    case 'AGENTLANE_RATE_LIMITED':
      guidance = retry
        ? `Agent Lane per-token QPM rate limit reached. Back off and wait ${retry}s before retrying.`
        : 'Agent Lane per-token QPM rate limit reached. Back off before retrying and stay within quota.max_queries_per_minute.';
      break;
    case 'AGENTLANE_POOL_BUSY':
      guidance = retry
        ? `Agent Lane concurrency pool is saturated. Wait ${retry}s and reduce concurrent queries to stay within quota.max_concurrent_queries.`
        : 'Agent Lane concurrency pool is saturated. Wait briefly and reduce parallel queries to stay within quota.max_concurrent_queries.';
      break;
    case 'AGENTLANE_QUERY_TIMEOUT':
      guidance =
        'Agent Lane query timed out. Narrow time_range, query a class-specific OCSF view (for example ocsf_process_activity or ocsf_authentication instead of ocsf_events), and add selective WHERE predicates and LIMIT.';
      break;
    case 'AGENTLANE_BACKEND_UNAVAILABLE':
      guidance =
        'Native nano/spool Agent Lane backend is inactive or unreachable. Confirm this deployment runs nano/spool (nanostore) and check /health.';
      break;
    case 'AGENTLANE_UNAVAILABLE':
      guidance =
        'Agent Lane control plane is temporarily unavailable (fail-closed). Retry shortly and verify nano/spool database connectivity.';
      break;
  }

  const parts: string[] = [];
  if (base && base.toLowerCase() !== code.toLowerCase()) {
    parts.push(base);
  }
  parts.push(guidance);

  const diag = opts?.diagnostics?.filter(Boolean) ?? [];
  const suffix = diag.length > 0 ? ` (${diag.join('; ')})` : '';
  return `${parts.join(' ')}${suffix}`;
}

/**
 * Append a DuckDB SQL migration hint when a nano/spool SQL execution error looks
 * like a ClickHouse-specific function or syntax mistake.
 */
export function appendDuckDbMigrationHint(message: string): string {
  const lower = message.toLowerCase();
  const hints: string[] = [];
  if (lower.includes('jsonextract')) {
    hints.push('Use DuckDB json_extract_string(raw_event_json, \'$.path.to.field\') instead of ClickHouse JSONExtract*.');
  }
  if (lower.includes('tostartofinterval') || lower.includes('tostartof')) {
    hints.push('Use DuckDB date_trunc(\'hour\', CAST("timestamp" AS TIMESTAMP)) or time_bucket(INTERVAL \'5 minutes\', CAST("timestamp" AS TIMESTAMP)) instead of ClickHouse toStartOfInterval.');
  }
  if (lower.includes('uniqexact') || /\buniq\b/.test(lower)) {
    hints.push('Use standard SQL COUNT(DISTINCT "column") instead of ClickHouse uniq/uniqExact.');
  }
  if (lower.includes('hastoken')) {
    hints.push('Use ILIKE or regexp_matches() in DuckDB SQL instead of ClickHouse hasToken.');
  }
  if (lower.includes('binder error') && lower.includes('not found in from clause')) {
    hints.push('Wrap dotted OCSF 1.10.0 columns in double quotes (for example "src_endpoint.ip", "actor.user.name", "user.name") and call agentlane_schema to inspect promoted columns.');
  }
  if (hints.length === 0) return message;
  return `${message} Hint (nano/spool DuckDB SQL): ${hints.join(' ')}`;
}
