import { executeAgentTool, type AgentToolName, type AgentToolResponse } from './agent-lane.js';
import {
  appendDuckDbMigrationHint,
  detectAgentLaneBackend,
  extractSpoolAgentLaneErrorCode,
  formatSpoolAgentLaneError,
  isNanoSpoolNativeSchema,
  type AgentLaneBackendKind,
  type AgentLaneLiveSchema,
  type AgentLaneNplRequest,
  type AgentLaneNplResponse,
  type AgentLaneSqlRequest,
  type AgentLaneSqlResponse,
} from './spool-agentlane.js';
import { createHash, randomUUID } from "node:crypto";
/**
 * nano API client for SOC operations
 *
 * Handles communication with both the main API (port 3000) and search service (port 3002)
 */

import type {
  // Search
  SearchRequest,
  SearchResponse,
  RawSqlRequest,
  FieldStatsRequest,
  FieldStatsResponse,
  FieldValuesRequest,
  FieldValuesResponse,
  UdmFieldsResponse,
  SavedSearch,
  CreateSavedSearchRequest,
  CreateSharedSearchRequest,
  CreateSharedSearchResponse,
  // Alerts
  Alert,
  AlertCounts,
  AlertsListParams,
  // Cases
  CaseFullResponse,
  CaseListResponse,
  CaseWallEntry,
  CaseStats,
  RelatedCaseSummary,
  CreateCaseRequest,
  UpdateCaseRequest,
  CaseFilter,
  AddAlertToCaseRequest,
  AddWallEntryRequest,
  ChangeCaseStatusRequest,
  MergeCasesRequest,
  LinkNotebookRequest,
  MergeNotebookIntoCaseRequest,
  MergeNotebookIntoCaseResponse,
  CaseWithDetails,
  // Notebooks
  NotebookWithOwner,
  NotebookEntry,
  NotebookReference,
  CreateNotebookRequest,
  UpdateNotebookRequest,
  AddEntryRequest,
  AddReferenceRequest,
  ShareNotebookRequest,
  NotebookListParams,
  // Detections
  DetectionRule,
  DetectionMatchesResponse,
  // Prevalence
  PrevalenceData,
  BulkPrevalenceRequest,
  BulkPrevalenceResponse,
  ArtifactListResponse,
  RareArtifactsQuery,
  NewArtifactsQuery,
  // Risk
  RiskOverviewResponse,
  RiskEntitiesResponse,
  RiskEntitiesQuery,
  EntityActivityResponse,
  ClearEntityRiskRequest,
  ClearRiskResponse,
  // Enrichment
  IpLookupResult,
  // MITRE
  MitreCoverage,
  // Audit
  AuditLogResponse,
  AuditLogQuery,
  // System
  HealthStatus,
  OrgContext,
  // Parsers / Log Sources
  LogSource,
  NewLogSource,
  UpdateLogSource,
  VrlValidationResult,
  ParserTestResult,
  TestVrlRequest,
  TestVrlLiveRequest,
  LiveTestResult,
  DeploymentResult,
  LogSourceDeployment,
  LogSourceDraftStatus,
  LogSourceHealth,
  SourceConfiguration,
  SourceConfigTypeInfo,
  ListSourceConfigsParams,
  RoutingRule,
  NewRoutingRule,
  CheckReachabilityRequest,
  ReachabilityResult,
  NewSourceConfiguration,
  Credential,
  NewCredential,
  ListParserRepositoriesResponse,
  RepositoryParser,
  ListRepositoryParsersParams,
  ImportParserRequest,
  ImportParserResponse,
  ParserSyncStartResponse,
  // Dashboards
  Dashboard,
  DashboardSummary,
  CreateDashboardRequest,
  UpdateDashboardRequest,
  PanelQueryRequest,
  PanelQueryResponse,
  // Hunt recon
  SaveHuntProfileRequest,
  ProposeHuntDraftsRequest,
  // SOAR
  SoarSettings,
  SoarPacks,
  SoarConnection,
  SoarConnections,
  SoarCreateConnection,
  SoarUpdateConnection,
  SoarTestResult,
  SoarRunRequest,
  SoarRun,
  SoarRuns,
  SoarRunDetail,
  SoarRunDetailQuery,
  SoarApproval,
  SoarApprovals,
  SoarApprovalQuery,
  SoarFlow,
  SoarFlows,
  SoarCreateFlow,
  SoarUpdateFlow,
  SoarFlowValidation,
  SoarRunFlow,
  SoarDeleted,
} from './types.js';

export interface NanosiemClientConfig {
  apiUrl: string;
  searchUrl?: string;
  /** Dedicated nano/spool native Agent Lane URL (defaults to searchUrl, then apiUrl). */
  agentLaneUrl?: string;
  /** API key (`X-API-Key`), or a `nal_*` / JWT bearer token. */
  apiKey?: string;
  /** Explicit bearer token (`Authorization: Bearer ...`), e.g. JWT or `nal_*` token. */
  bearerToken?: string;
  /** Dedicated Agent Lane bearer token (`nal_*` or JWT) used on `/api/agentlane/*`. */
  agentLaneToken?: string;
  timeout?: number;
  /** Open core omits enterprise cases and notebooks. */
  deployment?: 'hosted' | 'open-core';
}

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export class NanosiemClient {
  private agentSession = `nano-investigator/0.3.0; session=${randomUUID()}`;
  private apiUrl: string;
  private searchUrl: string;
  private agentLaneUrl: string;
  private apiKey: string;
  private bearerToken?: string;
  private agentLaneToken?: string;
  private timeout: number;
  private deployment?: 'hosted' | 'open-core';
  private detectedBackend: AgentLaneBackendKind;
  private cachedSpoolSchema: AgentLaneLiveSchema | null = null;

  constructor(config: NanosiemClientConfig) {
    this.apiUrl = config.apiUrl.replace(/\/$/, '');
    this.searchUrl = config.searchUrl?.replace(/\/$/, '') || this.apiUrl;
    this.agentLaneUrl = config.agentLaneUrl?.replace(/\/$/, '') || this.searchUrl;
    for (const base of [this.apiUrl, this.searchUrl, this.agentLaneUrl]) {
      const url = new URL(base);
      if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
        throw new Error('API URLs must be HTTP(S) base URLs without credentials, query or fragment.');
      }
    }
    this.apiKey = config.apiKey?.trim() ?? '';
    this.bearerToken = config.bearerToken?.trim() || undefined;
    this.agentLaneToken = config.agentLaneToken?.trim() || undefined;
    this.timeout = config.timeout ?? 60000;
    this.deployment = config.deployment ?? (new URL(this.apiUrl).hostname === 'us.nano.rs' ? 'hosted' : undefined);
    this.detectedBackend = this.deployment === 'hosted' ? 'lake' : 'unknown';
  }

  /** Storage backend detected from Agent Lane schema or health probes (`nanostore`, `clickhouse`, `lake`, `unknown`). */
  getDetectedBackend(): AgentLaneBackendKind {
    return this.detectedBackend;
  }

  /** Last live schema returned by `GET /api/agentlane/schema` on nano/spool, if fetched. */
  getCachedSpoolSchema(): AgentLaneLiveSchema | null {
    return this.cachedSpoolSchema;
  }

  private stripBearerPrefix(value: string): string {
    return value.trim().replace(/^Bearer\s+/i, '');
  }

  private isNalToken(value: string | undefined): boolean {
    if (!value) return false;
    return this.stripBearerPrefix(value).startsWith('nal_');
  }

  /** True when the client is configured exclusively with a `nal_*` Agent Lane bearer token. */
  isAgentLaneOnlyToken(): boolean {
    const configured = [this.bearerToken, this.apiKey, this.agentLaneToken].filter(
      (value): value is string => Boolean(value),
    );
    return configured.length > 0 && configured.every((value) => this.isNalToken(value));
  }

  private isBearerCredential(value: string): boolean {
    const trimmed = value.trim();
    return (
      /^Bearer\s+/i.test(trimmed) ||
      trimmed.startsWith('nal_') ||
      /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(trimmed)
    );
  }

  private formatBearer(value: string): string {
    return `Bearer ${this.stripBearerPrefix(value)}`;
  }

  private authHeadersFor(isAgentLanePath: boolean): Record<string, string> {
    if (isAgentLanePath && this.agentLaneToken) {
      return { Authorization: this.formatBearer(this.agentLaneToken) };
    }
    if (this.bearerToken) {
      if (isAgentLanePath || !this.isNalToken(this.bearerToken)) {
        return { Authorization: this.formatBearer(this.bearerToken) };
      }
    }
    if (this.apiKey) {
      if (this.isBearerCredential(this.apiKey)) {
        if (isAgentLanePath || !this.isNalToken(this.apiKey)) {
          return { Authorization: this.formatBearer(this.apiKey) };
        }
      } else {
        return { 'X-API-Key': this.apiKey };
      }
    }
    // Never fall back to sending agentLaneToken (or nal_* tokens) on non-Agent-Lane paths.
    return {};
  }

  /** The five bounded agent lane tools, shared by MCP and Desktop pivt. */
  async agentTool(name: AgentToolName, args: Record<string, unknown>): Promise<ApiResponse<AgentToolResponse>> {
    return executeAgentTool((method, path, body, opts) => this.request(method, path, body, opts), name, args, this.agentSession);
  }

  /** Encode a path segment to prevent path traversal */
  private encodeId(id: string): string {
    return encodeURIComponent(id);
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    opts?: {
      useSearchUrl?: boolean;
      useAgentLaneUrl?: boolean;
      originOnly?: boolean;
      agent?: string;
      query?: Record<string, string | number | boolean | undefined>;
      /**
       * Per-call override of the client timeout. For endpoints whose own
       * server-side budget exceeds the 60s default — aborting at 60s would
       * report a timeout for work the server was still going to finish.
       */
      timeoutMs?: number;
    }
  ): Promise<ApiResponse<T>> {
    if (this.deployment === 'open-core' && /^\/api\/(cases|notebooks|risk|entities|threat-intel|soar)(?:\/|$)/.test(path)) {
      return { success: false, error: { code: 'NOT_AVAILABLE', message: 'This feature is not available in open core (cases, notebooks, risk, entity context, tenant threat intelligence and SOAR require hosted enterprise). Use alerts, search and prevalence for investigation.' } };
    }
    if (this.deployment === 'hosted' && path === '/api/search/sql') {
      return { success: false, error: { code: 'NOT_AVAILABLE', message: 'Raw SQL is not available for hosted tenants. Use search with nPL and canonical OCSF fields.' } };
    }
    if (this.deployment === 'hosted' && method !== 'GET' && (
      path === '/api/cases' || path === '/api/notebooks'
      || /^\/api\/cases\/[^/]+(?:\/(?:status|assign|wall|notebook))?$/.test(path)
      || /^\/api\/notebooks\/[^/]+$/.test(path))) {
      return { success: false, error: { code: 'NOT_AVAILABLE', message: 'This hosted operation requires an interactive tenant session. API keys cannot perform it; use the nano UI.' } };
    }
    if (this.deployment === 'hosted' && path.startsWith('/api/source-configurations') && method !== 'GET') {
      return { success: false, error: { code: 'NOT_AVAILABLE', message: 'Source transports and routing rules are managed by the platform for hosted tenants. Use hosted source onboarding in nano.' } };
    }
    if (this.deployment === 'hosted' && path === '/api/settings/organizational-context') {
      return { success: false, error: { code: 'NOT_AVAILABLE', message: 'Organizational context is not available through this hosted API. Supply investigation context explicitly.' } };
    }
    const controller = new AbortController();
    const timeout = opts?.timeoutMs ?? this.timeout;
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    const isAgentLanePath = !opts?.originOnly && (
      Boolean(opts?.useAgentLaneUrl) || path === '/api/agentlane' || path.startsWith('/api/agentlane/')
    );
    const baseUrl = opts?.originOnly
      ? new URL(this.apiUrl).origin
      : isAgentLanePath
        ? this.agentLaneUrl
        : opts?.useSearchUrl
          ? this.searchUrl
          : this.apiUrl;

    let url = `${baseUrl}${path}`;
    if (opts?.query) {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(opts.query)) {
        if (value !== undefined) {
          params.set(key, String(value));
        }
      }
      const qs = params.toString();
      if (qs) url += `?${qs}`;
    }

    try {
      const response = await fetch(url, {
        method,
        headers: {
          ...(opts?.agent ? { 'X-Nano-Agent': opts.agent } : {}),
          'Content-Type': 'application/json',
          ...this.authHeadersFor(isAgentLanePath),
          'User-Agent': 'curl/8.0.0 nano-investigator',
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: 'error',
        signal: controller.signal,
      });

      if (!response.ok) {
        const parsedErrorBody: unknown = await response.json().catch(() => ({}));
        const errorBody =
          parsedErrorBody !== null &&
          typeof parsedErrorBody === 'object' &&
          !Array.isArray(parsedErrorBody)
            ? parsedErrorBody as Record<string, unknown>
            : {};
        const requestId = response.headers.get('x-request-id');
        const cloudflareRay = response.headers.get('cf-ray');
        const retryAfter = response.headers.get('retry-after');
        const diagnostics = [
          `HTTP ${response.status}`,
          requestId ? `request_id=${requestId}` : undefined,
          cloudflareRay ? `cf_ray=${cloudflareRay}` : undefined,
        ].filter((value): value is string => value !== undefined);
        const unavailable = errorBody.error === 'route_not_available';
        const spoolCode = extractSpoolAgentLaneErrorCode(errorBody);
        const nestedMessage =
          typeof errorBody.error === 'object' && errorBody.error !== null && !Array.isArray(errorBody.error)
            ? (errorBody.error as { message?: string }).message
            : undefined;
        const serverMessage = unavailable
          ? 'This endpoint is not available for hosted tenants'
          : nestedMessage ||
            (typeof errorBody.message === 'string' ? errorBody.message : undefined) ||
            response.statusText;
        const retryAfterSecs = retryAfter && /^\d+$/.test(retryAfter.trim())
          ? Number.parseInt(retryAfter.trim(), 10)
          : undefined;
        if (spoolCode) {
          return {
            success: false,
            error: {
              code: spoolCode,
              message: formatSpoolAgentLaneError(spoolCode, serverMessage, { retryAfter, diagnostics }),
              details: {
                ...errorBody,
                agentlane_code: spoolCode,
                http_status: response.status,
                ...(retryAfterSecs !== undefined ? { retry_after_secs: retryAfterSecs } : {}),
                ...(requestId ? { request_id: requestId } : {}),
                ...(cloudflareRay ? { cloudflare_ray: cloudflareRay } : {}),
              },
            },
          };
        }
        return {
          success: false,
          error: {
            code: unavailable ? 'NOT_AVAILABLE' : `HTTP_${response.status}`,
            message: `${serverMessage} (${diagnostics.join('; ')})`,
            details: {
              ...errorBody,
              http_status: response.status,
              ...(retryAfterSecs !== undefined ? { retry_after_secs: retryAfterSecs } : {}),
              ...(requestId ? { request_id: requestId } : {}),
              ...(cloudflareRay ? { cloudflare_ray: cloudflareRay } : {}),
            },
          },
        };
      }

      // Handle 204 No Content
      if (response.status === 204) {
        return { success: true, data: undefined as T };
      }

      const data = (await response.json()) as T;
      return { success: true, data };
    } catch (error) {
      clearTimeout(timeoutId);

      if (error instanceof Error && error.name === 'AbortError') {
        return {
          success: false,
          error: {
            code: 'TIMEOUT',
            message: `Request timed out after ${timeout}ms`,
          },
        };
      }

      return {
        success: false,
        error: {
          code: 'NETWORK_ERROR',
          message: error instanceof Error ? error.message : 'Unknown error',
        },
      };
    } finally {
      clearTimeout(timeoutId);
    }
  }

  /** Fixed, read-only ingestion routes shared with desktop and nanodac. */
  async readIngestion(path: string): Promise<ApiResponse<unknown>> {
    const segment = '(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|(?:[a-z_]{1,63}_)?[0-7][0-9a-hjkmnp-tv-z]{25})';
    const catalogPath = '[a-zA-Z0-9_%.-]+';
    const allowed = [
      /^\/api\/log-sources$/,
      /^\/api\/log-sources\/(pipe-inputs|ingest-endpoint|ingest-credentials)$/,
      new RegExp(`^/api/log-sources/${segment}/(draft-status|versions|health|pipe-inputs|pipe-capabilities|rollouts\\?limit=50)$`),
      new RegExp(`^/api/log-sources/ingest-credentials/${segment}/activity\\?hours=24$`),
      /^\/api\/(pull-sources|source-onboarding)$/,
      /^\/api\/marketplace\/collectors(?:\/[a-z0-9_-]{1,128})?$/,
      /^\/api\/parser-repositories$/,
      new RegExp(`^/api/parser-repositories/${segment}/sync/status$`),
      new RegExp(`^/api/parser-repositories/${segment}/parsers(?:\\?limit=\\d+&offset=\\d+(?:&search=[^#]*)?|/by-path/${catalogPath})$`),
    ];
    if (path.includes('..') || !allowed.some((pattern) => pattern.test(path))) {
      return { success: false, error: { code: 'INVALID_ROUTE', message: 'Unsupported ingestion read route.' } };
    }
    // Cache-bust GETs because the local conduit can cache across API keys.
    return this.request('GET', path + (path.includes('?') ? '&' : '?') + '_=' + Date.now());
  }

  /** Opaque binding for reviewed releases; never expose the configured credential. */
  ingestionWorkspaceIdentity(): string {
    const credential = this.apiKey || this.bearerToken || this.agentLaneToken || '';
    return createHash('sha256').update(JSON.stringify([this.apiUrl, credential])).digest('hex');
  }

  /** Only supported pipeline lifecycle mutations, using the configured workspace/key. */
  async writeIngestion(path: string, method: 'POST' | 'PUT', body?: unknown): Promise<ApiResponse<unknown>> {
    const segment = '(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|(?:[a-z_]{1,63}_)?[0-7][0-9a-hjkmnp-tv-z]{25})';
    const valid = method === 'PUT'
      ? new RegExp(`^/api/log-sources/${segment}$`).test(path)
      : path === '/api/log-sources' || path === '/api/log-sources/validate-vrl'
        || new RegExp(`^/api/log-sources/${segment}/(?:pipe-preview|publish|versions/[1-9][0-9]{0,9}/revert)$`).test(path);
    if (!valid || path.includes('..')) return { success: false, error: { code: 'INVALID_ROUTE', message: 'Unsupported pipeline write route.' } };
    return this.request(method, path, body);
  }

  // ==================== Search (→ search service) ====================

  private checkedSearchResult(data: SearchResponse, limit: number): ApiResponse<SearchResponse> {
    if (!data || !Array.isArray(data.results)) {
      return { success: false, error: { code: 'INVALID_RESPONSE', message: 'Search returned neither result rows nor a valid job envelope.' } };
    }
    let metadataSeen = false;
    const count = data.results.reduce((count, row) => {
      if (!metadataSeen && row && Object.prototype.hasOwnProperty.call(row, '_display_type')) {
        metadataSeen = true;
        return count;
      }
      return count + 1;
    }, 0);
    if (count > limit) return { success: false, error: { code: 'RESULT_LIMIT', message: `Search result withheld: returned ${count} rows above the requested ${limit}. Narrow the query and sort before head ${limit}; no partial results returned.` } };
    return { success: true, data };
  }

  /** Resolve inline or durable results without ever exporting an unbounded result. */
  private async executeSearch(path: string, req: SearchRequest | RawSqlRequest): Promise<ApiResponse<SearchResponse>> {
    const limit = req.limit ?? 100;
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      return { success: false, error: { code: 'RESULT_LIMIT', message: 'Search limit must be an integer from 1 to 1000.' } };
    }
    const started = Date.now();
    const submitted = await this.request<SearchResponse | { job_id: string; status: string }>(
      'POST', path, { ...req, limit, ...(path === '/api/search' ? { async_mode: true } : {}) }, { useSearchUrl: true });
    if (!submitted.success) return { success: false, error: submitted.error };
    if (!submitted.data) return { success: false, error: { code: 'INVALID_RESPONSE', message: 'Search returned no result or job envelope.' } };
    if (!('job_id' in submitted.data) || typeof submitted.data.job_id !== 'string') return this.checkedSearchResult(submitted.data as SearchResponse, limit);
    const jobId = submitted.data.job_id;
    while (Date.now() - started < this.timeout) {
      const polled = await this.request<{
        status: string; result?: SearchResponse; error?: string;
        durable_result?: { rows: number; pages: number; has_more: boolean };
      }>('GET', `/api/search/jobs/${this.encodeId(jobId)}`, undefined, {
        useSearchUrl: true, timeoutMs: Math.max(1, this.timeout - (Date.now() - started)),
      });
      if (!polled.success) return { success: false, error: polled.error };
      const job = polled.data;
      if (!job) break;
      if (['failed', 'cancelled'].includes(job.status)) {
        return { success: false, error: { code: 'SEARCH_JOB_FAILED', message: `Search job ${jobId} ${job.status}: ${job.error ?? 'no results available'}` } };
      }
      if (job.status === 'completed') {
        if (job.result) return this.checkedSearchResult(job.result, limit);
        const summary = job.durable_result;
        if (!summary || !Number.isSafeInteger(summary.rows) || !Number.isSafeInteger(summary.pages)
          || summary.rows < 0 || summary.pages < 0 || summary.rows > limit || summary.pages > limit) {
          return { success: false, error: { code: 'RESULT_LIMIT', message: `Search job ${jobId} result withheld: invalid or oversized result manifest. Narrow the query and sort before head ${limit}.` } };
        }
        const rows: Record<string, unknown>[] = [];
        for (let page = 0; page < summary.pages; page++) {
          const remaining = this.timeout - (Date.now() - started);
          if (remaining <= 0) break;
          const response = await this.request<{ page: number; pages: number; total_rows: number; row_offset: number; rows: Record<string, unknown>[] }>(
            'GET', `/api/search/jobs/${this.encodeId(jobId)}/results/${page}`, undefined,
            { useSearchUrl: true, timeoutMs: remaining });
          if (!response.success) return { success: false, error: response.error };
          const part = response.data;
          if (!part || part.page !== page || part.pages !== summary.pages || part.total_rows !== summary.rows
            || part.row_offset !== rows.length || !Array.isArray(part.rows) || rows.length + part.rows.length > limit) {
            return { success: false, error: { code: 'RESULT_LIMIT', message: 'Search result withheld: inconsistent or oversized durable page. Narrow the query; no partial rows returned.' } };
          }
          rows.push(...part.rows);
        }
        if (rows.length !== summary.rows) break;
        return { success: true, data: { results: rows, total_count: summary.rows, execution_time_ms: Date.now() - started,
          fields: [], job_id: jobId, has_more: summary.has_more } };
      }
      await new Promise((resolve) => setTimeout(resolve, Math.min(250, Math.max(0, this.timeout - (Date.now() - started)))));
    }
    return { success: false, error: { code: 'TIMEOUT', message: `Search job ${jobId} did not finish within ${this.timeout}ms. No partial results returned. Narrow the query or inspect the job in nano.` } };
  }

  async search(req: SearchRequest): Promise<ApiResponse<SearchResponse>> {
    if (req.source_type !== undefined) {
      return { success: false, error: { code: 'INVALID_ARGUMENT', message: 'The lake search API does not accept source_type. Put a metadata.log_source filter in the query before aggregation.' } };
    }
    if (this.isAgentLaneOnlyToken()) {
      const res = await this.agentLaneNpl({
        query: req.query,
        time_range: req.time_range,
        limit: req.limit,
      });
      if (!res.success || !res.data) {
        return { success: false, error: res.error };
      }
      return {
        success: true,
        data: {
          results: res.data.results,
          total_count: res.data.total_count,
          execution_time_ms: res.data.execution_time_ms,
          fields: [],
          has_more: res.data.truncated,
        },
      };
    }
    return this.executeSearch('/api/search', { ...req, table_view: req.table_view ?? true,
      skip_field_stats: req.skip_field_stats ?? true, skip_histogram: req.skip_histogram ?? true });
  }

  async searchSql(req: RawSqlRequest): Promise<ApiResponse<SearchResponse>> {
    if (this.isAgentLaneOnlyToken()) {
      const res = await this.agentLaneSql({
        sql: req.sql,
        time_range: req.time_range,
        limit: req.limit,
      });
      if (!res.success || !res.data) {
        return { success: false, error: res.error };
      }
      return {
        success: true,
        data: {
          results: res.data.rows,
          total_count: res.data.row_count,
          execution_time_ms: res.data.execution_time_ms,
          fields: [],
          has_more: res.data.truncated,
          column_order: res.data.columns,
        },
      };
    }
    return this.executeSearch('/api/search/sql', req);
  }

  // ==================== Native nano/spool Agent Lane (→ agentLaneUrl / searchUrl) ====================

  /**
   * Fetch live OCSF 1.10.0 schema, active source types, DuckDB views, promoted columns,
   * quota caps, and Agent Skill Pack from `GET /api/agentlane/schema`.
   */
  async getAgentLaneSchema(): Promise<ApiResponse<AgentLaneLiveSchema>> {
    const res = await this.request<AgentLaneLiveSchema>('GET', '/api/agentlane/schema', undefined, {
      useAgentLaneUrl: true,
      agent: this.agentSession,
    });
    if (res.success && res.data) {
      const kind = detectAgentLaneBackend(res.data);
      if (isNanoSpoolNativeSchema(res.data)) {
        this.detectedBackend = 'nanostore';
        this.cachedSpoolSchema = res.data;
      } else if (kind !== 'unknown') {
        this.detectedBackend = kind;
      }
    }
    return res;
  }

  /**
   * Execute a piped OCSF 1.10.0 nPL query inside the isolated nano/spool Agent Lane pool
   * (`POST /api/agentlane/npl`). Audit logs are always excluded server-side.
   */
  async agentLaneNpl(req: AgentLaneNplRequest): Promise<ApiResponse<AgentLaneNplResponse>> {
    const query = typeof req.query === 'string' ? req.query.trim() : '';
    if (!query) {
      return { success: false, error: { code: 'INVALID_ARGUMENT', message: 'Agent Lane nPL query must not be empty.' } };
    }
    const limit = req.limit ?? 100;
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      return { success: false, error: { code: 'RESULT_LIMIT', message: 'Agent Lane nPL limit must be an integer from 1 to 1000.' } };
    }
    const payload: AgentLaneNplRequest = {
      query,
      limit,
      ...(req.time_range ? { time_range: req.time_range } : {}),
      ...(req.dataset ? { dataset: req.dataset } : {}),
    };
    const res = await this.request<AgentLaneNplResponse>('POST', '/api/agentlane/npl', payload, {
      useAgentLaneUrl: true,
      agent: this.agentSession,
    });
    if (!res.success) return res;
    if (!res.data || !Array.isArray(res.data.results)) {
      return { success: false, error: { code: 'INVALID_RESPONSE', message: 'Agent Lane nPL returned an invalid response envelope.' } };
    }
    if (res.data.results.length > limit) {
      return {
        success: false,
        error: {
          code: 'RESULT_LIMIT',
          message: `Agent Lane nPL result withheld: returned ${res.data.results.length} rows above the requested ${limit}. Narrow the query and sort before head ${limit}; no partial results returned.`,
        },
      };
    }
    if (res.data.storage_backend === 'nanostore') {
      this.detectedBackend = 'nanostore';
    }
    return res;
  }

  /**
   * Execute a strictly read-only DuckDB `SELECT` / `WITH ... SELECT` query over materialized
   * nano/spool OCSF 1.10.0 views (`POST /api/agentlane/sql`).
   */
  async agentLaneSql(req: AgentLaneSqlRequest): Promise<ApiResponse<AgentLaneSqlResponse>> {
    const sql = typeof req.sql === 'string' ? req.sql.trim() : '';
    if (!sql) {
      return { success: false, error: { code: 'INVALID_ARGUMENT', message: 'Agent Lane SQL query must not be empty.' } };
    }
    const limit = req.limit ?? 100;
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      return { success: false, error: { code: 'RESULT_LIMIT', message: 'Agent Lane SQL limit must be an integer from 1 to 1000.' } };
    }
    const payload: AgentLaneSqlRequest = {
      sql,
      limit,
      ...(req.time_range ? { time_range: req.time_range } : {}),
    };
    const res = await this.request<AgentLaneSqlResponse>('POST', '/api/agentlane/sql', payload, {
      useAgentLaneUrl: true,
      agent: this.agentSession,
    });
    if (!res.success) {
      if (res.error && res.error.code !== 'AGENTLANE_SQL_REJECTED') {
        return {
          success: false,
          error: {
            ...res.error,
            message: appendDuckDbMigrationHint(res.error.message),
          },
        };
      }
      return res;
    }
    if (!res.data || !Array.isArray(res.data.rows)) {
      return { success: false, error: { code: 'INVALID_RESPONSE', message: 'Agent Lane SQL returned an invalid response envelope.' } };
    }
    if (res.data.rows.length > limit) {
      return {
        success: false,
        error: {
          code: 'RESULT_LIMIT',
          message: `Agent Lane SQL result withheld: returned ${res.data.rows.length} rows above the requested ${limit}. Add or tighten LIMIT ${limit}; no partial results returned.`,
        },
      };
    }
    if (res.data.storage_backend === 'nanostore') {
      this.detectedBackend = 'nanostore';
    }
    return res;
  }

  async explainQuery(query: string, timeRange: { start: string; end: string }): Promise<ApiResponse<{ sql: string; explanation?: string }>> {
    return this.request<{ sql: string; explanation?: string }>('POST', '/api/search/explain', {
      query,
      time_range: timeRange,
    }, { useSearchUrl: true });
  }

  async getFieldValues(req: FieldValuesRequest): Promise<ApiResponse<FieldValuesResponse>> {
    return this.request<FieldValuesResponse>('POST', '/api/search/field-values', req, { useSearchUrl: true });
  }

  async getFieldStats(req: FieldStatsRequest): Promise<ApiResponse<FieldStatsResponse>> {
    return this.request<FieldStatsResponse>('POST', '/api/search/field-stats', req, { useSearchUrl: true });
  }

  // ==================== Saved Searches (→ search service) ====================

  async listSavedSearches(): Promise<ApiResponse<SavedSearch[]>> {
    return this.request<SavedSearch[]>('GET', '/api/search/saved', undefined, { useSearchUrl: true });
  }

  async getSavedSearch(id: string): Promise<ApiResponse<SavedSearch>> {
    return this.request<SavedSearch>('GET', `/api/search/saved/${this.encodeId(id)}`, undefined, { useSearchUrl: true });
  }

  async createSavedSearch(req: CreateSavedSearchRequest): Promise<ApiResponse<SavedSearch>> {
    return this.request<SavedSearch>('POST', '/api/search/saved', req, { useSearchUrl: true });
  }

  async createSharedSearch(req: CreateSharedSearchRequest): Promise<ApiResponse<CreateSharedSearchResponse>> {
    return this.request<CreateSharedSearchResponse>('POST', '/api/search/share', req);
  }

  // ==================== Alerts (→ api) ====================

  async listAlerts(params?: AlertsListParams): Promise<ApiResponse<Alert[]>> {
    return this.request<Alert[]>('GET', '/api/alerts', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  async getAlert(id: string): Promise<ApiResponse<Alert>> {
    return this.request<Alert>('GET', `/api/alerts/${this.encodeId(id)}`);
  }

  async getAlertCounts(): Promise<ApiResponse<AlertCounts>> {
    return this.request<AlertCounts>('GET', '/api/alerts/counts');
  }

  // ==================== Cases (→ api) ====================

  async listCases(params?: CaseFilter): Promise<ApiResponse<CaseListResponse>> {
    const query: Record<string, string | number | boolean | undefined> = {};
    if (params) {
      if (params.status) query.status = params.status.join(',');
      if (params.severity) query.severity = params.severity.join(',');
      if (params.assigned_to) query.assigned_to = params.assigned_to;
      if (params.search) query.search = params.search;
      if (params.tags) query.tags = params.tags.join(',');
      if (params.created_after) query.created_after = params.created_after;
      if (params.created_before) query.created_before = params.created_before;
      if (params.limit) query.limit = params.limit;
      if (params.offset) query.offset = params.offset;
    }
    return this.request<CaseListResponse>('GET', '/api/cases', undefined, { query });
  }

  async getCase(id: string): Promise<ApiResponse<CaseFullResponse>> {
    return this.request<CaseFullResponse>('GET', `/api/cases/${this.encodeId(id)}`);
  }

  async getCaseStats(): Promise<ApiResponse<CaseStats>> {
    return this.request<CaseStats>('GET', '/api/cases/stats');
  }

  async createCase(req: CreateCaseRequest): Promise<ApiResponse<CaseWithDetails>> {
    return this.request<CaseWithDetails>('POST', '/api/cases', req);
  }

  async updateCase(id: string, req: UpdateCaseRequest): Promise<ApiResponse<CaseWithDetails>> {
    return this.request<CaseWithDetails>('PUT', `/api/cases/${this.encodeId(id)}`, req);
  }

  async changeCaseStatus(id: string, req: ChangeCaseStatusRequest): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/cases/${id}/status`, req);
  }

  async assignCase(id: string, userId: string): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/cases/${id}/assign`, { assigned_to: userId });
  }

  async addAlertToCase(caseId: string, req: AddAlertToCaseRequest): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/cases/${this.encodeId(caseId)}/alerts`, req);
  }

  async getCaseWall(id: string): Promise<ApiResponse<CaseWallEntry[]>> {
    return this.request<CaseWallEntry[]>('GET', `/api/cases/${id}/wall`);
  }

  async addCaseWallEntry(caseId: string, req: AddWallEntryRequest): Promise<ApiResponse<CaseWallEntry>> {
    return this.request<CaseWallEntry>('POST', `/api/cases/${this.encodeId(caseId)}/wall`, req);
  }

  async getRelatedCases(id: string): Promise<ApiResponse<RelatedCaseSummary[]>> {
    return this.request<RelatedCaseSummary[]>('GET', `/api/cases/${id}/related`);
  }

  async mergeCases(id: string, req: MergeCasesRequest): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/cases/${id}/merge`, req);
  }

  async linkNotebookToCase(caseId: string, req: LinkNotebookRequest): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/cases/${this.encodeId(caseId)}/notebook`, req);
  }

  /**
   * The case's own notebook, or `null` when the case has none yet. A missing
   * notebook is a 200 with a null body — a 404 here means the case itself is
   * not visible.
   */
  async getCaseNotebook(caseId: string): Promise<ApiResponse<NotebookWithOwner | null>> {
    return this.request<NotebookWithOwner | null>(
      'GET',
      `/api/cases/${this.encodeId(caseId)}/notebook`,
    );
  }

  /**
   * Move every entry out of a standalone notebook into the case's notebook.
   * The source is archived as `merged`. Requires the case to already have a
   * notebook — see `getCaseNotebook` / `linkNotebookToCase` for the empty case.
   */
  async mergeNotebookIntoCase(
    caseId: string,
    req: MergeNotebookIntoCaseRequest,
  ): Promise<ApiResponse<MergeNotebookIntoCaseResponse>> {
    return this.request<MergeNotebookIntoCaseResponse>(
      'POST',
      `/api/cases/${this.encodeId(caseId)}/notebook/merge`,
      req,
    );
  }

  // ==================== Notebooks (→ api) ====================

  // ---------------------------------------------------------------------------
  // Dashboards
  // ---------------------------------------------------------------------------

  /** Returns SUMMARIES (panel_count, no panels/layout) — not full dashboards. */
  async listDashboards(filter?: 'my' | 'all'): Promise<ApiResponse<DashboardSummary[]>> {
    return this.request<DashboardSummary[]>('GET', '/api/dashboards', undefined, {
      query: { filter },
    });
  }

  async getDashboard(id: string): Promise<ApiResponse<Dashboard>> {
    return this.request<Dashboard>('GET', `/api/dashboards/${this.encodeId(id)}`);
  }

  async createDashboard(req: CreateDashboardRequest): Promise<ApiResponse<Dashboard>> {
    return this.request<Dashboard>('POST', '/api/dashboards', req);
  }

  async updateDashboard(
    id: string,
    req: UpdateDashboardRequest,
  ): Promise<ApiResponse<Dashboard>> {
    return this.request<Dashboard>('PUT', `/api/dashboards/${this.encodeId(id)}`, req);
  }

  /**
   * Run ONE panel's query. This is how an agent proves a panel actually returns
   * rows instead of asserting that it will — nothing validates panel shape on
   * write, so a dashboard saved without this check can be broken at every render.
   */
  async dashboardPanelQuery(req: PanelQueryRequest): Promise<ApiResponse<PanelQueryResponse>> {
    return this.request<PanelQueryResponse>('POST', '/api/dashboards/panel/query', req);
  }

  async listNotebooks(params?: NotebookListParams): Promise<ApiResponse<NotebookWithOwner[]>> {
    return this.request<NotebookWithOwner[]>('GET', '/api/notebooks', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  async getNotebook(id: string): Promise<ApiResponse<NotebookWithOwner>> {
    return this.request<NotebookWithOwner>('GET', `/api/notebooks/${this.encodeId(id)}`);
  }

  async getNotebookEntries(id: string): Promise<ApiResponse<NotebookEntry[]>> {
    return this.request<NotebookEntry[]>('GET', `/api/notebooks/${id}/entries`);
  }

  async createNotebook(req: CreateNotebookRequest): Promise<ApiResponse<NotebookWithOwner>> {
    return this.request<NotebookWithOwner>('POST', '/api/notebooks', req);
  }

  async addNotebookEntry(id: string, req: AddEntryRequest): Promise<ApiResponse<NotebookEntry>> {
    return this.request<NotebookEntry>('POST', `/api/notebooks/${id}/entries`, req);
  }

  async getNotebookReferences(id: string): Promise<ApiResponse<NotebookReference[]>> {
    return this.request<NotebookReference[]>('GET', `/api/notebooks/${id}/references`);
  }

  async addNotebookReference(id: string, req: AddReferenceRequest): Promise<ApiResponse<NotebookReference>> {
    return this.request<NotebookReference>('POST', `/api/notebooks/${id}/references`, req);
  }

  async findNotebooksByReference(referenceType: string, referenceId: string): Promise<ApiResponse<NotebookWithOwner[]>> {
    return this.request<NotebookWithOwner[]>('GET', '/api/notebooks/by-reference', undefined, {
      query: { reference_type: referenceType, reference_id: referenceId },
    });
  }

  async updateNotebook(id: string, req: UpdateNotebookRequest): Promise<ApiResponse<NotebookWithOwner>> {
    return this.request<NotebookWithOwner>('PUT', `/api/notebooks/${this.encodeId(id)}`, req);
  }

  async shareNotebook(id: string, req: ShareNotebookRequest): Promise<ApiResponse<void>> {
    return this.request<void>('POST', `/api/notebooks/${id}/share`, req);
  }

  // ==================== Detections (→ api, routes use /api/rules) ====================

  async listDetections(params?: { limit?: number; offset?: number }): Promise<ApiResponse<DetectionRule[]>> {
    return this.request<DetectionRule[]>('GET', '/api/rules', undefined, { query: { limit: params?.limit ?? 100, offset: params?.offset ?? 0 } });
  }

  async getDetection(id: string): Promise<ApiResponse<DetectionRule>> {
    return this.request<DetectionRule>('GET', `/api/rules/${this.encodeId(id)}`);
  }

  async getDetectionMatches(id: string): Promise<ApiResponse<DetectionMatchesResponse>> {
    return this.request<DetectionMatchesResponse>('GET', `/api/rules/${id}/matches`);
  }

  // ==================== Prevalence (→ api) ====================

  async getHashPrevalence(hash: string): Promise<ApiResponse<{ data: PrevalenceData }>> {
    return this.request<{ data: PrevalenceData }>('GET', `/api/prevalence/hash/${this.encodeId(hash)}`);
  }

  async getDomainPrevalence(domain: string): Promise<ApiResponse<{ data: PrevalenceData }>> {
    return this.request<{ data: PrevalenceData }>('GET', `/api/prevalence/domain/${this.encodeId(domain)}`);
  }

  async bulkPrevalence(req: BulkPrevalenceRequest): Promise<ApiResponse<BulkPrevalenceResponse>> {
    return this.request<BulkPrevalenceResponse>('POST', '/api/prevalence/bulk', req);
  }

  async getRareArtifacts(params?: RareArtifactsQuery): Promise<ApiResponse<ArtifactListResponse>> {
    return this.request<ArtifactListResponse>('GET', '/api/prevalence/rare', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  async getNewArtifacts(params?: NewArtifactsQuery): Promise<ApiResponse<ArtifactListResponse>> {
    return this.request<ArtifactListResponse>('GET', '/api/prevalence/new', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  // ==================== Risk (→ api) ====================

  async getRiskyEntities(params?: RiskEntitiesQuery): Promise<ApiResponse<RiskEntitiesResponse>> {
    return this.request<RiskEntitiesResponse>('GET', '/api/risk/entities', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  async getRiskOverview(): Promise<ApiResponse<RiskOverviewResponse>> {
    return this.request<RiskOverviewResponse>('GET', '/api/risk/overview');
  }

  async getEntityRiskTimeline(entity: string, entityType?: string): Promise<ApiResponse<unknown>> {
    if (!entityType) return { success: false, error: { code: 'INVALID_ARGUMENT', message: 'entity_type is required for an entity risk timeline.' } };
    return this.request('GET', `/api/entities/${this.encodeId(entityType)}/${this.encodeId(entity)}/risk-timeline`);
  }

  /** Daily finding counts per entity — the risk "heatmap". */
  async getEntityRiskActivity(
    entities: { entity: string; entity_type: string }[]
  ): Promise<ApiResponse<EntityActivityResponse>> {
    const encoded = entities.map((e) => `${e.entity}|${e.entity_type}`).join(',');
    return this.request<EntityActivityResponse>('GET', '/api/risk/entity-activity', undefined, {
      query: { entities: encoded },
    });
  }

  /** Reset one entity's risk to baseline. DESTRUCTIVE — requires `risk:clear`. */
  async clearEntityRisk(req: ClearEntityRiskRequest): Promise<ApiResponse<ClearRiskResponse>> {
    return this.request<ClearRiskResponse>('POST', '/api/risk/clear', req);
  }

  async getEntityContext(entityType: string, value: string): Promise<ApiResponse<unknown>> {
    return this.request('GET', `/api/entities/${this.encodeId(entityType)}/${this.encodeId(value)}/context`);
  }

  async lookupIoc(artifact: string, artifactType?: string): Promise<ApiResponse<unknown>> {
    return this.request('POST', '/api/threat-intel/lookup', { artifact, artifact_type: artifactType });
  }

  // ==================== Enrichment (→ api) ====================

  async lookupIp(ip: string): Promise<ApiResponse<IpLookupResult>> {
    return this.request<IpLookupResult>('GET', `/api/enrichment/lookup/${this.encodeId(ip)}`);
  }


  // ==================== MITRE (→ api) ====================

  async getMitreData(): Promise<ApiResponse<Record<string, unknown>>> {
    return this.request<Record<string, unknown>>('GET', '/api/mitre');
  }

  async getMitreCoverage(): Promise<ApiResponse<MitreCoverage>> {
    return this.request<MitreCoverage>('GET', '/api/mitre/coverage');
  }

  // ==================== System (→ api) ====================

  async getSourceTypes(): Promise<ApiResponse<[string, number][]>> {
    return this.request<[string, number][]>('GET', '/api/source-types');
  }

  async getUdmFields(): Promise<ApiResponse<UdmFieldsResponse>> {
    return this.request<UdmFieldsResponse>('GET', '/api/schema/fields');
  }

  async getExtFields(): Promise<ApiResponse<string[]>> {
    return this.request<string[]>('GET', '/api/fields/ext');
  }

  async getOrgContext(): Promise<ApiResponse<OrgContext>> {
    return this.request<OrgContext>('GET', '/api/settings/organizational-context');
  }

  async healthCheck(): Promise<ApiResponse<HealthStatus>> {
    const res = await this.request<HealthStatus>('GET', '/health');
    if (res.success && res.data) {
      if (res.data.nano_ocsf || res.data.storage_backend === 'nanostore') {
        this.detectedBackend = 'nanostore';
      } else if (res.data.storage_backend === 'clickhouse') {
        this.detectedBackend = 'clickhouse';
      }
    }
    return res;
  }

  async getAuditTrail(params?: AuditLogQuery): Promise<ApiResponse<AuditLogResponse>> {
    return this.request<AuditLogResponse>('GET', '/api/audit', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  // ==================== Parsers / Log Sources (→ api) ====================
  // A log source is a Vector VRL parser bound to a source_type. The authoring
  // flow is: validate VRL → test against a sample → create/update (working
  // copy) → publish → confirm health. Save, publish, and deploy are three
  // distinct steps, mirroring the UI.
  //
  // Working copy vs active version — the distinction that makes deploy alone
  // insufficient. createLogSource/updateLogSource write the WORKING COPY.
  // Deploy renders the ACTIVE VERSION (list_enabled_for_deploy in
  // nanosiem-core substitutes the active version's parser_vrl), and only
  // publish promotes the working copy into a new active version. So a deploy
  // after an edit ships the PREVIOUS VRL while reporting success — it even
  // validates the working copy first, which makes the response look right.
  //
  // The trap: a log source with no versions yet falls back to the working
  // copy, so the first deploy after a create genuinely works. Every deploy
  // after the first publish silently ships stale VRL. Use publishLogSource for
  // any VRL change.

  async listLogSources(): Promise<ApiResponse<LogSource[]>> {
    return this.request<LogSource[]>('GET', '/api/log-sources');
  }

  async getLogSource(id: string): Promise<ApiResponse<LogSource>> {
    return this.request<LogSource>('GET', `/api/log-sources/${this.encodeId(id)}`);
  }

  async createLogSource(req: NewLogSource): Promise<ApiResponse<LogSource>> {
    return this.request<LogSource>('POST', '/api/log-sources', {
      // source_config is required by the API; default to {} for routed/HTTP.
      source_config: {},
      ...req,
    });
  }

  async updateLogSource(id: string, req: UpdateLogSource): Promise<ApiResponse<LogSource>> {
    return this.request<LogSource>('PUT', `/api/log-sources/${this.encodeId(id)}`, req);
  }

  /** Compile-check arbitrary VRL without saving. */
  async validateVrl(vrlCode: string): Promise<ApiResponse<VrlValidationResult>> {
    return this.request<VrlValidationResult>('POST', '/api/log-sources/validate-vrl', {
      vrl_code: vrlCode,
    });
  }

  /** Run VRL against one sample log line and return the parsed output. */
  async testVrl(req: TestVrlRequest): Promise<ApiResponse<ParserTestResult>> {
    return this.request<ParserTestResult>('POST', '/api/log-sources/test-vrl', req);
  }

  /** Test VRL against real recent events for a source_type (post-deploy). */
  async testVrlLive(req: TestVrlLiveRequest): Promise<ApiResponse<LiveTestResult[]>> {
    return this.request<LiveTestResult[]>('POST', '/api/log-sources/test-live', req);
  }

  /**
   * Publish the working copy as a new active version, then deploy it.
   *
   * This is the only path that makes an edited parser_vrl live — deploy on its
   * own renders the previous active version. Validates the working copy first
   * and returns `success: false` with the errors if it does not compile,
   * without creating a version.
   *
   * Still best-effort at the Vector reload, exactly like deployLogSource:
   * confirm with getLogSourceHealth() before reporting the parser as live.
   */
  async publishLogSource(id: string): Promise<ApiResponse<DeploymentResult>> {
    return this.request<DeploymentResult>('POST', `/api/log-sources/${this.encodeId(id)}/publish`);
  }

  /**
   * Whether the working copy has unpublished changes, plus the active
   * version's number and VRL. Use it to tell "my edit is live" from "my edit
   * is saved but a deploy would ship the old VRL".
   */
  async getLogSourceDraftStatus(id: string): Promise<ApiResponse<LogSourceDraftStatus>> {
    return this.request<LogSourceDraftStatus>(
      'GET',
      `/api/log-sources/${this.encodeId(id)}/draft-status`,
    );
  }

  /**
   * Redeploy a log source's ACTIVE VERSION to Vector.
   *
   * This does NOT pick up unpublished working-copy edits — call
   * publishLogSource for those. Use deploy to re-push an unchanged parser
   * (after a routing change, or to retry a reload).
   *
   * NOTE: best-effort — the API returns success even if Vector is unreachable
   * (it logs a warning). Always confirm with getLogSourceHealth() before
   * reporting the parser as live.
   */
  async deployLogSource(id: string): Promise<ApiResponse<DeploymentResult>> {
    return this.request<DeploymentResult>('POST', `/api/log-sources/${this.encodeId(id)}/deploy`);
  }

  async undeployLogSource(id: string): Promise<ApiResponse<DeploymentResult>> {
    return this.request<DeploymentResult>('POST', `/api/log-sources/${this.encodeId(id)}/undeploy`);
  }

  async getLogSourceHealth(id: string): Promise<ApiResponse<LogSourceHealth>> {
    return this.request<LogSourceHealth>('GET', `/api/log-sources/${this.encodeId(id)}/health`);
  }

  async getLogSourceDeployments(id: string): Promise<ApiResponse<LogSourceDeployment[]>> {
    return this.request<LogSourceDeployment[]>('GET', `/api/log-sources/${this.encodeId(id)}/deployments`);
  }

  // ==================== Source Configurations (→ api) ====================
  // Ingress transports (HTTP / Kafka / S3 / Pub-Sub / HEC / Vector) plus the
  // routing rules that map an incoming event to a parser's source_type.

  async listSourceConfigTypes(): Promise<ApiResponse<SourceConfigTypeInfo[]>> {
    return this.request<SourceConfigTypeInfo[]>('GET', '/api/source-configurations/types');
  }

  async listSourceConfigs(params?: ListSourceConfigsParams): Promise<ApiResponse<SourceConfiguration[]>> {
    return this.request<SourceConfiguration[]>('GET', '/api/source-configurations', undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  async listRoutingRules(sourceConfigId: string): Promise<ApiResponse<RoutingRule[]>> {
    return this.request<RoutingRule[]>('GET', `/api/source-configurations/${this.encodeId(sourceConfigId)}/rules`);
  }

  async createRoutingRule(sourceConfigId: string, req: NewRoutingRule): Promise<ApiResponse<RoutingRule>> {
    return this.request<RoutingRule>('POST', `/api/source-configurations/${this.encodeId(sourceConfigId)}/rules`, req);
  }

  /** Check whether a candidate routing rule can actually deliver to a parser. */
  async checkRoutingRuleReachability(
    sourceConfigId: string,
    req: CheckReachabilityRequest
  ): Promise<ApiResponse<ReachabilityResult>> {
    return this.request<ReachabilityResult>(
      'POST',
      `/api/source-configurations/${this.encodeId(sourceConfigId)}/rules/check-reachability`,
      req
    );
  }

  /**
   * Redeploy a source config (transport) so a routing rule just added to it takes
   * effect. Best-effort, like deployLogSource — the API can return success even if
   * the transport didn't reload; confirm downstream with getLogSourceHealth().
   */
  async deploySourceConfig(id: string): Promise<ApiResponse<DeploymentResult>> {
    return this.request<DeploymentResult>('POST', `/api/source-configurations/${this.encodeId(id)}/deploy`);
  }

  async undeploySourceConfig(id: string): Promise<ApiResponse<DeploymentResult>> {
    return this.request<DeploymentResult>('POST', `/api/source-configurations/${this.encodeId(id)}/undeploy`);
  }

  /**
   * Create a new ingress transport. For a credentialed pull source
   * (kafka / aws_s3 / gcp_pubsub) reference a stored credential via
   * `credential_id`; routing rules can be created inline. NOT deployed — call
   * deploySourceConfig(id) after. Requires `source_configs:create`.
   */
  async createSourceConfig(req: NewSourceConfiguration): Promise<ApiResponse<SourceConfiguration>> {
    return this.request<SourceConfiguration>('POST', '/api/source-configurations', req);
  }

  // ==================== Credentials (→ api) ====================
  // Encrypted cloud-transport secrets (AWS keys / GCP SA JSON / Kafka SASL).
  // Only metadata is ever returned; the secret is write-only into the store and
  // is decrypted server-side into the Vector config at deploy.

  async listCredentials(): Promise<ApiResponse<Credential[]>> {
    return this.request<Credential[]>('GET', '/api/credentials');
  }

  /**
   * Store a new credential. The secret in `req.credentials` is AES-256-GCM
   * encrypted server-side; the response carries metadata only. Requires
   * `credentials:create` (admin).
   */
  async createCredential(req: NewCredential): Promise<ApiResponse<Credential>> {
    return this.request<Credential>('POST', '/api/credentials', req);
  }

  // ==================== Parser Repositories (→ api) ====================
  // Browse and import parsers from an upstream library (e.g. nano-rs/parsers).

  async listParserRepositories(): Promise<ApiResponse<ListParserRepositoriesResponse>> {
    return this.request<ListParserRepositoriesResponse>('GET', '/api/parser-repositories');
  }

  async syncParserRepository(id: string): Promise<ApiResponse<ParserSyncStartResponse>> {
    return this.request<ParserSyncStartResponse>('POST', `/api/parser-repositories/${this.encodeId(id)}/sync`);
  }

  async listRepositoryParsers(
    id: string,
    params?: ListRepositoryParsersParams
  ): Promise<ApiResponse<RepositoryParser[]>> {
    return this.request<RepositoryParser[]>('GET', `/api/parser-repositories/${this.encodeId(id)}/parsers`, undefined, {
      query: params as Record<string, string | number | boolean | undefined>,
    });
  }

  /** Import a repo parser as a draft log source. `path` may contain slashes. */
  async importParser(
    id: string,
    path: string,
    req: ImportParserRequest
  ): Promise<ApiResponse<ImportParserResponse>> {
    return this.request<ImportParserResponse>(
      'POST',
      `/api/parser-repositories/${this.encodeId(id)}/parsers/import/${this.encodeId(path)}`,
      req
    );
  }

  // ==================== Hunt recon (NAN-2238) ====================

  /**
   * Recon's probes share a 150s server-side wall budget, so the 60s default
   * would abort work the server was still going to finish and report it as a
   * client timeout — which reads as "recon is broken" rather than "recon is
   * slow". A little headroom past the server's own ceiling.
   */
  private static readonly RECON_PROBE_TIMEOUT_MS = 180_000;

  /**
   * Build the telemetry census. Deterministic and server-computed: the same
   * estate returns the same numbers, which is why nothing here is a parameter.
   */
  async buildHuntCensus(): Promise<ApiResponse<unknown>> {
    return this.request<unknown>('POST', '/api/hunts/profile/census', {}, {
      timeoutMs: NanosiemClient.RECON_PROBE_TIMEOUT_MS,
    });
  }

  /**
   * Build the ATT&CK huntable surface. Deterministic and server-computed.
   *
   * `detail` defaults to `summary` on both ends (NAN-2243). The full matrix is
   * hundreds of kilobytes on a deployment with little telemetry — 371 KB
   * measured, 99.9% of it `blind` technique rows that are not huntable by
   * definition — and an agent that receives it cannot recover. Ask for `full`
   * only when you are going to RENDER the matrix.
   *
   * The parameter is sent explicitly rather than left to the server default so
   * the intent survives a future change to that default. A nano predating
   * NAN-2243 ignores it and answers the full report; that is a server-side fix,
   * not something a client can reshape without re-deriving the classification.
   */
  async huntHuntableSurface(detail: 'summary' | 'full' = 'summary'): Promise<ApiResponse<unknown>> {
    return this.request<unknown>(
      'POST',
      '/api/hunts/profile/surface',
      {},
      { query: { detail }, timeoutMs: NanosiemClient.RECON_PROBE_TIMEOUT_MS }
    );
  }

  /**
   * Store a new hunt profile. The server stamps provenance; callers cannot.
   *
   * Takes the same probe timeout as the two primitives, and NOT the 60s default
   * (NAN-2243). A save that omits the census and the surface — which is the
   * normal path now — makes the server recompute both, so this call runs the
   * same probes `buildHuntCensus` does under the same 150s server-side wall
   * budget. Timing out at 60s would abandon it AFTER the server had committed
   * the profile, leaving the agent reporting a failure beside a row that was in
   * fact written.
   */
  async saveHuntProfile(req: SaveHuntProfileRequest): Promise<ApiResponse<unknown>> {
    return this.request<unknown>('POST', '/api/hunts/profile', req, {
      timeoutMs: NanosiemClient.RECON_PROBE_TIMEOUT_MS,
    });
  }

  /** Create DRAFT hunts — disabled, unscheduled — one per proposal. */
  async proposeHuntDrafts(req: ProposeHuntDraftsRequest): Promise<ApiResponse<unknown>> {
    return this.request<unknown>('POST', '/api/hunts/drafts', req);
  }

  // ==================== SOAR (tenant /api/soar/*, NAN-4375) ====================
  //
  // Contract: fixtures/soar-openapi.json. Credential values are write-only —
  // they are sent in create/update bodies and no response carries them.
  // Read routes with `deny_unknown_fields` query structs (run detail,
  // approvals) must not carry extra parameters; nothing here appends any.

  /** Settings stay readable while SOAR is disabled. Enabling needs a human session. */
  async getSoarSettings(): Promise<ApiResponse<SoarSettings>> {
    return this.request<SoarSettings>('GET', '/api/soar/settings');
  }

  /** Catalog packs visible to this tenant, with installed/enabled state. */
  async listSoarPacks(): Promise<ApiResponse<SoarPacks>> {
    return this.request<SoarPacks>('GET', '/api/soar/packs');
  }

  /** One pack; the response keeps the list envelope (`packs: [pack]`). */
  async getSoarPack(name: string): Promise<ApiResponse<SoarPacks>> {
    return this.request<SoarPacks>('GET', `/api/soar/packs/${this.encodeId(name)}`);
  }

  async installSoarPack(name: string, version: string): Promise<ApiResponse<SoarPacks>> {
    return this.request<SoarPacks>('POST', `/api/soar/packs/${this.encodeId(name)}/install`, { version });
  }

  async upgradeSoarPack(name: string, version: string): Promise<ApiResponse<SoarPacks>> {
    return this.request<SoarPacks>('POST', `/api/soar/packs/${this.encodeId(name)}/upgrade`, { version });
  }

  async removeSoarPack(name: string): Promise<ApiResponse<SoarDeleted>> {
    return this.request<SoarDeleted>('DELETE', `/api/soar/packs/${this.encodeId(name)}`);
  }

  async listSoarConnections(): Promise<ApiResponse<SoarConnections>> {
    return this.request<SoarConnections>('GET', '/api/soar/connections');
  }

  async getSoarConnection(id: string): Promise<ApiResponse<SoarConnection>> {
    return this.request<SoarConnection>('GET', `/api/soar/connections/${this.encodeId(id)}`);
  }

  async createSoarConnection(req: SoarCreateConnection): Promise<ApiResponse<SoarConnection>> {
    return this.request<SoarConnection>('POST', '/api/soar/connections', req);
  }

  async updateSoarConnection(id: string, req: SoarUpdateConnection): Promise<ApiResponse<SoarConnection>> {
    return this.request<SoarConnection>('PUT', `/api/soar/connections/${this.encodeId(id)}`, req);
  }

  async removeSoarConnection(id: string): Promise<ApiResponse<SoarDeleted>> {
    return this.request<SoarDeleted>('DELETE', `/api/soar/connections/${this.encodeId(id)}`);
  }

  /** Runs the pack's read-only test action. The server bounds it at 20s. */
  async testSoarConnection(id: string, inputs: Record<string, unknown> = {}): Promise<ApiResponse<SoarTestResult>> {
    return this.request<SoarTestResult>('POST', `/api/soar/connections/${this.encodeId(id)}/test`, { inputs });
  }

  /** Queue one action. 202 + the queued run; `dry_run` renders requests without sending them. */
  async queueSoarAction(req: SoarRunRequest): Promise<ApiResponse<SoarRun>> {
    return this.request<SoarRun>('POST', '/api/soar/actions/run', req);
  }

  async listSoarRuns(params?: { limit?: number; offset?: number }): Promise<ApiResponse<SoarRuns>> {
    return this.request<SoarRuns>('GET', '/api/soar/runs', undefined, { query: params });
  }

  async getSoarRun(id: string, params?: SoarRunDetailQuery): Promise<ApiResponse<SoarRunDetail>> {
    return this.request<SoarRunDetail>('GET', `/api/soar/runs/${this.encodeId(id)}`, undefined, {
      query: params as Record<string, number | undefined> | undefined,
    });
  }

  async cancelSoarRun(id: string): Promise<ApiResponse<SoarRun>> {
    return this.request<SoarRun>('POST', `/api/soar/runs/${this.encodeId(id)}/cancel`);
  }

  async listSoarFlows(): Promise<ApiResponse<SoarFlows>> {
    return this.request<SoarFlows>('GET', '/api/soar/flows');
  }

  async getSoarFlow(id: string): Promise<ApiResponse<SoarFlow>> {
    return this.request<SoarFlow>('GET', `/api/soar/flows/${this.encodeId(id)}`);
  }

  async validateSoarFlow(definition: Record<string, unknown>): Promise<ApiResponse<SoarFlowValidation>> {
    return this.request<SoarFlowValidation>('POST', '/api/soar/flows/validate', { definition });
  }

  async createSoarFlow(req: SoarCreateFlow): Promise<ApiResponse<SoarFlow>> {
    return this.request<SoarFlow>('POST', '/api/soar/flows', req);
  }

  async updateSoarFlow(id: string, req: SoarUpdateFlow): Promise<ApiResponse<SoarFlow>> {
    return this.request<SoarFlow>('PUT', `/api/soar/flows/${this.encodeId(id)}`, req);
  }

  async removeSoarFlow(id: string): Promise<ApiResponse<SoarDeleted>> {
    return this.request<SoarDeleted>('DELETE', `/api/soar/flows/${this.encodeId(id)}`);
  }

  async queueSoarFlow(id: string, req: SoarRunFlow): Promise<ApiResponse<SoarRun>> {
    return this.request<SoarRun>('POST', `/api/soar/flows/${this.encodeId(id)}/run`, req);
  }

  async listSoarApprovals(params?: SoarApprovalQuery): Promise<ApiResponse<SoarApprovals>> {
    return this.request<SoarApprovals>('GET', '/api/soar/approvals', undefined, {
      query: params as Record<string, string | number | undefined> | undefined,
    });
  }

  async getSoarApproval(id: string): Promise<ApiResponse<SoarApproval>> {
    return this.request<SoarApproval>('GET', `/api/soar/approvals/${this.encodeId(id)}`);
  }
}
