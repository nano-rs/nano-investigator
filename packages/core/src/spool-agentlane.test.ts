import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  NanosiemClient,
  NANO_SPOOL_OCSF_VERSION,
  NANO_SPOOL_SCHEMA_FORMAT,
  NANO_SPOOL_STORAGE_BACKEND,
  appendDuckDbMigrationHint,
  detectAgentLaneBackend,
  extractSpoolAgentLaneErrorCode,
  formatSpoolAgentLaneError,
  isNanoSpoolNativeSchema,
  type AgentLaneLiveSchema,
} from './index.js';

const SAMPLE_QUOTA = {
  tier_name: 'standard',
  max_concurrent_queries: 2,
  max_queries_per_minute: 30,
  max_rows: 2000,
  timeout_secs: 30,
  max_memory_mb: 256,
  duckdb_threads: 2,
  max_scan_rows: 250000,
};

const SAMPLE_SPOOL_SCHEMA: AgentLaneLiveSchema = {
  format: NANO_SPOOL_SCHEMA_FORMAT,
  storage_backend: NANO_SPOOL_STORAGE_BACKEND,
  ocsf_version: NANO_SPOOL_OCSF_VERSION,
  generated_at: '2026-12-03T00:00:00Z',
  endpoints: {
    npl: '/api/agentlane/npl',
    sql: '/api/agentlane/sql',
    schema: '/api/agentlane/schema',
  },
  total_segments: 12,
  total_rows: 48210,
  store_generation: 99,
  time_coverage: {
    min_event_time_ms: 1796169600000,
    max_event_time_ms: 1796256000000,
    min_time: '2026-12-02T00:00:00Z',
    max_time: '2026-12-03T00:00:00Z',
  },
  active_source_types: [
    {
      source_type: 'edr_process_ocsf',
      row_count: 30000,
      segment_count: 8,
      class_uids: [1007],
      min_time: '2026-12-02T00:00:00Z',
      max_time: '2026-12-03T00:00:00Z',
    },
    {
      source_type: 'windows_security_ocsf',
      row_count: 18210,
      segment_count: 4,
      class_uids: [3002],
      min_time: '2026-12-02T00:00:00Z',
      max_time: '2026-12-03T00:00:00Z',
    },
  ],
  active_classes: [
    {
      class_uid: 1007,
      class_name: 'Process Activity',
      view_name: 'ocsf_process_activity',
      row_count: 30000,
      segment_count: 8,
      ocsf_versions: ['1.10.0'],
      key_fields: ['device.hostname', 'actor.user.name', 'process.name', 'process.cmd_line'],
    },
    {
      class_uid: 3002,
      class_name: 'Authentication',
      view_name: 'ocsf_authentication',
      row_count: 18210,
      segment_count: 4,
      ocsf_versions: ['1.10.0'],
      key_fields: ['user.name', 'status_id', 'src_endpoint.ip', 'device.hostname'],
    },
  ],
  views: [
    {
      name: 'ocsf_events',
      class_uid: null,
      description: 'Unified read-only view of all RBAC-permitted OCSF 1.10.0 events',
      row_count: 48210,
    },
    {
      name: 'ocsf_process_activity',
      class_uid: 1007,
      description: 'Process Activity (OCSF class_uid = 1007)',
      row_count: 30000,
    },
    {
      name: 'ocsf_authentication',
      class_uid: 3002,
      description: 'Authentication (OCSF class_uid = 3002)',
      row_count: 18210,
    },
  ],
  promoted_columns: [
    { name: 'timestamp', duckdb_type: 'VARCHAR', category: 'Time', description: 'ISO-8601 UTC timestamp' },
    { name: 'class_uid', duckdb_type: 'BIGINT', category: 'Taxonomy', description: 'OCSF 1.10.0 class UID' },
    { name: 'src_endpoint.ip', duckdb_type: 'VARCHAR', category: 'Network', description: 'Source endpoint IP' },
    { name: 'user.name', duckdb_type: 'VARCHAR', category: 'Identity', description: 'Target account on auth events' },
    { name: 'actor.user.name', duckdb_type: 'VARCHAR', category: 'Identity', description: 'Initiating user' },
    { name: 'raw_event_json', duckdb_type: 'VARCHAR', category: 'Payload', description: 'Full OCSF 1.10.0 JSON document' },
  ],
  quota: SAMPLE_QUOTA,
  skill_pack: {
    name: 'nano-agentlane-ocsf-1.10',
    ocsf_version: '1.10.0',
    skill_markdown: '# NanoSIEM Native Agent Lane (OCSF 1.10.0 / nanostore)\nUse ocsf_events.',
    examples: [
      {
        title: 'Process summary',
        mode: 'sql',
        query: 'SELECT "process.name", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1 LIMIT 50',
        description: 'Process execution counts',
      },
    ],
  },
};

function mockFetch(...responses: Array<{ body: unknown; status?: number; headers?: Record<string, string> }>) {
  const fn = vi.fn();
  for (const { body, status, headers } of responses) {
    fn.mockResolvedValueOnce(
      new Response(JSON.stringify(body), {
        status: status ?? 200,
        headers: { 'content-type': 'application/json', ...(headers ?? {}) },
      }),
    );
  }
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('nano/spool native Agent Lane schema & backend detection', () => {
  it('identifies nano-agentlane-native-schema/1 and caches detected nanostore backend', async () => {
    const fetch = mockFetch({ body: SAMPLE_SPOOL_SCHEMA });
    const client = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      apiKey: 'ns_test_key',
    });

    expect(client.getDetectedBackend()).toBe('unknown');
    const res = await client.getAgentLaneSchema();
    expect(res.success).toBe(true);
    expect(res.data?.format).toBe('nano-agentlane-native-schema/1');
    expect(res.data?.ocsf_version).toBe('1.10.0');
    expect(res.data?.views.map((v) => v.name)).toContain('ocsf_events');
    expect(res.data?.skill_pack.skill_markdown).toContain('OCSF 1.10.0');
    expect(client.getDetectedBackend()).toBe('nanostore');
    expect(client.getCachedSpoolSchema()).toEqual(SAMPLE_SPOOL_SCHEMA);
    expect(fetch.mock.calls[0][0]).toBe('http://localhost:5173/api/agentlane/schema');
    expect(fetch.mock.calls[0][1].headers['X-API-Key']).toBe('ns_test_key');
  });

  it('detects clickhouse schema without classifying it as nanostore', async () => {
    mockFetch({ body: { storage_backend: 'clickhouse', topology: 'clickhouse', tables: ['events'] } });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:3000', apiKey: 'ns_ch_key' });
    const res = await client.getAgentLaneSchema();
    expect(res.success).toBe(true);
    expect(client.getDetectedBackend()).toBe('clickhouse');
    expect(client.getCachedSpoolSchema()).toBeNull();
    expect(isNanoSpoolNativeSchema(res.data)).toBe(false);
    expect(detectAgentLaneBackend(res.data)).toBe('clickhouse');
  });

  it('routes /api/agentlane/* to dedicated agentLaneUrl, then searchUrl, then apiUrl', async () => {
    const fetch = mockFetch({ body: SAMPLE_SPOOL_SCHEMA }, { body: SAMPLE_SPOOL_SCHEMA });
    const dedicated = new NanosiemClient({
      apiUrl: 'http://127.0.0.1:3000',
      searchUrl: 'http://127.0.0.1:3002',
      agentLaneUrl: 'http://127.0.0.1:3009',
      apiKey: 'ns_key',
    });
    await dedicated.getAgentLaneSchema();
    expect(fetch.mock.calls[0][0]).toBe('http://127.0.0.1:3009/api/agentlane/schema');

    const split = new NanosiemClient({
      apiUrl: 'http://127.0.0.1:3000',
      searchUrl: 'http://127.0.0.1:3002',
      apiKey: 'ns_key',
    });
    await split.getAgentLaneSchema();
    expect(fetch.mock.calls[1][0]).toBe('http://127.0.0.1:3002/api/agentlane/schema');
  });

  it('detects nanostore from /health nano_ocsf block', async () => {
    mockFetch({
      body: {
        status: 'ok',
        nano_ocsf: { segments: 106, total_rows: 684485, generation: 411031, pressure: 'normal' },
      },
    });
    const client = new NanosiemClient({ apiUrl: 'http://127.0.0.1:3002', apiKey: 'ns_key' });
    const health = await client.healthCheck();
    expect(health.success).toBe(true);
    expect(client.getDetectedBackend()).toBe('nanostore');
  });
});

describe('nano/spool Agent Lane auth headers', () => {
  it('sends Authorization: Bearer for nal_* tokens and JWTs, and X-API-Key for standard API keys', async () => {
    const fetch = mockFetch(
      { body: SAMPLE_SPOOL_SCHEMA },
      { body: SAMPLE_SPOOL_SCHEMA },
      { body: SAMPLE_SPOOL_SCHEMA },
      { body: [] },
    );

    const nalClient = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      apiKey: 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });
    expect(nalClient.isAgentLaneOnlyToken()).toBe(true);
    await nalClient.getAgentLaneSchema();
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe(
      'Bearer nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    );
    expect(fetch.mock.calls[0][1].headers['X-API-Key']).toBeUndefined();

    const jwtClient = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      bearerToken: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig',
    });
    await jwtClient.getAgentLaneSchema();
    expect(fetch.mock.calls[1][1].headers.Authorization).toBe(
      'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig',
    );

    const hybridClient = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      apiKey: 'ns_regular_key',
      agentLaneToken: 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });
    expect(hybridClient.isAgentLaneOnlyToken()).toBe(false);
    await hybridClient.getAgentLaneSchema();
    await hybridClient.listAlerts();
    expect(fetch.mock.calls[2][1].headers.Authorization).toBe(
      'Bearer nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    );
    expect(fetch.mock.calls[2][1].headers['X-API-Key']).toBeUndefined();
    expect(fetch.mock.calls[3][1].headers['X-API-Key']).toBe('ns_regular_key');
    expect(fetch.mock.calls[3][1].headers.Authorization).toBeUndefined();
  });

  it('never leaks agentLaneToken to apiUrl or searchUrl on non-Agent-Lane paths (P1-B3)', async () => {
    const fetch = mockFetch(
      { body: { cases: [], total: 0 } },
      { body: [] },
      { body: { sql: 'SELECT 1' } },
      { body: { status: 'ok' } },
      { body: SAMPLE_SPOOL_SCHEMA },
      { body: { cases: [], total: 0 } },
      { body: { results: [], total_count: 0, execution_time_ms: 1, fields: [] } },
      { body: SAMPLE_SPOOL_SCHEMA },
      { body: { cases: [], total: 0 } },
      { body: SAMPLE_SPOOL_SCHEMA },
    );

    const isolatedNalClient = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      searchUrl: 'https://search.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      agentLaneToken: 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });

    await isolatedNalClient.listCases();
    expect(fetch.mock.calls[0][0]).toBe('https://api.example.test/api/cases');
    expect(fetch.mock.calls[0][1].headers.Authorization).toBeUndefined();
    expect(fetch.mock.calls[0][1].headers['X-API-Key']).toBeUndefined();

    await isolatedNalClient.listAlerts();
    expect(fetch.mock.calls[1][0]).toBe('https://api.example.test/api/alerts');
    expect(fetch.mock.calls[1][1].headers.Authorization).toBeUndefined();

    await isolatedNalClient.explainQuery('class_uid=1007', {
      start: '2026-12-02T00:00:00Z',
      end: '2026-12-03T00:00:00Z',
    });
    expect(fetch.mock.calls[2][0]).toBe('https://search.example.test/api/search/explain');
    expect(fetch.mock.calls[2][1].headers.Authorization).toBeUndefined();

    await isolatedNalClient.healthCheck();
    expect(fetch.mock.calls[3][0]).toBe('https://api.example.test/health');
    expect(fetch.mock.calls[3][1].headers.Authorization).toBeUndefined();

    await isolatedNalClient.getAgentLaneSchema();
    expect(fetch.mock.calls[4][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[4][1].headers.Authorization).toBe(
      'Bearer nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    );

    // JWT configured only as agentLaneToken must also stay confined to /api/agentlane/*
    const isolatedJwtAgentLaneClient = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      searchUrl: 'https://search.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      agentLaneToken: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudGxhbmUifQ.sig',
    });
    expect(isolatedJwtAgentLaneClient.isAgentLaneOnlyToken()).toBe(false);

    await isolatedJwtAgentLaneClient.listCases();
    expect(fetch.mock.calls[5][0]).toBe('https://api.example.test/api/cases');
    expect(fetch.mock.calls[5][1].headers.Authorization).toBeUndefined();

    await isolatedJwtAgentLaneClient.search({
      query: 'class_uid=1007',
      time_range: { start: '2026-12-02T00:00:00Z', end: '2026-12-03T00:00:00Z' },
      limit: 5,
    });
    expect(fetch.mock.calls[6][0]).toBe('https://search.example.test/api/search');
    expect(fetch.mock.calls[6][1].headers.Authorization).toBeUndefined();

    await isolatedJwtAgentLaneClient.getAgentLaneSchema();
    expect(fetch.mock.calls[7][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[7][1].headers.Authorization).toBe(
      'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudGxhbmUifQ.sig',
    );

    // nal_* passed in bearerToken also must not be sent to non-Agent-Lane paths
    const nalBearerClient = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      bearerToken: 'Bearer nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });
    await nalBearerClient.listCases();
    expect(fetch.mock.calls[8][0]).toBe('https://api.example.test/api/cases');
    expect(fetch.mock.calls[8][1].headers.Authorization).toBeUndefined();

    await nalBearerClient.getAgentLaneSchema();
    expect(fetch.mock.calls[9][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[9][1].headers.Authorization).toBe(
      'Bearer nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    );
  });

  it('strips leading Bearer prefix case-insensitively in isAgentLaneOnlyToken() and routes search/searchSql to /api/agentlane/* (P1-B4)', async () => {
    const token = 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890';
    const timeRange = {
      start: '2026-12-02T00:00:00Z',
      end: '2026-12-03T00:00:00Z',
    };
    const nplBody = {
      storage_backend: 'nanostore',
      ocsf_version: '1.10.0',
      results: [{ class_uid: 3002 }],
      row_count: 1,
      total_count: 1,
      truncated: false,
      execution_time_ms: 4,
      quota: SAMPLE_QUOTA,
    };
    const sqlBody = {
      storage_backend: 'nanostore',
      ocsf_version: '1.10.0',
      columns: ['cnt'],
      rows: [{ cnt: 3 }],
      row_count: 1,
      truncated: false,
      rows_scanned: 3,
      segments_scanned: 1,
      execution_time_ms: 5,
      quota: SAMPLE_QUOTA,
    };
    const fetch = mockFetch(
      { body: nplBody },
      { body: sqlBody },
      { body: nplBody },
      { body: sqlBody },
      { body: SAMPLE_SPOOL_SCHEMA },
    );

    const bearerPrefixed = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      bearerToken: `Bearer ${token}`,
    });
    expect(bearerPrefixed.isAgentLaneOnlyToken()).toBe(true);
    await bearerPrefixed.search({ query: 'class_uid=3002 | head 5', time_range: timeRange, limit: 5 });
    await bearerPrefixed.searchSql({ sql: 'SELECT COUNT(*) AS cnt FROM ocsf_events LIMIT 1', time_range: timeRange, limit: 5 });
    expect(fetch.mock.calls[0][0]).toBe('https://agentlane.example.test/api/agentlane/npl');
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${token}`);
    expect(fetch.mock.calls[1][0]).toBe('https://agentlane.example.test/api/agentlane/sql');
    expect(fetch.mock.calls[1][1].headers.Authorization).toBe(`Bearer ${token}`);

    const agentLanePrefixed = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      agentLaneToken: `  bearer   ${token}  `,
    });
    expect(agentLanePrefixed.isAgentLaneOnlyToken()).toBe(true);
    await agentLanePrefixed.search({ query: 'class_uid=3002 | head 5', time_range: timeRange, limit: 5 });
    await agentLanePrefixed.searchSql({ sql: 'SELECT COUNT(*) AS cnt FROM ocsf_events LIMIT 1', time_range: timeRange, limit: 5 });
    expect(fetch.mock.calls[2][0]).toBe('https://agentlane.example.test/api/agentlane/npl');
    expect(fetch.mock.calls[2][1].headers.Authorization).toBe(`Bearer ${token}`);
    expect(fetch.mock.calls[3][0]).toBe('https://agentlane.example.test/api/agentlane/sql');
    expect(fetch.mock.calls[3][1].headers.Authorization).toBe(`Bearer ${token}`);

    const apiKeyPrefixed = new NanosiemClient({
      apiUrl: 'https://agentlane.example.test',
      apiKey: `BEARER ${token}`,
    });
    expect(apiKeyPrefixed.isAgentLaneOnlyToken()).toBe(true);
    await apiKeyPrefixed.getAgentLaneSchema();
    expect(fetch.mock.calls[4][1].headers.Authorization).toBe(`Bearer ${token}`);
    expect(fetch.mock.calls[4][1].headers['X-API-Key']).toBeUndefined();

    // Non-nal_* bearer tokens and hybrid configs remain false
    expect(
      new NanosiemClient({
        apiUrl: 'https://api.example.test',
        bearerToken: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig',
      }).isAgentLaneOnlyToken(),
    ).toBe(false);
    expect(
      new NanosiemClient({
        apiUrl: 'https://api.example.test',
        apiKey: 'ns_regular_key',
        agentLaneToken: `Bearer ${token}`,
      }).isAgentLaneOnlyToken(),
    ).toBe(false);
  });
});

describe('nano/spool Agent Lane nPL & DuckDB SQL execution', () => {
  const time_range = {
    start: '2026-12-02T00:00:00Z',
    end: '2026-12-03T00:00:00Z',
  };

  it('executes agentLaneNpl and validates result limits', async () => {
    const fetch = mockFetch({
      body: {
        storage_backend: 'nanostore',
        ocsf_version: '1.10.0',
        results: [{ source_type: 'edr_process_ocsf', count: 30000 }],
        row_count: 1,
        total_count: 1,
        truncated: false,
        execution_time_ms: 8.4,
        quota: SAMPLE_QUOTA,
      },
    });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });
    const res = await client.agentLaneNpl({
      query: '* | stats count by source_type | head 10',
      time_range,
      limit: 10,
      dataset: 'logs',
    });

    expect(res.success).toBe(true);
    expect(res.data?.ocsf_version).toBe('1.10.0');
    expect(res.data?.results).toHaveLength(1);
    expect(client.getDetectedBackend()).toBe('nanostore');
    expect(fetch.mock.calls[0][0]).toBe('http://localhost:5173/api/agentlane/npl');
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({
      query: '* | stats count by source_type | head 10',
      time_range,
      limit: 10,
      dataset: 'logs',
    });
  });

  it('executes agentLaneSql over OCSF 1.10.0 DuckDB views and validates row ceiling', async () => {
    const fetch = mockFetch({
      body: {
        storage_backend: 'nanostore',
        ocsf_version: '1.10.0',
        columns: ['process.name', 'execs'],
        rows: [{ 'process.name': 'powershell.exe', execs: 42 }],
        row_count: 1,
        truncated: false,
        rows_scanned: 1200,
        segments_scanned: 3,
        execution_time_ms: 14.2,
        quota: SAMPLE_QUOTA,
      },
    });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });
    const sql = 'SELECT "process.name", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1 LIMIT 10';
    const res = await client.agentLaneSql({ sql, time_range, limit: 10 });

    expect(res.success).toBe(true);
    expect(res.data?.rows).toEqual([{ 'process.name': 'powershell.exe', execs: 42 }]);
    expect(res.data?.segments_scanned).toBe(3);
    expect(client.getDetectedBackend()).toBe('nanostore');
    expect(fetch.mock.calls[0][0]).toBe('http://localhost:5173/api/agentlane/sql');
  });

  it('refuses invalid limits and withholds oversized Agent Lane SQL/nPL results', async () => {
    const fetch = mockFetch(
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          results: [{ a: 1 }, { a: 2 }, { a: 3 }],
          row_count: 3,
          total_count: 3,
          truncated: false,
          execution_time_ms: 1,
          quota: SAMPLE_QUOTA,
        },
      },
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          columns: ['x'],
          rows: [{ x: 1 }, { x: 2 }],
          row_count: 2,
          truncated: false,
          rows_scanned: 2,
          segments_scanned: 1,
          execution_time_ms: 1,
          quota: SAMPLE_QUOTA,
        },
      },
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });
    expect((await client.agentLaneNpl({ query: 'class_uid=1007', limit: 1001 })).error?.code).toBe('RESULT_LIMIT');
    expect((await client.agentLaneSql({ sql: 'SELECT 1', limit: 0 })).error?.code).toBe('RESULT_LIMIT');
    expect(fetch).not.toHaveBeenCalled();

    const nplOver = await client.agentLaneNpl({ query: 'class_uid=1007', limit: 2 });
    expect(nplOver.success).toBe(false);
    expect(nplOver.error?.code).toBe('RESULT_LIMIT');

    const sqlOver = await client.agentLaneSql({ sql: 'SELECT 1', limit: 1 });
    expect(sqlOver.success).toBe(false);
    expect(sqlOver.error?.code).toBe('RESULT_LIMIT');
  });

  it('transparently adapts search() and searchSql() to /api/agentlane/{npl,sql} for nal_* tokens', async () => {
    const fetch = mockFetch(
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          results: [{ class_uid: 3002 }],
          row_count: 1,
          total_count: 1,
          truncated: false,
          execution_time_ms: 5,
          quota: SAMPLE_QUOTA,
        },
      },
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          columns: ['cnt'],
          rows: [{ cnt: 7 }],
          row_count: 1,
          truncated: false,
          rows_scanned: 7,
          segments_scanned: 1,
          execution_time_ms: 6,
          quota: SAMPLE_QUOTA,
        },
      },
    );
    const client = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      apiKey: 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });

    const npl = await client.search({ query: 'class_uid=3002 | head 5', time_range, limit: 5 });
    expect(npl.success).toBe(true);
    expect(npl.data?.results).toEqual([{ class_uid: 3002 }]);
    expect(fetch.mock.calls[0][0]).toBe('http://localhost:5173/api/agentlane/npl');

    const sql = await client.searchSql({ sql: 'SELECT COUNT(*) AS cnt FROM ocsf_events LIMIT 1', time_range, limit: 5 });
    expect(sql.success).toBe(true);
    expect(sql.data?.results).toEqual([{ cnt: 7 }]);
    expect(sql.data?.column_order).toEqual(['cnt']);
    expect(fetch.mock.calls[1][0]).toBe('http://localhost:5173/api/agentlane/sql');
  });
});

describe('nano/spool Agent Lane error handling', () => {
  it('surfaces actionable messages for AGENTLANE_DISABLED, AGENTLANE_SQL_REJECTED, AGENTLANE_IP_DENIED, allowlist_required, and quota errors', async () => {
    mockFetch(
      {
        status: 403,
        body: { error: { code: 'AGENTLANE_DISABLED', message: 'Agent Lane is disabled by administrator settings' } },
      },
      {
        status: 400,
        body: {
          error: {
            code: 'AGENTLANE_SQL_REJECTED',
            message: 'Agent Lane SQL rejected: Cross-schema table reference `main.*` is forbidden',
          },
        },
      },
      {
        status: 403,
        body: {
          error: {
            code: 'AGENTLANE_IP_DENIED',
            message: 'Client IP address is not permitted by Agent Lane CIDR allowlist',
          },
        },
      },
      {
        status: 409,
        body: { error: 'allowlist_required', message: 'Configure at least one CIDR before minting external tokens' },
      },
      {
        status: 429,
        headers: { 'retry-after': '17' },
        body: {
          error: {
            code: 'AGENTLANE_RATE_LIMITED',
            message: 'Agent Lane rate limit exceeded (30 queries/min per token); retry after 17s',
          },
        },
      },
      {
        status: 408,
        body: { error: { code: 'AGENTLANE_QUERY_TIMEOUT', message: 'Agent Lane query timed out after 30s' } },
      },
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    const disabled = await client.getAgentLaneSchema();
    expect(disabled.success).toBe(false);
    expect(disabled.error?.code).toBe('AGENTLANE_DISABLED');
    expect(disabled.error?.message).toContain('Settings → Agent Lane');
    expect(disabled.error?.message).toContain('HTTP 403');

    const rejected = await client.agentLaneSql({ sql: 'SELECT * FROM main.ocsf_events LIMIT 1' });
    expect(rejected.success).toBe(false);
    expect(rejected.error?.code).toBe('AGENTLANE_SQL_REJECTED');
    expect(rejected.error?.message).toContain('DuckDB sandbox');
    expect(rejected.error?.message).toContain('ocsf_events');

    const ipDenied = await client.getAgentLaneSchema();
    expect(ipDenied.success).toBe(false);
    expect(ipDenied.error?.code).toBe('AGENTLANE_IP_DENIED');
    expect(ipDenied.error?.message).toContain('CIDR allowlist');

    // Control-plane string error envelope (`allowlist_required`)
    const allowlist = await client.getAgentLaneSchema();
    expect(allowlist.success).toBe(false);
    expect(allowlist.error?.code).toBe('allowlist_required');
    expect(allowlist.error?.message).toContain('0.0.0.0/0 is rejected');

    const rateLimited = await client.agentLaneNpl({ query: 'class_uid=1007' });
    expect(rateLimited.success).toBe(false);
    expect(rateLimited.error?.code).toBe('AGENTLANE_RATE_LIMITED');
    expect(rateLimited.error?.details?.retry_after_secs).toBe(17);
    expect(rateLimited.error?.message).toContain('17s');

    const timeout = await client.agentLaneSql({ sql: 'SELECT COUNT(*) FROM ocsf_events' });
    expect(timeout.success).toBe(false);
    expect(timeout.error?.code).toBe('AGENTLANE_QUERY_TIMEOUT');
    expect(timeout.error?.message).toContain('class-specific OCSF view');
  });

  it('appends DuckDB SQL migration hints when ClickHouse functions fail in DuckDB', async () => {
    mockFetch({
      status: 400,
      body: {
        error: {
          code: 'QUERY_ERROR',
          message: 'Query execution failed: DuckDB SQL execution error: Catalog Error: Scalar Function with name jsonextractstring does not exist!',
        },
      },
    });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });
    const res = await client.agentLaneSql({ sql: "SELECT JSONExtractString(raw_event_json, 'a') FROM ocsf_events" });
    expect(res.success).toBe(false);
    expect(res.error?.message).toContain("json_extract_string(raw_event_json, '$.path.to.field')");

    expect(
      appendDuckDbMigrationHint('Scalar Function with name toStartOfInterval does not exist'),
    ).toContain('date_trunc');
    expect(
      appendDuckDbMigrationHint('Binder Error: Referenced column "src_endpoint" not found in FROM clause!'),
    ).toContain('double quotes');
    expect(extractSpoolAgentLaneErrorCode({ error: 'allowlist_required' })).toBe('allowlist_required');
    expect(formatSpoolAgentLaneError('AGENTLANE_LICENSE_SUSPENDED', undefined)).toContain('Enterprise license');
  });
});
