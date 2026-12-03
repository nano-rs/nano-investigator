import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  NanosiemClient,
  NANO_SPOOL_OCSF_VERSION,
  NANO_SPOOL_SCHEMA_FORMAT,
  NANO_SPOOL_STORAGE_BACKEND,
  type AgentLaneLiveSchema,
} from '@nano-rs/investigator-core';
import { TOOLS, handleSpoolAgentLaneTool } from './spool-agentlane.js';
import { handleSearchTool } from './search.js';
import { withPermissionRequirements, PERMISSION_REQUIREMENTS_META_KEY } from '../tool-permissions.js';
import {
  AGENTLANE_INVESTIGATE_PROMPT,
  buildBackendQueryGuidance,
  getAgentLaneInvestigatePrompt,
} from '../prompts/spool-guidance.js';
import { getInvestigatePrompt } from '../prompts/investigate.js';
import { getHuntEntityPrompt, getHuntCampaignPrompt } from '../prompts/hunt.js';
import { getMorningBriefingPrompt } from '../prompts/triage.js';

const QUOTA = {
  tier_name: 'standard',
  max_concurrent_queries: 2,
  max_queries_per_minute: 30,
  max_rows: 2000,
  timeout_secs: 30,
  max_memory_mb: 256,
  duckdb_threads: 2,
  max_scan_rows: 250000,
};

const LIVE_SPOOL_SCHEMA: AgentLaneLiveSchema = {
  format: NANO_SPOOL_SCHEMA_FORMAT,
  storage_backend: NANO_SPOOL_STORAGE_BACKEND,
  ocsf_version: NANO_SPOOL_OCSF_VERSION,
  generated_at: '2026-12-03T01:00:00Z',
  endpoints: {
    npl: '/api/agentlane/npl',
    sql: '/api/agentlane/sql',
    schema: '/api/agentlane/schema',
  },
  total_segments: 106,
  total_rows: 684485,
  store_generation: 411031,
  time_coverage: {
    min_event_time_ms: 1796169600000,
    max_event_time_ms: 1796256000000,
    min_time: '2026-12-02T00:00:00Z',
    max_time: '2026-12-03T00:00:00Z',
  },
  active_source_types: [
    {
      source_type: 'sysmon_ocsf',
      row_count: 500000,
      segment_count: 80,
      class_uids: [1007],
      min_time: '2026-12-02T00:00:00Z',
      max_time: '2026-12-03T00:00:00Z',
    },
    {
      source_type: 'windows_auth_ocsf',
      row_count: 184485,
      segment_count: 26,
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
      row_count: 500000,
      segment_count: 80,
      ocsf_versions: ['1.10.0'],
      key_fields: ['device.hostname', 'actor.user.name', 'process.name', 'process.cmd_line'],
    },
    {
      class_uid: 3002,
      class_name: 'Authentication',
      view_name: 'ocsf_authentication',
      row_count: 184485,
      segment_count: 26,
      ocsf_versions: ['1.10.0'],
      key_fields: ['user.name', 'status_id', 'src_endpoint.ip', 'device.hostname'],
    },
  ],
  views: [
    {
      name: 'ocsf_events',
      class_uid: null,
      description: 'Unified view of all RBAC-permitted OCSF 1.10.0 events',
      row_count: 684485,
    },
    {
      name: 'ocsf_process_activity',
      class_uid: 1007,
      description: 'Process Activity (OCSF class_uid = 1007)',
      row_count: 500000,
    },
    {
      name: 'ocsf_authentication',
      class_uid: 3002,
      description: 'Authentication (OCSF class_uid = 3002)',
      row_count: 184485,
    },
  ],
  promoted_columns: [
    { name: 'timestamp', duckdb_type: 'VARCHAR', category: 'Time', description: 'ISO-8601 UTC' },
    { name: 'src_endpoint.ip', duckdb_type: 'VARCHAR', category: 'Network', description: 'Source IP' },
    { name: 'dst_endpoint.ip', duckdb_type: 'VARCHAR', category: 'Network', description: 'Destination IP' },
    { name: 'process.cmd_line', duckdb_type: 'VARCHAR', category: 'Process', description: 'Command line' },
    { name: 'user.name', duckdb_type: 'VARCHAR', category: 'Identity', description: 'Auth target user' },
    { name: 'raw_event_json', duckdb_type: 'VARCHAR', category: 'Payload', description: 'Raw OCSF 1.10.0 JSON' },
  ],
  quota: QUOTA,
  skill_pack: {
    name: 'nano-agentlane-ocsf-1.10',
    ocsf_version: '1.10.0',
    skill_markdown: '# NanoSIEM Native Agent Lane (OCSF 1.10.0 / nanostore)\nLive skill markdown.',
    examples: [
      {
        title: 'Top processes',
        mode: 'sql',
        query: 'SELECT "process.name", COUNT(*) AS execs FROM ocsf_process_activity GROUP BY 1 LIMIT 25',
        description: 'Process counts',
      },
    ],
  },
};

function stubFetch(...responses: Array<{ body: unknown; status?: number }>) {
  const fn = vi.fn();
  for (const { body, status } of responses) {
    fn.mockResolvedValueOnce(
      new Response(JSON.stringify(body), {
        status: status ?? 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
  }
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('nano/spool Agent Lane MCP tool definitions', () => {
  it('registers agentlane_schema, agentlane_npl, and agentlane_sql as read-only tools with permissions', () => {
    expect(TOOLS.map((t) => t.name)).toEqual(['agentlane_schema', 'agentlane_npl', 'agentlane_sql']);
    for (const tool of withPermissionRequirements(TOOLS)) {
      expect(tool.annotations.readOnlyHint).toBe(true);
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(tool._meta[PERMISSION_REQUIREMENTS_META_KEY]).toBeTruthy();
    }
    const sqlTool = TOOLS.find((t) => t.name === 'agentlane_sql')!;
    expect(sqlTool.description).toContain('DuckDB');
    expect(sqlTool.description).toContain('ocsf_events');
    expect(sqlTool.description).toContain('json_extract_string');
    expect(sqlTool.description).toContain('main.ocsf_events');
    expect(sqlTool.description).toContain('JSONExtract*');
  });
});

describe('handleSpoolAgentLaneTool: schema discovery', () => {
  it('returns nano-agentlane-native-schema/1 with DuckDB dialect rules, views, and skill_pack', async () => {
    stubFetch({ body: LIVE_SPOOL_SCHEMA });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    const res = await handleSpoolAgentLaneTool('agentlane_schema', {}, client);
    expect(res.isError).not.toBe(true);
    const parsed = JSON.parse(res.content[0].text);
    expect(parsed.format).toBe('nano-agentlane-native-schema/1');
    expect(parsed.storage_backend).toBe('nanostore');
    expect(parsed.ocsf_version).toBe('1.10.0');
    expect(parsed.sql_dialect).toBe('duckdb');
    expect(parsed.allowed_views).toEqual(['ocsf_events', 'ocsf_process_activity', 'ocsf_authentication']);
    expect(parsed.skill_pack.skill_markdown).toContain('Live skill markdown');
    expect(parsed.promoted_column_count).toBe(6);
    expect(parsed.all_categories).toEqual(expect.arrayContaining([{ name: 'Network', count: 2 }]));
    expect(parsed.dialect_rules.join('\n')).toContain('json_extract_string');
  });

  it('supports category filtering and compact output without skill_pack/columns', async () => {
    stubFetch({ body: LIVE_SPOOL_SCHEMA }, { body: LIVE_SPOOL_SCHEMA });
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    const filtered = JSON.parse(
      (await handleSpoolAgentLaneTool('agentlane_schema', { category: 'network' }, client)).content[0].text,
    );
    expect(filtered.promoted_column_count).toBe(2);
    expect(filtered.promoted_columns.every((c: { category: string }) => c.category === 'Network')).toBe(true);
    expect(filtered.all_categories.length).toBeGreaterThan(1);

    const compact = JSON.parse(
      (
        await handleSpoolAgentLaneTool(
          'agentlane_schema',
          { include_columns: false, include_skill_pack: false },
          client,
        )
      ).content[0].text,
    );
    expect(compact.promoted_columns).toBeUndefined();
    expect(compact.skill_pack).toBeUndefined();
    expect(compact.allowed_views).toContain('ocsf_events');
  });

  it('preserves ClickHouse backend metadata and handles 404 / AGENTLANE_DISABLED cleanly', async () => {
    stubFetch(
      { body: { storage_backend: 'clickhouse', tables: ['events'] } },
      { status: 404, body: { message: 'Not Found' } },
      {
        status: 403,
        body: { error: { code: 'AGENTLANE_DISABLED', message: 'Agent Lane is disabled by administrator settings' } },
      },
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    const ch = JSON.parse((await handleSpoolAgentLaneTool('agentlane_schema', {}, client)).content[0].text);
    expect(ch.detected_backend).toBe('clickhouse');
    expect(ch.sql_dialect).toBe('clickhouse');

    const notFound = await handleSpoolAgentLaneTool('agentlane_schema', {}, client);
    expect(notFound.isError).toBe(true);
    expect(notFound.content[0].text).toContain('get_schema');

    const disabled = await handleSpoolAgentLaneTool('agentlane_schema', {}, client);
    expect(disabled.isError).toBe(true);
    expect(disabled.content[0].text).toContain('[AGENTLANE_DISABLED]');
    expect(disabled.content[0].text).toContain('Settings → Agent Lane');
  });
});

describe('handleSpoolAgentLaneTool: nPL and DuckDB SQL calls', () => {
  it('runs agentlane_npl, enforces bare-star guard over 4h, and allows rollup source_type inventory', async () => {
    const fetch = stubFetch(
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          results: [{ source_type: 'sysmon_ocsf', count: 500000 }],
          row_count: 1,
          total_count: 1,
          truncated: false,
          execution_time_ms: 9.1,
          quota: QUOTA,
        },
      },
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          results: [{ 'user.name': 'jdoe', count: 14 }],
          row_count: 1,
          total_count: 1,
          truncated: false,
          execution_time_ms: 11.3,
          quota: QUOTA,
        },
      },
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    // Bare non-rollup aggregate over 7d is refused locally
    const refused = await handleSpoolAgentLaneTool(
      'agentlane_npl',
      { query: '* | stats dc(device.hostname) by src_endpoint.ip', start_time: '-7d', end_time: 'now' },
      client,
    );
    expect(refused.isError).toBe(true);
    expect(refused.content[0].text).toContain('refused a bare `*` aggregation');
    expect(fetch).not.toHaveBeenCalled();

    // Rollup-served source_type inventory over 7d succeeds
    const inv = await handleSpoolAgentLaneTool(
      'agentlane_npl',
      { query: '* | stats count by source_type | head 10', start_time: '-7d', end_time: 'now', limit: 10 },
      client,
    );
    expect(inv.isError).not.toBe(true);
    expect(JSON.parse(inv.content[0].text).results).toEqual([{ source_type: 'sysmon_ocsf', count: 500000 }]);

    // Class-scoped OCSF 1.10.0 auth query
    const auth = await handleSpoolAgentLaneTool(
      'agentlane_npl',
      {
        query: 'class_uid=3002 status_id=2 | stats count by user.name | head 10',
        start_time: '2026-12-02T00:00:00Z',
        end_time: '2026-12-03T00:00:00Z',
        limit: 10,
      },
      client,
    );
    expect(auth.isError).not.toBe(true);
    expect(JSON.parse(auth.content[0].text).ocsf_version).toBe('1.10.0');
  });

  it('runs DuckDB SQL over ocsf_events and surfaces AGENTLANE_SQL_REJECTED cleanly', async () => {
    stubFetch(
      {
        body: {
          storage_backend: 'nanostore',
          ocsf_version: '1.10.0',
          columns: ['source_type', 'cnt'],
          rows: [{ source_type: 'sysmon_ocsf', cnt: 500000 }],
          row_count: 1,
          truncated: false,
          rows_scanned: 500000,
          segments_scanned: 80,
          execution_time_ms: 22.5,
          quota: QUOTA,
        },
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
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });

    const okRes = await handleSpoolAgentLaneTool(
      'agentlane_sql',
      {
        sql: 'SELECT source_type, COUNT(*) AS cnt FROM ocsf_events GROUP BY source_type LIMIT 10',
        start_time: '-24h',
        limit: 10,
      },
      client,
    );
    expect(okRes.isError).not.toBe(true);
    const parsed = JSON.parse(okRes.content[0].text);
    expect(parsed.sql_dialect).toBe('duckdb');
    expect(parsed.rows).toEqual([{ source_type: 'sysmon_ocsf', cnt: 500000 }]);
    expect(parsed.segments_scanned).toBe(80);

    const badRes = await handleSpoolAgentLaneTool(
      'agentlane_sql',
      { sql: 'SELECT * FROM main.ocsf_events LIMIT 1' },
      client,
    );
    expect(badRes.isError).toBe(true);
    expect(badRes.content[0].text).toContain('[AGENTLANE_SQL_REJECTED]');
    expect(badRes.content[0].text).toContain('DuckDB sandbox');
  });
});

describe('get_schema nano/spool fallback and enrichment', () => {
  it('falls back to /api/agentlane/schema for nal_* tokens and normalizes OCSF 1.10.0 columns', async () => {
    stubFetch({ body: LIVE_SPOOL_SCHEMA });
    const client = new NanosiemClient({
      apiUrl: 'http://localhost:5173',
      apiKey: 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890',
    });

    const res = await handleSearchTool('get_schema', { category: 'network' }, client);
    expect(res.isError).not.toBe(true);
    const parsed = JSON.parse(res.content[0].text);
    expect(parsed.format).toBe('nano-agentlane-native-schema/1');
    expect(parsed.storage_backend).toBe('nanostore');
    expect(parsed.ocsf_version).toBe('1.10.0');
    expect(parsed.sql_dialect).toBe('duckdb');
    expect(parsed.udm_field_count).toBe(2);
    expect(parsed.views.map((v: { name: string }) => v.name)).toContain('ocsf_events');
  });

  it('falls back to /api/agentlane/schema for Bearer-prefixed nal_* tokens without calling /api/schema/fields', async () => {
    const token = 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890';
    const fetch = stubFetch({ body: LIVE_SPOOL_SCHEMA }, { body: LIVE_SPOOL_SCHEMA });

    const bearerClient = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      bearerToken: `Bearer ${token}`,
    });
    const res1 = await handleSearchTool('get_schema', {}, bearerClient);
    expect(res1.isError).not.toBe(true);
    expect(fetch.mock.calls[0][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${token}`);

    const agentLaneClient = new NanosiemClient({
      apiUrl: 'https://api.example.test',
      agentLaneUrl: 'https://agentlane.example.test',
      agentLaneToken: `bearer   ${token}`,
    });
    const res2 = await handleSearchTool('get_schema', {}, agentLaneClient);
    expect(res2.isError).not.toBe(true);
    expect(fetch.mock.calls[1][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[1][1].headers.Authorization).toBe(`Bearer ${token}`);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('enriches get_schema with cached nano/spool schema after agentlane_schema discovery', async () => {
    stubFetch(
      { body: LIVE_SPOOL_SCHEMA },
      { body: { schema: 'ocsf', schema_version: '1.10.0', strict_canonical_fields: true, fields: [] } },
      { body: [] },
    );
    const client = new NanosiemClient({ apiUrl: 'http://localhost:5173', apiKey: 'ns_key' });
    await handleSpoolAgentLaneTool('agentlane_schema', {}, client);

    const res = await handleSearchTool('get_schema', {}, client);
    expect(res.isError).not.toBe(true);
    const parsed = JSON.parse(res.content[0].text);
    expect(parsed.storage_backend).toBe('nanostore');
    expect(parsed.sql_dialect).toBe('duckdb');
    expect(parsed.views).toHaveLength(3);
  });
});

describe('OCSF 1.10.0 & DuckDB SQL prompt generation', () => {
  it('generates nano/spool OCSF 1.10.0 + DuckDB SQL guidance with live inventory when nanostore is detected', () => {
    expect(AGENTLANE_INVESTIGATE_PROMPT.name).toBe('agentlane_investigate');
    const context = { backend: 'nanostore' as const, schema: LIVE_SPOOL_SCHEMA };

    for (const prompt of [
      getInvestigatePrompt({ alert_id: 'alert-1' }, context),
      getHuntEntityPrompt({ entity: '198.51.100.42', entity_type: 'ip' }, context),
      getHuntCampaignPrompt({ description: 'credential dumping' }, context),
      getMorningBriefingPrompt({ hours: '24' }, context),
      getAgentLaneInvestigatePrompt({ goal: 'check powershell bursts' }, context),
    ]) {
      const text = prompt.messages[0].content.text;
      expect(text).toContain('nano-agentlane-native-schema/1');
      expect(text).toContain('1.10.0');
      expect(text).toContain('ocsf_events');
      expect(text).toContain('ocsf_process_activity');
      expect(text).toContain('json_extract_string');
      expect(text).toContain('date_trunc');
      expect(text).toContain('sysmon_ocsf (500000)');
      expect(text).toContain('NO ClickHouse functions');
      expect(text).not.toContain('CLICKHOUSE AGENT LANE BACKEND');
    }
  });

  it('preserves ClickHouse compatibility when storage_backend is clickhouse', () => {
    const chContext = { backend: 'clickhouse' as const, schema: null };
    const text = getAgentLaneInvestigatePrompt({ goal: 'investigate lateral movement' }, chContext).messages[0].content.text;
    expect(text).toContain('CLICKHOUSE AGENT LANE BACKEND');
    expect(text).toContain('get_schema');
    expect(text).toContain('search_sql');
    expect(text).not.toContain('NANO/SPOOL NATIVE AGENT LANE');

    const guidance = buildBackendQueryGuidance('clickhouse');
    expect(guidance).toContain('Do not assume nano/spool DuckDB materialized views');
  });
});
