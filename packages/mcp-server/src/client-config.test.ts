import { afterEach, describe, expect, it, vi } from 'vitest';
import { NANO_SPOOL_OCSF_VERSION, NANO_SPOOL_SCHEMA_FORMAT, NANO_SPOOL_STORAGE_BACKEND } from '@nano-rs/investigator-core';
import { createClientFromEnv, resolveClientConfig } from './client-config.js';
import { handleSearchTool } from './tools/search.js';

const TOKEN = 'nal_0123456789abcdefghjkmnpqrs_secretvalue1234567890';

const MINIMAL_SPOOL_SCHEMA = {
  format: NANO_SPOOL_SCHEMA_FORMAT,
  storage_backend: NANO_SPOOL_STORAGE_BACKEND,
  ocsf_version: NANO_SPOOL_OCSF_VERSION,
  generated_at: '2026-12-03T01:00:00Z',
  endpoints: {
    npl: '/api/agentlane/npl',
    sql: '/api/agentlane/sql',
    schema: '/api/agentlane/schema',
  },
  total_segments: 1,
  total_rows: 10,
  store_generation: 1,
  time_coverage: {
    min_event_time_ms: 1796169600000,
    max_event_time_ms: 1796256000000,
    min_time: '2026-12-02T00:00:00Z',
    max_time: '2026-12-03T00:00:00Z',
  },
  active_source_types: [],
  active_classes: [],
  views: [
    { name: 'ocsf_events', class_uid: null, description: 'All OCSF 1.10.0 events', row_count: 10 },
  ],
  promoted_columns: [
    { name: 'timestamp', duckdb_type: 'VARCHAR', category: 'Time', description: 'ISO-8601 UTC' },
  ],
  quota: {
    tier_name: 'standard',
    max_concurrent_queries: 2,
    max_queries_per_minute: 30,
    max_rows: 2000,
    timeout_secs: 30,
    max_memory_mb: 256,
    duckdb_threads: 2,
    max_scan_rows: 250000,
  },
  skill_pack: {
    name: 'nano-agentlane-ocsf-1.10',
    ocsf_version: '1.10.0',
    skill_markdown: '# Skill pack',
    examples: [],
  },
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('MCP client environment config (isolated Agent Lane startup — P2)', () => {
  it('falls back apiUrl to NANOSIEM_AGENTLANE_URL when NANOSIEM_AGENTLANE_TOKEN is set without NANOSIEM_API_URL', async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(MINIMAL_SPOOL_SCHEMA), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ cases: [], total: 0 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      );
    vi.stubGlobal('fetch', fetch);

    const config = resolveClientConfig({
      NANOSIEM_AGENTLANE_URL: 'https://agentlane.example.test',
      NANOSIEM_AGENTLANE_TOKEN: TOKEN,
    });
    expect(config.apiUrl).toBe('https://agentlane.example.test');
    expect(config.agentLaneUrl).toBe('https://agentlane.example.test');
    expect(config.agentLaneToken).toBe(TOKEN);

    const client = createClientFromEnv({
      NANOSIEM_AGENTLANE_URL: 'https://agentlane.example.test',
      NANOSIEM_AGENTLANE_TOKEN: `Bearer ${TOKEN}`,
    });
    expect(client.isAgentLaneOnlyToken()).toBe(true);

    const schemaRes = await handleSearchTool('get_schema', {}, client);
    expect(schemaRes.isError).not.toBe(true);
    expect(fetch.mock.calls[0][0]).toBe('https://agentlane.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);

    // Non-Agent-Lane call still never transmits agentLaneToken
    await client.listCases();
    expect(fetch.mock.calls[1][0]).toBe('https://agentlane.example.test/api/cases');
    expect(fetch.mock.calls[1][1].headers.Authorization).toBeUndefined();
  });

  it('falls back apiUrl to NANOSIEM_AGENTLANE_URL with nal_* NANOSIEM_BEARER_TOKEN (raw or Bearer-prefixed)', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify(MINIMAL_SPOOL_SCHEMA), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetch);

    const rawConfig = resolveClientConfig({
      NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
      NANOSIEM_BEARER_TOKEN: TOKEN,
    });
    expect(rawConfig.apiUrl).toBe('https://spool.example.test');

    const prefixedClient = createClientFromEnv({
      NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
      NANOSIEM_BEARER_TOKEN: `Bearer ${TOKEN}`,
    });
    expect(prefixedClient.isAgentLaneOnlyToken()).toBe(true);

    const res = await handleSearchTool('get_schema', {}, prefixedClient);
    expect(res.isError).not.toBe(true);
    expect(fetch.mock.calls[0][0]).toBe('https://spool.example.test/api/agentlane/schema');
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);
  });

  it('falls back apiUrl to NANOSIEM_AGENTLANE_URL with nal_* NANOSIEM_API_KEY', () => {
    const config = resolveClientConfig({
      NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
      NANOSIEM_API_KEY: `Bearer ${TOKEN}`,
    });
    expect(config.apiUrl).toBe('https://spool.example.test');
    expect(createClientFromEnv({
      NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
      NANOSIEM_API_KEY: `Bearer ${TOKEN}`,
    }).isAgentLaneOnlyToken()).toBe(true);
  });

  it('still requires NANOSIEM_API_URL when NANOSIEM_AGENTLANE_URL is absent or paired with non-Agent-Lane auth', () => {
    expect(() => resolveClientConfig({ NANOSIEM_API_KEY: 'ns_regular' })).toThrow(/NANOSIEM_API_URL/);
    expect(() =>
      resolveClientConfig({
        NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
        NANOSIEM_API_KEY: 'ns_regular',
      }),
    ).toThrow(/NANOSIEM_API_URL/);
    expect(() =>
      resolveClientConfig({
        NANOSIEM_AGENTLANE_URL: 'https://spool.example.test',
      }),
    ).toThrow(/Authentication is required/);
  });

  it('preserves standard NANOSIEM_API_URL and hosted us.nano.rs detection', () => {
    const hosted = resolveClientConfig({
      NANOSIEM_API_URL: 'https://us.nano.rs',
      NANOSIEM_API_KEY: 'ns_hosted',
    });
    expect(hosted.apiUrl).toBe('https://us.nano.rs');
    expect(hosted.deployment).toBe('hosted');
  });
});
