import { NanosiemClient, type NanosiemClientConfig } from '@nano-rs/investigator-core';

function isNalBearerToken(value: string | undefined): boolean {
  if (!value) return false;
  return value.trim().replace(/^Bearer\s+/i, '').startsWith('nal_');
}

/**
 * Resolve NanosiemClientConfig from MCP server environment variables.
 *
 * Supports isolated Agent Lane mode without `NANOSIEM_API_URL`: when
 * `NANOSIEM_AGENTLANE_URL` is set alongside `NANOSIEM_AGENTLANE_TOKEN`
 * (or a `nal_*` token in `NANOSIEM_BEARER_TOKEN` / `NANOSIEM_API_KEY`),
 * `apiUrl` falls back to `NANOSIEM_AGENTLANE_URL`.
 */
export function resolveClientConfig(env: NodeJS.ProcessEnv): NanosiemClientConfig {
  const configuredApiUrl = env.NANOSIEM_API_URL?.trim() || undefined;
  const apiKey = env.NANOSIEM_API_KEY?.trim() || undefined;
  const bearerToken = env.NANOSIEM_BEARER_TOKEN?.trim() || undefined;
  const agentLaneToken = env.NANOSIEM_AGENTLANE_TOKEN?.trim() || undefined;
  const searchUrl = env.NANOSIEM_SEARCH_URL?.trim() || undefined;
  const agentLaneUrl = env.NANOSIEM_AGENTLANE_URL?.trim() || undefined;

  const hasIsolatedAgentLaneAuth = Boolean(
    agentLaneToken || isNalBearerToken(bearerToken) || isNalBearerToken(apiKey),
  );
  const apiUrl =
    configuredApiUrl ??
    (agentLaneUrl && hasIsolatedAgentLaneAuth ? agentLaneUrl : undefined);

  if (!apiUrl) {
    if (agentLaneUrl && !apiKey && !bearerToken && !agentLaneToken) {
      throw new Error(
        'Authentication is required: set NANOSIEM_AGENTLANE_TOKEN, NANOSIEM_BEARER_TOKEN (nal_* token), or NANOSIEM_API_KEY.',
      );
    }
    throw new Error(
      'NANOSIEM_API_URL environment variable is required (or set NANOSIEM_AGENTLANE_URL with NANOSIEM_AGENTLANE_TOKEN or a nal_* token for isolated Agent Lane mode). Set it to your nano API URL (e.g., https://nanosiem.example.com:3000)',
    );
  }
  if (!apiKey && !bearerToken && !agentLaneToken) {
    throw new Error(
      'Authentication is required: set NANOSIEM_API_KEY (API key, JWT, or nal_* token), NANOSIEM_BEARER_TOKEN, or NANOSIEM_AGENTLANE_TOKEN.',
    );
  }

  return {
    apiUrl,
    searchUrl,
    agentLaneUrl,
    apiKey,
    bearerToken,
    agentLaneToken,
    deployment:
      env.NANOSIEM_DEPLOYMENT === 'open-core'
        ? 'open-core'
        : env.NANOSIEM_DEPLOYMENT === 'hosted' || new URL(apiUrl).hostname === 'us.nano.rs'
          ? 'hosted'
          : undefined,
  };
}

export function createClientFromEnv(env: NodeJS.ProcessEnv = process.env): NanosiemClient {
  return new NanosiemClient(resolveClientConfig(env));
}
