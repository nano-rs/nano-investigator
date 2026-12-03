/**
 * nano-investigator MCP Server
 *
 * SOC operations MCP server for nano — search, triage, investigate, hunt.
 */

import { existsSync, readFileSync } from 'fs';
import { join, dirname } from 'path';

/**
 * Load environment variables from .env file
 */
function loadEnvFile(startDir: string, maxDepth = 3): void {
  const envFiles = ['.env', '.env.local'];
  let currentDir = startDir;
  let depth = 0;

  while (currentDir !== '/' && depth < maxDepth) {
    for (const envFile of envFiles) {
      const envPath = join(currentDir, envFile);
      if (existsSync(envPath)) {
        try {
          const content = readFileSync(envPath, 'utf-8');
          for (const line of content.split('\n')) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;

            const eqIndex = trimmed.indexOf('=');
            if (eqIndex > 0) {
              const key = trimmed.slice(0, eqIndex).trim();
              let value = trimmed.slice(eqIndex + 1).trim();

              if (
                (value.startsWith('"') && value.endsWith('"')) ||
                (value.startsWith("'") && value.endsWith("'"))
              ) {
                value = value.slice(1, -1);
              }

              if (!process.env[key]) {
                process.env[key] = value;
              }
            }
          }
        } catch {
          // Ignore errors reading .env file
        }
        return;
      }
    }
    currentDir = dirname(currentDir);
    depth++;
  }
}

// Load .env file from cwd
loadEnvFile(process.cwd());

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListResourcesRequestSchema,
  ReadResourceRequestSchema,
  ListPromptsRequestSchema,
  GetPromptRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { NanosiemClient } from '@nano-rs/investigator-core';

declare const __PACKAGE_VERSION__: string;

// Tools
import { TOOLS as SEARCH_TOOLS, handleSearchTool } from './tools/search.js';
import { TOOLS as ALERTS_TOOLS, handleAlertsTool } from './tools/alerts.js';
import { TOOLS as CASES_TOOLS, handleCasesTool } from './tools/cases.js';
import { TOOLS as NOTEBOOKS_TOOLS, handleNotebooksTool } from './tools/notebooks.js';
import { TOOLS as DASHBOARDS_TOOLS, handleDashboardsTool } from './tools/dashboards.js';
import { TOOLS as DETECTIONS_TOOLS, handleDetectionsTool } from './tools/detections.js';
import { TOOLS as PREVALENCE_TOOLS, handlePrevalenceTool } from './tools/prevalence.js';
import { TOOLS as RISK_TOOLS, handleRiskTool } from './tools/risk.js';
import { TOOLS as ENRICHMENT_TOOLS, handleEnrichmentTool } from './tools/enrichment.js';
import { TOOLS as MITRE_TOOLS, handleMitreTool } from './tools/mitre.js';
import { TOOLS as SYSTEM_TOOLS, handleSystemTool } from './tools/system.js';
import { TOOLS as RECON_TOOLS, handleReconTool } from './tools/recon.js';
import { TOOLS as SOAR_TOOLS, handleSoarTool } from './tools/soar.js';
import { withPermissionRequirements } from './tool-permissions.js';

import { INGESTION_TOOLS, handleIngestionTool } from './tools/ingestion.js';

import { TOOLS as AGENT_LANE_TOOLS, handleAgentLaneTool } from './tools/agent-lane.js';
import { TOOLS as SPOOL_AGENTLANE_TOOLS, handleSpoolAgentLaneTool } from './tools/spool-agentlane.js';
import type { AgentToolName } from '@nano-rs/investigator-core';

// Resources
import { OCSF_SCHEMA_RESOURCE, OCSF_SCHEMA_CONTENT, OCSF_SCHEMA_URI, LEGACY_SCHEMA_URI } from './resources/ocsf-schema.js';
import { NPL_REFERENCE_RESOURCE, NPL_REFERENCE_CONTENT, NPL_REFERENCE_URI } from './resources/npl-reference.js';
import {
  SQL_GUIDE_RESOURCE,
  SQL_GUIDE_CONTENT,
  SQL_GUIDE_URI,
  SPOOL_SKILL_PACK_RESOURCE,
  SPOOL_SKILL_PACK_STATIC_CONTENT,
  SPOOL_SKILL_PACK_URI,
} from './resources/sql-guide.js';
import { VRL_PARSERS_RESOURCE, VRL_PARSERS_CONTENT, VRL_PARSERS_URI } from './resources/vrl-parsers.js';
import { getPlaybookResources, getPlaybookContent, PLAYBOOK_URI_PREFIX } from './resources/playbooks.js';

// Prompts
import { INVESTIGATE_PROMPT, getInvestigatePrompt } from './prompts/investigate.js';
import { HUNT_ENTITY_PROMPT, HUNT_CAMPAIGN_PROMPT, getHuntEntityPrompt, getHuntCampaignPrompt } from './prompts/hunt.js';
import { MORNING_BRIEFING_PROMPT, getMorningBriefingPrompt } from './prompts/triage.js';
import { BUILD_PARSER_PROMPT, getBuildParserPrompt } from './prompts/build-parser.js';
import { SOAR_WORKFLOW_PROMPT, getSoarWorkflowPrompt } from './prompts/soar.js';
import { AGENTLANE_INVESTIGATE_PROMPT, getAgentLaneInvestigatePrompt } from './prompts/spool-guidance.js';

// ==================== Tool Registry ====================

const RETIRED_CELL_TOOLS = new Set(['get_prevalence', 'get_entity_risk_timeline', 'lookup_ioc', 'lookup_ip', 'get_entity_context', 'get_rare_artifacts', 'get_new_artifacts', 'get_risky_entities', 'get_risk_overview', 'get_entity_risk_activity']);

const ALL_TOOLS = withPermissionRequirements([
  ...SEARCH_TOOLS,
  ...AGENT_LANE_TOOLS,
  ...SPOOL_AGENTLANE_TOOLS,
  ...ALERTS_TOOLS,
  ...CASES_TOOLS,
  ...NOTEBOOKS_TOOLS,
  ...DASHBOARDS_TOOLS,
  ...DETECTIONS_TOOLS,
  ...PREVALENCE_TOOLS,
  ...RISK_TOOLS,
  ...ENRICHMENT_TOOLS,
  ...MITRE_TOOLS,
  ...SYSTEM_TOOLS,
  ...INGESTION_TOOLS,
  ...RECON_TOOLS,
  ...SOAR_TOOLS,
].filter(t => !RETIRED_CELL_TOOLS.has(t.name)));

// Map tool names to their category handler
const AGENT_LANE_TOOL_NAMES = new Set(AGENT_LANE_TOOLS.map(t => t.name));
const SPOOL_AGENTLANE_TOOL_NAMES = new Set(SPOOL_AGENTLANE_TOOLS.map(t => t.name));
const SEARCH_TOOL_NAMES = new Set(SEARCH_TOOLS.map((t) => t.name));
const ALERTS_TOOL_NAMES = new Set(ALERTS_TOOLS.map((t) => t.name));
const CASES_TOOL_NAMES = new Set(CASES_TOOLS.map((t) => t.name));
const NOTEBOOKS_TOOL_NAMES = new Set(NOTEBOOKS_TOOLS.map((t) => t.name));
const DASHBOARDS_TOOL_NAMES = new Set(DASHBOARDS_TOOLS.map((t) => t.name));
const DETECTIONS_TOOL_NAMES = new Set(DETECTIONS_TOOLS.map((t) => t.name));
const PREVALENCE_TOOL_NAMES = new Set(PREVALENCE_TOOLS.map((t) => t.name));
const RISK_TOOL_NAMES = new Set(RISK_TOOLS.map((t) => t.name));
const ENRICHMENT_TOOL_NAMES = new Set(ENRICHMENT_TOOLS.map((t) => t.name));
const MITRE_TOOL_NAMES = new Set(MITRE_TOOLS.map((t) => t.name));
const SYSTEM_TOOL_NAMES = new Set(SYSTEM_TOOLS.map((t) => t.name));
const RECON_TOOL_NAMES = new Set(RECON_TOOLS.map((t) => t.name));
const SOAR_TOOL_NAMES = new Set(SOAR_TOOLS.map((t) => t.name));

const INGESTION_TOOL_NAMES = new Set(INGESTION_TOOLS.map((t) => t.name));

// ==================== Client Setup ====================

let _client: NanosiemClient | null = null;

function getClient(): NanosiemClient {
  if (_client) return _client;

  const apiUrl = process.env.NANOSIEM_API_URL;
  const apiKey = process.env.NANOSIEM_API_KEY;
  const bearerToken = process.env.NANOSIEM_BEARER_TOKEN;
  const agentLaneToken = process.env.NANOSIEM_AGENTLANE_TOKEN;
  const searchUrl = process.env.NANOSIEM_SEARCH_URL;
  const agentLaneUrl = process.env.NANOSIEM_AGENTLANE_URL;

  if (!apiUrl) {
    throw new Error(
      'NANOSIEM_API_URL environment variable is required. Set it to your nano API URL (e.g., https://nanosiem.example.com:3000)'
    );
  }
  if (!apiKey && !bearerToken && !agentLaneToken) {
    throw new Error(
      'Authentication is required: set NANOSIEM_API_KEY (API key, JWT, or nal_* token), NANOSIEM_BEARER_TOKEN, or NANOSIEM_AGENTLANE_TOKEN.'
    );
  }

  _client = new NanosiemClient({
    apiUrl,
    searchUrl,
    agentLaneUrl,
    apiKey,
    bearerToken,
    agentLaneToken,
    deployment: process.env.NANOSIEM_DEPLOYMENT === 'open-core'
      ? 'open-core'
      : (process.env.NANOSIEM_DEPLOYMENT === 'hosted' || new URL(apiUrl).hostname === 'us.nano.rs' ? 'hosted' : undefined),
  });
  return _client;
}

// ==================== Server Setup ====================

const server = new Server(
  {
    name: 'nano-investigator',
    version: __PACKAGE_VERSION__,
  },
  {
    capabilities: {
      tools: {},
      resources: {},
      prompts: {},
    },
  }
);

// ==================== Tool Handlers ====================

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: ALL_TOOLS,
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (RETIRED_CELL_TOOLS.has(name)) throw new Error("Retired cell tool; use guarded agent tools with reason after lake_sql discovery");
  const toolArgs = (args || {}) as Record<string, unknown>;
  const client = getClient();

  if (AGENT_LANE_TOOL_NAMES.has(name as AgentToolName)) return handleAgentLaneTool(name as AgentToolName, toolArgs, client);
  if (SPOOL_AGENTLANE_TOOL_NAMES.has(name)) return handleSpoolAgentLaneTool(name, toolArgs, client);
  if (SEARCH_TOOL_NAMES.has(name)) return handleSearchTool(name, toolArgs, client);
  if (ALERTS_TOOL_NAMES.has(name)) return handleAlertsTool(name, toolArgs, client);
  if (CASES_TOOL_NAMES.has(name)) return handleCasesTool(name, toolArgs, client);
  if (NOTEBOOKS_TOOL_NAMES.has(name)) return handleNotebooksTool(name, toolArgs, client);
  if (DASHBOARDS_TOOL_NAMES.has(name)) return handleDashboardsTool(name, toolArgs, client);
  if (DETECTIONS_TOOL_NAMES.has(name)) return handleDetectionsTool(name, toolArgs, client);
  if (PREVALENCE_TOOL_NAMES.has(name)) return handlePrevalenceTool(name, toolArgs, client);
  if (RISK_TOOL_NAMES.has(name)) return handleRiskTool(name, toolArgs, client);
  if (ENRICHMENT_TOOL_NAMES.has(name)) return handleEnrichmentTool(name, toolArgs, client);
  if (MITRE_TOOL_NAMES.has(name)) return handleMitreTool(name, toolArgs, client);
  if (SYSTEM_TOOL_NAMES.has(name)) return handleSystemTool(name, toolArgs, client);
  if (INGESTION_TOOL_NAMES.has(name)) return handleIngestionTool(name, toolArgs, client);
  if (RECON_TOOL_NAMES.has(name)) return handleReconTool(name, toolArgs, client);
  if (SOAR_TOOL_NAMES.has(name)) return handleSoarTool(name, toolArgs, client);

  return {
    content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    isError: true,
  };
});

// ==================== Resource Handlers ====================

const STATIC_RESOURCES = [
  SQL_GUIDE_RESOURCE,
  SPOOL_SKILL_PACK_RESOURCE,
  OCSF_SCHEMA_RESOURCE,
  NPL_REFERENCE_RESOURCE,
  VRL_PARSERS_RESOURCE,
];

server.setRequestHandler(ListResourcesRequestSchema, async () => ({
  resources: [
    ...STATIC_RESOURCES,
    ...getPlaybookResources(),
  ],
}));

server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
  const { uri } = request.params;
  const liveSpoolSchema = _client?.getCachedSpoolSchema() ?? null;

  if (uri === SQL_GUIDE_URI) {
    const liveAppend = liveSpoolSchema?.skill_pack?.skill_markdown
      ? `\n\n---\n\n## Connected nano/spool Live Skill Pack\n\n${liveSpoolSchema.skill_pack.skill_markdown}`
      : '';
    return {
      contents: [{ uri, mimeType: 'text/markdown', text: SQL_GUIDE_CONTENT + liveAppend }],
    };
  }

  if (uri === SPOOL_SKILL_PACK_URI) {
    const text = liveSpoolSchema?.skill_pack?.skill_markdown || SPOOL_SKILL_PACK_STATIC_CONTENT;
    return {
      contents: [{ uri, mimeType: 'text/markdown', text }],
    };
  }

  if (uri === OCSF_SCHEMA_URI || uri === LEGACY_SCHEMA_URI) {
    return {
      contents: [{ uri, mimeType: 'text/markdown', text: OCSF_SCHEMA_CONTENT }],
    };
  }

  if (uri === NPL_REFERENCE_URI) {
    return {
      contents: [{ uri, mimeType: 'text/markdown', text: NPL_REFERENCE_CONTENT }],
    };
  }

  if (uri === VRL_PARSERS_URI) {
    return {
      contents: [{ uri, mimeType: 'text/markdown', text: VRL_PARSERS_CONTENT }],
    };
  }

  if (uri.startsWith(PLAYBOOK_URI_PREFIX + '/')) {
    const type = uri.slice(PLAYBOOK_URI_PREFIX.length + 1);
    const content = getPlaybookContent(type);
    if (content) {
      return {
        contents: [{ uri, mimeType: 'text/markdown', text: content }],
      };
    }
  }

  throw new Error(`Resource not found: ${uri}`);
});

// ==================== Prompt Handlers ====================

const ALL_PROMPTS = [
  INVESTIGATE_PROMPT,
  HUNT_ENTITY_PROMPT,
  HUNT_CAMPAIGN_PROMPT,
  MORNING_BRIEFING_PROMPT,
  BUILD_PARSER_PROMPT,
  SOAR_WORKFLOW_PROMPT,
  AGENTLANE_INVESTIGATE_PROMPT,
];

server.setRequestHandler(ListPromptsRequestSchema, async () => ({
  prompts: ALL_PROMPTS,
}));

server.setRequestHandler(GetPromptRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const promptArgs = (args || {}) as Record<string, string | undefined>;
  const promptContext = {
    backend: _client?.getDetectedBackend(),
    schema: _client?.getCachedSpoolSchema() ?? null,
  };

  switch (name) {
    case 'investigate_alert':
      return getInvestigatePrompt(promptArgs, promptContext);
    case 'hunt_entity':
      return getHuntEntityPrompt(promptArgs, promptContext);
    case 'hunt_campaign':
      return getHuntCampaignPrompt(promptArgs, promptContext);
    case 'morning_briefing':
      return getMorningBriefingPrompt(promptArgs, promptContext);
    case 'build_parser':
      return getBuildParserPrompt(promptArgs);
    case 'soar_workflow':
      return getSoarWorkflowPrompt(promptArgs);
    case 'agentlane_investigate':
      return getAgentLaneInvestigatePrompt(promptArgs, promptContext);
    default:
      throw new Error(`Unknown prompt: ${name}`);
  }
});

// ==================== Start Server ====================

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);

  console.error('nano-investigator MCP server started');
  console.error(`Tools: ${ALL_TOOLS.length}`);
  console.error(`Resources: ${STATIC_RESOURCES.length + getPlaybookResources().length}`);
  console.error(`Prompts: ${ALL_PROMPTS.length}`);
  console.error('');
  console.error('Environment variables:');
  console.error('  NANOSIEM_API_URL         - nano API URL (port 3000 or unified origin)');
  console.error('  NANOSIEM_API_KEY         - API key, JWT, or nal_* Agent Lane token');
  console.error('  NANOSIEM_SEARCH_URL      - Search service URL (port 3002, optional)');
  console.error('  NANOSIEM_AGENTLANE_URL   - Dedicated nano/spool Agent Lane URL (optional, defaults to search URL)');
  console.error('  NANOSIEM_AGENTLANE_TOKEN - Dedicated nal_* Agent Lane bearer token (optional)');
  console.error('  NANOSIEM_BEARER_TOKEN    - Bearer token (JWT or nal_*) alternative to NANOSIEM_API_KEY (optional)');
}

main().catch((error) => {
  console.error('Failed to start nano-investigator:', error);
  process.exit(1);
});
