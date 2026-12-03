# Getting Started with nano-investigator

An MCP server that turns Claude Code (or any MCP client) into an interactive SOC analyst workstation. Search logs, triage alerts, investigate cases, and hunt threats — all through natural language.

## Prerequisites

- Node.js >= 20.0.0
- pnpm >= 9.0.0
- A running nano instance

## Install

```bash
git clone <repo-url> nano-investigator
cd nano-investigator
pnpm install
pnpm build
```

## Configure your MCP client

Add nano-investigator to your MCP client config. For Claude Code, add to `~/.claude/settings.json` (or your project's `.mcp.json`):

```json
{
  "mcpServers": {
    "nano-investigator": {
      "command": "node",
      "args": ["/path/to/nano-investigator/packages/mcp-server/dist/index.cjs"],
      "env": {
        "NANOSIEM_API_URL": "https://nanosiem.example.com:3000",
        "NANOSIEM_API_KEY": "your-api-key",
        "NANOSIEM_SEARCH_URL": "https://nanosiem.example.com:3002"
      }
    }
  }
}
```

| Variable | Required | Description |
|----------|----------|-------------|
| `NANOSIEM_API_URL` | Yes* | nano API URL (port 3000 or unified `nano/spool` origin; *optional in isolated Agent Lane mode when `NANOSIEM_AGENTLANE_URL` is set with `NANOSIEM_AGENTLANE_TOKEN` or a `nal_*` token) |
| `NANOSIEM_API_KEY` | Yes* | API key (`X-API-Key`), JWT, or `nal_*` Agent Lane bearer token (*optional when `NANOSIEM_BEARER_TOKEN` or `NANOSIEM_AGENTLANE_TOKEN` is set) |
| `NANOSIEM_SEARCH_URL` | No | Search service URL (port 3002). Falls back to `NANOSIEM_API_URL` if not set. |
| `NANOSIEM_AGENTLANE_URL` | No | Dedicated `nano/spool` native Agent Lane URL. Falls back to `NANOSIEM_SEARCH_URL`, then `NANOSIEM_API_URL`. |
| `NANOSIEM_AGENTLANE_TOKEN` | No | Dedicated `nal_*` bearer token sent on `/api/agentlane/*` requests. |
| `NANOSIEM_BEARER_TOKEN` | No | Explicit `Authorization: Bearer` token (JWT or `nal_*`). |

The server also reads `.env` / `.env.local` files from the working directory.

## API key permissions

Each tool publishes its exact, versioned requirement in MCP `_meta` under
`io.nano/permission-requirements`. The tables below are useful key profiles;
clients should use the tool metadata as the authoritative contract.

### Investigation baseline

| Permission | What it enables |
|------------|-----------------|
| `search:view` | Read saved searches and the active OCSF schema |
| `search:execute` | Execute and explain nPL, field stats, extended-schema discovery |
| `log_sources:view` | Read pipeline state, inputs, releases, Add data and onboarding status |
| `lookup:view` | Execute nPL searches that use the `lookup` command |
| `detections:view` | View detection rules, matches, stats |
| `alerts:view` | List and view alerts |
| `cases:view` | List and view cases, wall entries, related cases |
| `enrichments:view` | IP enrichment |
| `prevalence:view` | Prevalence lookups |
| `notebooks:view` | Read notebooks, entries, references |
| `risk:view` | Risk scores, entity context, activity, and overview |
| `mitre:view` | ATT&CK data and technique details |
| `dashboards:view` | Read dashboards and run nPL dashboard panels |
| `parser_repositories:view` | Browse the prebuilt parser catalog |

Raw SQL is not part of the baseline. nPL is the primary search surface and works
with `search:execute`. Grant `search:sql` only for queries nPL cannot express,
such as cross-table joins, prevalence-state aggregates, or direct `ext` JSON
access. Raw SQL is also rejected when the API principal is source-scoped, so
granting the scope does not bypass source isolation.

### Optional — investigation writes

| Permission | What it enables |
|------------|-----------------|
| `cases:create` | Create new cases |
| `cases:edit` | Edit and merge cases, attach alerts, update non-closed status |
| `cases:close` | Close or reopen cases |
| `cases:assign` | Assign cases to analysts |
| `cases:comment` | Add case wall entries |
| `notebooks:create` | Create investigation notebooks |
| `notebooks:edit` | Add entries/references and update notebooks |
| `notebooks:share` | Share notebooks |
| `search:save` | Save a reusable search |
| `search:share` | Create a shared-search link |
| `risk:clear` | Reset one entity's accumulated risk |
| `dashboards:create` | Create dashboards |
| `dashboards:edit` | Update dashboards |

### Ingestion diagnostics and authoring

Investigator ingestion tools are read-only. `log_sources:view` reads pipelines, push status, cloud pulls and source onboarding. `parser_repositories:view` reads synced parser catalogs; `enrichments:view` also enables the hosted connector catalog, and connector feed status requires both `enrichments:view` and `log_sources:view`. Optional subreads report unavailable when the caller lacks authority.

Use nano Desktop or nanodac for draft edits, preview, release, rollback, repository sync/import and delivery setup. Their tool metadata describes the required write permissions. Investigator does not need transport or credential write scopes for diagnosis.

### Optional — sensitive context

| Permission | What it enables |
|------------|-----------------|
| `settings:ai` | Read organizational context |
| `audit:view` | Read the audit trail |

The server exposes no delete tool for cases, alerts, dashboards, log sources, or
source configurations. Broader key permissions do not create tools that are not
in the MCP inventory.

## Verify it works

Once configured, start a Claude Code session and try:

```
> how many alerts fired today?

> is the SIEM healthy?
```

Claude will call `get_alert_counts` and `health_check` behind the scenes.

## Quick commands to try

### Search & explore

```
> search for failed logins in the last 24 hours
> any DNS activity to .ru domains this week?
> what source types are available?
> show me the top talkers by bytes out in the last hour
```

### Alert triage

```
> show me today's critical alerts
> investigate alert 456
> how many alerts fired this week?
```

### Entity investigation

```
> what do we know about 10.5.2.40?
> is 203.0.113.50 a known IOC?
> how common is svchost.exe running on macOS hosts?
> investigate user jsmith — anything unusual in the last 48h?
```

### Cases & notebooks

```
> open cases assigned to me
> create a case for the DNS exfil from 10.5.2.40
> add a finding to the notebook for case 789
> any previous investigations involving xyz.ru?
```

### Risk & prevalence

```
> who are the riskiest entities right now?
> what should I be looking at first this morning?
> find artifacts seen for the first time today
```

### Threat hunting

```
> hunt for lateral movement in the last 7 days
> look for beacon-like traffic to external IPs
> any credential dumping activity on Windows hosts?
```

## Available tools

The full tool catalog, grouped by category:

### nano/spool Native Agent Lane (3)
`agentlane_schema` `agentlane_npl` `agentlane_sql`

### Search (9)
`search` `search_sql` `get_schema` `explain_query` `get_field_values` `list_saved_searches` `get_saved_search` `save_search` `create_shared_search`

### Alerts (3)
`list_alerts` `get_alert` `get_alert_counts`

### Cases (12)
`list_cases` `get_case` `review_case` `get_case_stats` `get_related_cases` `create_case` `update_case` `change_case_status` `assign_case` `add_alert_to_case` `add_case_wall_entry` `merge_cases`

### Notebooks (9)
`list_notebooks` `get_notebook` `get_notebook_entries` `find_notebooks_by_reference` `create_notebook` `add_notebook_entry` `add_notebook_reference` `update_notebook` `share_notebook`

### Dashboards (7)
`get_dashboard_schema` `validate_dashboard` `dashboard_panel_query` `list_dashboards` `get_dashboard` `create_dashboard` `update_dashboard`

### Detections (3)
`list_detections` `get_detection` `get_detection_matches`

### Prevalence (3)
`get_prevalence` `get_rare_artifacts` `get_new_artifacts`

### Risk (5)
`get_risky_entities` `get_risk_overview` `get_entity_risk_timeline` `get_entity_risk_activity` `reset_entity_risk`

### Enrichment (2)
`get_entity_context` `lookup_ip`

### MITRE ATT&CK (2)
`get_mitre_technique` `get_mitre_coverage`

### System (4)
`get_source_types` `get_org_context` `health_check` `get_audit_trail`

### Ingestion diagnostics (18)
`list_pipelines` `get_pipeline` `explain_pipeline` `list_log_sources` `get_log_source` `list_parser_repositories` `get_parser_repository_sync_status` `browse_parser_repository` `get_repository_parser` `list_data_sources` `get_connector_status` `get_onboarding_status` `get_add_data_guidance` `get_log_source_health` `get_pipeline_releases` `get_pipeline_inputs` `get_add_data_status` `get_ingest_credential_activity`

Read pipeline drafts, release rollouts, input bindings, Add data delivery, onboarding plans and synced parser repositories. Use nano Desktop or nanodac for authoring, preview, release and rollback. Never paste credentials into chat. See [the capability matrix](docs/ingestion-capability-matrix.md).

## Resources & prompts

The server also exposes **MCP resources** (context that gets loaded into the conversation) and **prompts** (structured investigation workflows):

**Resources:**
- `nano://sql-guide` — SQL & Agent Lane query guide (`nano/spool` DuckDB SQL, hosted `lake_sql`, ClickHouse compatibility)
- `nano://agentlane/skill-pack` — Live `nano/spool` OCSF 1.10.0 Skill Pack (`skill_markdown`) when connected, or static DuckDB SQL reference
- `nanosiem://schema/ocsf` — OCSF 1.10.0 field catalog & `nano/spool` DuckDB views (the legacy `nanosiem://schema/udm` URI still resolves, deprecated) organized by investigation scenario
- `nanosiem://reference/npl` — nPL query language reference
- `nanosiem://reference/playbooks/{type}` — Investigation playbooks (brute_force, lateral_movement, data_exfil, malware, phishing, insider_threat, generic)

**Prompts:**
- `investigate_alert` — Full alert triage workflow
- `hunt_entity` — Entity-focused threat hunt
- `hunt_campaign` — Proactive campaign hunting
- `morning_briefing` — SOC shift handoff briefing
- `agentlane_investigate` — Dedicated `nano/spool` OCSF 1.10.0 + DuckDB SQL Agent Lane investigation workflow

## Development

```bash
pnpm dev          # watch mode (rebuilds on change)
pnpm test         # run tests
pnpm typecheck    # type check without emitting
pnpm clean        # remove build artifacts
```
