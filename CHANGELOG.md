# Changelog

## Unreleased — nano/spool native Agent Lane & OCSF 1.10.0 DuckDB SQL (`v2.5.0-rc.1`)

- Add first-class `nano/spool` native Agent Lane support in `@nano-rs/investigator-core` (`getAgentLaneSchema`, `agentLaneNpl`, `agentLaneSql`, backend detection for `format: "nano-agentlane-native-schema/1"` / `storage_backend: "nanostore"` vs ClickHouse, and `Authorization: Bearer` support for `nal_*` tokens, JWTs, `NANOSIEM_AGENTLANE_TOKEN`, `NANOSIEM_BEARER_TOKEN`, and `NANOSIEM_AGENTLANE_URL`).
- Add MCP tools `agentlane_schema`, `agentlane_npl`, and `agentlane_sql` with authoritative permission metadata, read-only annotations, strict 1000-row bounds, and `get_schema` fallback/enrichment for `nano/spool`.
- Teach OCSF `1.10.0` field paths and DuckDB SQL idioms over unqualified `ocsf_events` and per-class `ocsf_*` views across tools, resources (`nano://sql-guide`, `nano://agentlane/skill-pack`, `nanosiem://schema/ocsf`, `nanosiem://reference/npl`, `nanosiem://reference/vrl-parsers`), backend-aware MCP prompts (`investigate_alert`, `hunt_entity`, `hunt_campaign`, `morning_briefing`, `agentlane_investigate`), and the `nano-spool-agentlane` skill — while preserving ClickHouse compatibility when connected to a ClickHouse Agent Lane.
- Preserve structured `nano/spool` error codes (`AGENTLANE_DISABLED`, `AGENTLANE_LICENSE_SUSPENDED`, `AGENTLANE_SQL_REJECTED`, `AGENTLANE_IP_DENIED`, `allowlist_required`, `AGENTLANE_RATE_LIMITED`, `AGENTLANE_POOL_BUSY`, `AGENTLANE_QUERY_TIMEOUT`, `AGENTLANE_BACKEND_UNAVAILABLE`, `AGENTLANE_UNAVAILABLE`) with actionable remediation guidance and ClickHouse-to-DuckDB migration hints.

## 0.3.1 — OCSF-only agent teaching (NAN-5271)

Prompts, playbooks, the nPL reference and the shipped skills now teach OCSF field paths and enums only: email playbook uses `email.from` / `email.to` / `email.subject`; HTTP uploads use `http_request.http_method` and `http_request.url.url_string`; status filters use `status_id`; process launches use `class_uid=1007 activity_id=1`; threat-intel hits use the `enrichments.ioc_*_threat_type` paths. Authentication (3002) queries use `user.name` (the account; `actor.user.name` is empty on that class), cross-class user lookups OR `actor.user.name` and `user.name`, firewall examples use `disposition_id`, and the enum cheat sheet lists the full blocked-disposition and logon-type sets. The field reference resource moves to `nanosiem://schema/ocsf`; the old `nanosiem://schema/udm` URI still resolves (unlisted, deprecated). The stale `.claude/skills` copies are synced from `skills/`. A guard test fails if a prompt, resource, tool description or skill teaches a UDM short name (`user=`, `src_ip`, `src_host`, `process_name`, `command_line`, `action=`, `event_type`, `*_unified`, …).

## SOAR tools (NAN-4375)

Add 26 tools for tenant SOAR: settings, catalog packs (install/upgrade/remove), connections (create/update/test/remove), actions (list/run), flows (validate/create/update/remove/run), runs (list/detail/cancel) and approvals (read). Requests are contract-tested against the tenant OpenAPI spec (`fixtures/soar-openapi.json`, refreshed by `scripts/refresh-soar-openapi.mjs`). Writes require `user_confirmed=true`. Action and flow runs are external side effects with a confirmation-free `dry_run`. Credentials are write-only and redacted everywhere. The `soar_workflow` prompt and `skills/soar-automation` are included. Enabling SOAR and approving runs remain human-session-only in nano. Output redaction moved to the shared `tools/redaction.ts`.

## Ingestion diagnostics (NAN-4015)

Read pipeline drafts, inputs, runtime capabilities, release rollouts, Add data delivery, source onboarding plans and synced parser repositories. Tool names and schemas align with nanodac. Ingestion writes and legacy transport/credential onboarding shortcuts move to nano Desktop or nanodac; see [migration details](docs/ingestion-capability-matrix.md#migration).

## investigator-core 0.2.0 / investigator-mcp-server 0.2.0

- Support lean-lake durable search admission, status polling and verified result pages. Preserve the 1000-row interactive ceiling, fail closed on inconsistent/oversized pages, and report timeout/job failures without returning partial results.
- Preserve tenant path base URLs; send X-API-Key and a curl-compatible User-Agent. Refuse redirects with credentials. Normalize hosted route_not_available responses.
- Reject the legacy separate source_type argument with guidance to use metadata.log_source in the query; the lake backend otherwise silently ignores it.
- Discover canonical OCSF 1.9 fields through /api/schema/fields. Update query examples, parser guidance and investigation prompts; retain legacy schema URI/type/output aliases for compatibility.
- Use full backend entity context and the real entity risk timeline route. Add lookup_ioc for tenant TI providers and correct permission metadata.
- Gate absent open-core enterprise features and hosted mutations requiring an interactive session. Add detection rule pagination (list_detections now returns rules and page metadata).
- Add offline handler-shaped fixtures and coordinator-only live smoke. No tool renames. Other server packages are local tools with no lake endpoints and remain unchanged.

Publication and desktop version pins are deferred to the coordinator after hosted/open-core live smoke.
