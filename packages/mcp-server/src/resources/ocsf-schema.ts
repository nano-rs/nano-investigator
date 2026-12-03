/** OCSF field reference (MCP resource). */
export const OCSF_SCHEMA_URI = 'nanosiem://schema/ocsf';
/**
 * Pre-0.3.1 URI for the same content. Still readable so existing clients and
 * saved prompts keep working, but no longer listed. Deprecated.
 */
export const LEGACY_SCHEMA_URI = 'nanosiem://schema/udm';
export const OCSF_SCHEMA_RESOURCE = {
  uri: OCSF_SCHEMA_URI,
  name: 'OCSF 1.10.0 Field Reference',
  description: 'Canonical OCSF 1.10.0 field paths and nano/spool DuckDB views; call agentlane_schema (nano/spool) or get_schema for the live deployment field universe.',
  mimeType: 'text/markdown',
};
export const OCSF_SCHEMA_CONTENT = `# OCSF 1.10.0 Investigation Fields

Call \`agentlane_schema\` (on nano/spool) or \`get_schema\` (on hosted lake / ClickHouse) before building queries. Use the exact canonical OCSF paths exposed by that deployment (OCSF 1.10.0 on nano/spool; OCSF 1.9/1.10 on hosted lake).

## Core Canonical Fields
- \`actor.user.name\`, \`actor.user.uid\`, \`actor.user.domain\`: acting user on process, file, registry, network, HTTP, DNS, and cloud API events
- \`user.name\`, \`user.uid\`, \`user.domain\`: target account on Authentication (3002, \`ocsf_authentication\`) and Authorize Session (3003, \`ocsf_authorize_session\`) events
- \`device.hostname\`, \`device.ip\`, \`device.os.name\`: endpoint where the event occurred
- \`src_endpoint.ip\`, \`src_endpoint.port\`, \`src_endpoint.hostname\`, \`dst_endpoint.ip\`, \`dst_endpoint.port\`, \`dst_endpoint.hostname\`: network peers
- \`source_type\`, \`metadata.log_source\`, \`metadata.product.name\`, \`metadata.product.vendor_name\`: log source & product routing
- \`process.name\`, \`process.pid\`, \`process.file.path\`, \`process.cmd_line\`, \`process.file.hashes.sha256\`, \`process.parent_process.name\`, \`process.parent_process.cmd_line\`: process execution & ancestry
- \`file.name\`, \`file.path\`, \`file.hashes.sha256\`: file activity & hashes
- \`query.hostname\`, \`query.type\`, \`rcode_id\`: DNS activity
- \`http_request.http_method\`, \`http_request.url.hostname\`, \`http_request.url.url_string\`, \`http_request.user_agent\`, \`http_response.code\`: HTTP activity
- \`api.operation\`, \`api.service.name\`, \`cloud.provider\`, \`cloud.region\`, \`cloud.account.uid\`: cloud / SaaS API audit events
- \`finding_info.uid\`, \`finding_info.title\`, \`risk_score\`: detection findings (\`ocsf_detection_finding\`, requires \`detections:view\`)
- \`timestamp\`, \`time\`, \`event_time_ms\`, \`class_uid\`, \`category_uid\`, \`activity_id\`, \`type_uid\`, \`severity_id\`: event timing and taxonomy
- \`raw_event_json\` (nano/spool DuckDB): full nested OCSF 1.10.0 JSON document; extract unpromoted fields via \`json_extract_string(raw_event_json, '$.path.to.field')\`

## nano/spool Materialized DuckDB Views (Unqualified Names Only)
- \`ocsf_events\` (all classes), \`ocsf_file_activity\` (1001), \`ocsf_module_activity\` (1005), \`ocsf_process_activity\` (1007), \`ocsf_detection_finding\` (2004), \`ocsf_authentication\` (3002), \`ocsf_authorize_session\` (3003), \`ocsf_network_activity\` (4001), \`ocsf_http_activity\` (4002), \`ocsf_dns_activity\` (4003), \`ocsf_api_activity\` (6003), \`ocsf_registry_key_activity\` (201001), \`ocsf_registry_value_activity\` (201002)
- In DuckDB SQL on nano/spool, double-quote dotted column names: \`"src_endpoint.ip"\`, \`"process.cmd_line"\`, \`"actor.user.name"\`, \`"user.name"\`. Never prefix views with \`main.\` or query \`events\` / \`system.*\`.

## Querying Patterns
- Use \`agentlane_npl\` / \`search\` with explicit time bounds and a limit of at most 1000.
- Example (nPL): \`(actor.user.name="admin" OR user.name="admin") | stats count by device.hostname | sort -count | head 20\`
- Example (nPL): \`src_endpoint.ip="192.0.2.1" | table time, dst_endpoint.ip, dst_endpoint.port\`
- Example (nano/spool DuckDB SQL): \`SELECT "user.name", "src_endpoint.ip", COUNT(*) AS failures FROM ocsf_authentication WHERE status_id = 2 GROUP BY 1, 2 ORDER BY failures DESC LIMIT 25\`
- Cross-class questions: OR the class-specific paths. User: \`(actor.user.name="x" OR user.name="x")\`. Host: \`(device.hostname="x" OR src_endpoint.hostname="x" OR dst_endpoint.hostname="x")\`.

## OCSF Enum Codes (Compare as Integers)
- \`class_uid\` / \`activity_id\`: 3002 + \`activity_id=1\` = logon; 1007 + \`activity_id=1\` = process launch
- \`status_id\`: 1 Success, 2 Failure
- \`disposition_id\`: 1 Allowed, 2 Blocked (3 Quarantined, 4 Isolated, 6 Dropped, 25 Rejected, 26 Unauthorized also mean blocked)
- \`action_id\`: 1 Allowed, 2 Denied
- \`logon_type_id\`: interactive (2, 10 RDP, 11, 12 cached); network (3, 8 cleartext)
- \`rcode_id\`: 0 NoError, 3 NXDomain

Never assume a field exists: check \`agentlane_schema\` (on nano/spool), \`get_schema\`, and \`get_field_values\`.
`;
