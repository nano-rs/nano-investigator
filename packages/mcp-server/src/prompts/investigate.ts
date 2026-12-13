import { AGENT_WINDOW_GUIDANCE } from './agent-window.js';
import {
  buildBackendQueryGuidance,
  resolvePromptBackend,
  type PromptBackendContext,
} from './spool-guidance.js';
/**
 * Alert investigation prompt
 */

export const INVESTIGATE_PROMPT = {
  name: 'investigate_alert',
  description:
    'Structured workflow for investigating a nano alert. Guides through reading the alert, understanding the detection rule, enriching entities, searching for related activity, and making a triage recommendation.',
  arguments: [
    {
      name: 'alert_id',
      description: 'The alert ID to investigate',
      required: true,
    },
    {
      name: 'depth',
      description: 'Investigation depth: "quick" (1-2 tool calls), "standard" (3-5), "deep" (5-15)',
      required: false,
    },
    {
      name: 'backend',
      description: 'Optional backend hint: "nanostore" (nano/spool OCSF 1.10.0 / DuckDB SQL), "clickhouse", or "lake"',
      required: false,
    },
  ],
};

export function getInvestigatePrompt(
  args: Record<string, string | undefined>,
  context?: PromptBackendContext,
): {
  description: string;
  messages: Array<{ role: 'user'; content: { type: 'text'; text: string } }>;
} {
  const alertId = args.alert_id ?? 'unknown';
  const depth = args.depth ?? 'standard';
  const backendGuidance = buildBackendQueryGuidance(
    resolvePromptBackend(args, context),
    context?.schema,
  );

  return {
    description: `Investigate alert ${alertId}`,
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `${AGENT_WINDOW_GUIDANCE}

${backendGuidance}

You are investigating alert ${alertId} from nano.

Investigation depth: ${depth}

Follow this investigation process:

1. **READ** the alert using get_alert(${alertId}) — understand what fired and why. Note the rule_id, severity, matched events, and any triage information.

2. **READ** the detection rule using get_detection(rule_id) — understand the detection logic, MITRE mapping, and critically the ai_triage_hints (ignore_when/suspicious_when guidance the detection author wrote).

3. **ASSESS** based on the ai_triage_hints:
   - Do any ignore_when conditions apply? If so, lean toward false positive.
   - Do any suspicious_when conditions apply? If so, lean toward true positive.
   - What additional context does the hints suggest gathering?

4. **READ STAMPS FIRST** — use lake_sql for sealed hours, scoped to the alert's entity and source, and inspect the prevalence at ingest time (stamp) and ingest IOC matches. Discover namespace/table by calling lake_sql without sql. Recent unsealed data uses search.
   - Only when current counts or unstamped artifacts (65535) matter, call guarded prevalence on at most 10 known values with a one-sentence reason.
   - Only for a specific unresolved question use guarded risk_scores, resolve_identity (event timestamp) or lookup, each with reason and explicit bounds. Never enrich every hit or sweep.

5. **SEARCH** for related activity — run 1-2 focused queries to expand context:
   - What else did the alerting entity do around the same time?
   - Are there similar patterns from other entities? Scope that search by the alert's source (\`metadata.log_source=…\`) or class, not a bare \`*\`.
   - Start every query with a source, class, entity or keyword term. A bare \`*\` reads every source and slows every other query; if one is truly needed keep the window to 4h or less.
   - Tool choice: use search with OCSF field paths; read stamped prevalence in lake_sql first. Use lake_sql for sealed hours and bounded cell feature tools for enrichment.

6. **CHECK HISTORY** — call get_related_cases to see if we've investigated this before:
   - If a related case exists, what was the disposition? Was it FP or TP?
   - This prevents re-investigating known patterns

7. **PRESENT** findings and recommend:
   - **FALSE POSITIVE** → Explain why, recommend closing with specific disposition
   - **NEEDS INVESTIGATION** → Explain concerns, recommend opening a case
   - **TRUE POSITIVE** → Explain impact, recommend immediate actions (block, isolate, escalate)

${depth === 'quick' ? 'QUICK MODE: Limit to steps 1-3 only. Read alert and rule, make a quick assessment.' : ''}
${depth === 'deep' ? 'DEEP MODE: Be thorough. Follow all branches, read ingest stamps for the scoped artifacts, build a complete timeline.' : ''}

IMPORTANT: Do NOT investigate more than 2 levels deep without presenting findings and asking the analyst for direction on next steps.`,
        },
      },
    ],
  };
}
