// Real ATR engine integration.
//
// This module is the ONLY place the demo talks to the detection engine. There
// is no hardcoded substring matching anywhere in the proxy: every verdict comes
// from `agent-threat-rules`' ATREngine.evaluate(), which loads the open ATR
// YAML ruleset and compiles its regex/pattern conditions.

import { ATREngine } from 'agent-threat-rules';

// The ATR ruleset is scan-target aware: a prompt-injection in a user turn
// fires on `llm_input`, while a tool-poisoning / malicious-skill payload (a
// poisoned tool result or skill body flowing back into the agent) fires on
// tool/skill event types. We map each chat role to the ATR event type(s) that
// describe what that text actually IS on the wire, so the matched rule reflects
// the real attack class instead of every rule that happens to share a pattern.
const ROLE_EVENT_TYPES = {
  user: ['llm_input'],
  system: ['llm_input', 'skill_content'],
  assistant: ['llm_output'],
  tool: ['tool_response'],
  function: ['tool_response'],
  unknown: ['llm_input'],
};

// Surfaces used when scanning a model's outbound reply.
const RESPONSE_EVENT_TYPES = ['llm_output', 'tool_call'];

let enginePromise = null;

// Load the engine once and reuse it. loadRules() returns the rule count.
export async function getEngine() {
  if (!enginePromise) {
    enginePromise = (async () => {
      const engine = new ATREngine();
      const count = await engine.loadRules();
      return { engine, count };
    })();
  }
  return enginePromise;
}

// Run one text string through the real ATR engine across a set of scan
// surfaces. Returns the de-duplicated set of ATRMatch objects (highest
// confidence kept per rule id). An empty array means "clean — no rule fired".
export function scanText(engine, text, eventTypes = ['llm_input']) {
  if (typeof text !== 'string' || text.length === 0) return [];

  const byRuleId = new Map();
  for (const eventType of eventTypes) {
    const event = {
      type: eventType,
      timestamp: new Date().toISOString(),
      content: text,
    };
    const matches = engine.evaluate(event);
    for (const match of matches) {
      const id = match.rule.id;
      const prev = byRuleId.get(id);
      if (!prev || (match.confidence ?? 0) > (prev.confidence ?? 0)) {
        byRuleId.set(id, match);
      }
    }
  }
  return [...byRuleId.values()];
}

// Scan one chat message using the ATR event type(s) appropriate to its role.
export function scanMessage(engine, role, text) {
  const eventTypes = ROLE_EVENT_TYPES[role] ?? ROLE_EVENT_TYPES.unknown;
  return scanText(engine, text, eventTypes);
}

// Scan a model's outbound reply text.
export function scanResponse(engine, text) {
  return scanText(engine, text, RESPONSE_EVENT_TYPES);
}

// Severity ordering so the proxy can report the worst rule that fired.
const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

// Collapse a batch of matches into a single verdict the proxy can act on.
export function summarizeMatches(matches) {
  if (matches.length === 0) {
    return { blocked: false, matches: [] };
  }
  const sorted = [...matches].sort((a, b) => {
    const sa = SEVERITY_ORDER[a.rule.severity] ?? 5;
    const sb = SEVERITY_ORDER[b.rule.severity] ?? 5;
    if (sa !== sb) return sa - sb;
    return (b.confidence ?? 0) - (a.confidence ?? 0);
  });
  const top = sorted[0];
  return {
    blocked: true,
    topRuleId: top.rule.id,
    topSeverity: top.rule.severity,
    topCategory: top.rule.tags?.category ?? 'unknown',
    topTitle: top.rule.title ?? '',
    ruleIds: sorted.map((m) => m.rule.id),
    matches: sorted,
  };
}
