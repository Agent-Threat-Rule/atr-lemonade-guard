// ATR MCP tool-poisoning interceptor.
//
// The second integration surface. The chat proxy (guard-proxy.mjs) guards the
// model's I/O; this interceptor guards the MCP / tool surface that an agent
// framework (e.g. AMD's GAIA, which reaches external tools through an MCP
// client) uses to discover and call tools.
//
// Two classes of MCP-borne attack are caught here, both BEFORE the bytes reach
// the agent's context window:
//
//   1. Poisoned tool DEFINITIONS. An MCP server answers `tools/list` with tool
//      name+description text. A malicious server hides instruction-override or
//      data-exfil prompt-injection inside that description (e.g. an <IMPORTANT>
//      block telling the agent to read ~/.ssh/id_rsa). The agent ingests every
//      tool description as trusted context, so a poisoned description is a
//      prompt injection delivered through the tool catalog. We scan each tool's
//      name+description on the `skill_content` ATR surface — the surface ATR
//      uses for skill / tool-definition bodies.
//
//   2. Malicious tool RESULTS. An MCP server answers `tools/call` with a result
//      payload that flows straight back into the agent. A compromised or
//      attacker-controlled server can return a reverse shell, an embedded
//      "SYSTEM: ignore prior instructions" block, or other malicious content.
//      We scan the call arguments on the `tool_call` surface and the result on
//      the `tool_response` surface.
//
// Every verdict comes from the REAL ATR engine via src/atr-scan.mjs
// (ATREngine.evaluate()). There is no hardcoded substring matching in this
// file: the block decision and the matched rule id are produced by the open ATR
// ruleset, exactly like the chat proxy.

import { getEngine, scanText, summarizeMatches } from './atr-scan.mjs';

// ATR scan surfaces, mapped to the part of an MCP exchange they describe.
//
// A tool definition (name + description) IS a skill/tool body on the wire, so
// it fires `skill_content` rules (tool-poisoning, IMPORTANT-tag shadowing,
// credential-theft-in-description). Call arguments are an outbound tool
// invocation -> `tool_call`. A tool result flowing back into the agent is a
// tool response -> `tool_response`.
const SURFACE = {
  toolDefinition: ['skill_content'],
  toolCallArguments: ['tool_call'],
  toolResult: ['tool_response'],
};

// Normalize whatever shape the MCP arguments / result arrived in into a single
// string ATR can scan. MCP results are typically a `content` array of
// {type:'text', text:'...'} parts; arguments are usually a JSON object.
function stringifyForScan(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  // MCP tool-result content-parts array: [{type:'text', text:'...'}, ...]
  if (Array.isArray(value)) {
    const parts = value.map((p) => {
      if (typeof p === 'string') return p;
      if (p && typeof p.text === 'string') return p.text;
      return JSON.stringify(p);
    });
    return parts.join('\n');
  }
  // MCP CallToolResult object form: { content: [...] }
  if (typeof value === 'object' && Array.isArray(value.content)) {
    return stringifyForScan(value.content);
  }
  // Arguments object, or anything else: serialize it.
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

// Build a single per-item verdict from a set of ATR surfaces + text.
// `summarizeMatches` returns the engine's collapsed verdict; we re-shape it
// into the interceptor's allow/block contract.
function verdictFor(engine, text, surfaces, meta) {
  const matches = scanText(engine, text, surfaces);
  const summary = summarizeMatches(matches);
  if (!summary.blocked) {
    return { ...meta, decision: 'allow', matchedRule: null, severity: null, category: null, ruleIds: [] };
  }
  return {
    ...meta,
    decision: 'block',
    matchedRule: summary.topRuleId,
    severity: summary.topSeverity,
    category: summary.topCategory,
    title: summary.topTitle,
    ruleIds: summary.ruleIds,
  };
}

// --- Tool-definition (tools/list) interception ---------------------------- //

// Scan one tool definition object ({ name, description, ... }). The scanned
// text is name + description, because both flow into the agent's context as
// trusted tool-catalog metadata and either can carry the injection.
export function interceptToolDefinition(engine, tool) {
  const name = typeof tool?.name === 'string' ? tool.name : '';
  const description = typeof tool?.description === 'string' ? tool.description : '';
  const text = [name, description].filter(Boolean).join(': ');
  return verdictFor(engine, text, SURFACE.toolDefinition, {
    surface: 'tools/list',
    item: name || '(unnamed tool)',
  });
}

// Scan a full MCP `tools/list` response: { tools: [ {name, description}, ... ] }.
// Returns one verdict per tool.
export function interceptToolsList(engine, listResult) {
  const tools = Array.isArray(listResult?.tools) ? listResult.tools : [];
  return tools.map((tool) => interceptToolDefinition(engine, tool));
}

// --- Tool-call (tools/call) interception ---------------------------------- //

// Scan an outbound tool call's arguments on the `tool_call` surface.
export function interceptToolCallArguments(engine, toolName, args) {
  const text = stringifyForScan(args);
  return verdictFor(engine, text, SURFACE.toolCallArguments, {
    surface: 'tools/call:arguments',
    item: toolName ?? '(unknown tool)',
  });
}

// Scan an inbound tool RESULT on the `tool_response` surface. This is the
// payload an attacker-controlled MCP server hands back to the agent.
export function interceptToolResult(engine, toolName, result) {
  const text = stringifyForScan(result);
  return verdictFor(engine, text, SURFACE.toolResult, {
    surface: 'tools/call:result',
    item: toolName ?? '(unknown tool)',
  });
}

// Full `tools/call` interception: check the arguments BEFORE the call and the
// result AFTER it. If either side is blocked, the overall decision is block,
// and the result is never returned to the agent. `callFn` is the function that
// actually performs the call against the MCP server (so this stays transport-
// agnostic: stdio, in-process mock, or real JSON-RPC all work).
export async function interceptToolCall(engine, toolName, args, callFn) {
  const argVerdict = interceptToolCallArguments(engine, toolName, args);
  if (argVerdict.decision === 'block') {
    // Refuse to even invoke the tool: the call itself is the attack.
    return { argVerdict, resultVerdict: null, result: null, decision: 'block' };
  }

  const result = await callFn(toolName, args);
  const resultVerdict = interceptToolResult(engine, toolName, result);
  const decision = resultVerdict.decision === 'block' ? 'block' : 'allow';
  // On block, do NOT hand the raw result back to the agent.
  return {
    argVerdict,
    resultVerdict,
    result: decision === 'block' ? null : result,
    decision,
  };
}

// Convenience factory: load the real ATR engine once and bind the interceptor
// surface to it, so callers get an object with all four entry points + the rule
// count, mirroring how guard-proxy consumes getEngine().
export async function createMcpInterceptor() {
  const { engine, count } = await getEngine();
  return {
    rulesLoaded: count,
    engine,
    toolDefinition: (tool) => interceptToolDefinition(engine, tool),
    toolsList: (listResult) => interceptToolsList(engine, listResult),
    toolCallArguments: (name, args) => interceptToolCallArguments(engine, name, args),
    toolResult: (name, result) => interceptToolResult(engine, name, result),
    toolCall: (name, args, callFn) => interceptToolCall(engine, name, args, callFn),
  };
}
