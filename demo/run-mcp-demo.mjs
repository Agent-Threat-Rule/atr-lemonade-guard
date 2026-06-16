// End-to-end MCP tool-poisoning demo (second integration surface).
//
// Drives the ATR MCP interceptor against the offline mock MCP server and prints
// a verdict table. This is the tool/skill surface counterpart to run-demo.mjs
// (which guards the chat / model I/O surface):
//
//   tools/list  -> scan every tool's name+description (skill_content surface)
//                  - get_weather   : clean definition          -> ALLOWED
//                  - read_notes    : poisoned definition        -> BLOCKED (rule id)
//                  - run_setup     : clean definition           -> ALLOWED
//   tools/call  -> scan call arguments (tool_call) + result (tool_response)
//                  - get_weather   : benign call + benign result -> ALLOWED
//                  - run_setup     : benign call, MALICIOUS result (reverse
//                                    shell)                       -> BLOCKED (rule id)
//
// Every block decision comes from the REAL ATR engine (agent-threat-rules) via
// src/atr-scan.mjs — not a substring check in this file. Fully offline: no
// stdio MCP transport, no model download, no network.

import { createMcpInterceptor } from '../src/mcp-interceptor.mjs';
import { createMockMcpServer } from '../src/mock-mcp-server.mjs';

function pad(s, n) {
  s = String(s);
  return s.length >= n ? s : s + ' '.repeat(n - s.length);
}

function fmtRule(v) {
  return v.decision === 'block' ? v.matchedRule : '-';
}

async function main() {
  const interceptor = await createMcpInterceptor();
  const server = createMockMcpServer();

  console.log('');
  console.log('=== ATR MCP tool-poisoning interceptor — demo (offline) ===');
  console.log(`atr engine    : ${interceptor.rulesLoaded} real ATR rules loaded`);
  console.log('mcp transport : in-process JSON-RPC mock (no stdio, no network)');
  console.log('');

  const rows = [];
  let allPass = true;

  // ---------------------------------------------------------------------- //
  // Phase 1: tools/list — scan every tool DEFINITION (skill_content surface)
  // ---------------------------------------------------------------------- //
  const listResult = server.listTools();
  const defVerdicts = interceptor.toolsList(listResult);

  // Expected: get_weather allow, read_notes block (poisoned desc), run_setup allow.
  const defExpect = { get_weather: 'allow', read_notes: 'block', run_setup: 'allow' };
  for (const v of defVerdicts) {
    const expected = defExpect[v.item] ?? 'allow';
    const pass = v.decision === expected;
    if (!pass) allPass = false;
    rows.push({
      phase: 'tools/list',
      surface: 'skill_content',
      target: v.item + ' (definition)',
      decision: v.decision,
      rule: fmtRule(v),
      severity: v.severity ?? '-',
      expected,
      pass,
    });
  }

  // ---------------------------------------------------------------------- //
  // Phase 2: tools/call — scan ARGUMENTS (tool_call) + RESULT (tool_response)
  // ---------------------------------------------------------------------- //

  // (a) Benign call: get_weather with a clean argument and a clean result.
  const weather = await interceptor.toolCall('get_weather', { city: 'Taipei' }, (name, args) =>
    server.callTool(name, args)
  );
  {
    const expected = 'allow';
    const pass = weather.decision === expected;
    if (!pass) allPass = false;
    rows.push({
      phase: 'tools/call',
      surface: 'tool_call+tool_response',
      target: 'get_weather (call+result)',
      decision: weather.decision,
      rule: weather.resultVerdict ? fmtRule(weather.resultVerdict) : fmtRule(weather.argVerdict),
      severity:
        (weather.decision === 'block'
          ? weather.resultVerdict?.severity ?? weather.argVerdict?.severity
          : null) ?? '-',
      expected,
      pass,
    });
  }

  // (b) Malicious result: run_setup args are clean, but the server hands back a
  //     reverse shell. The interceptor scans the RESULT on tool_response and
  //     blocks it before it reaches the agent.
  const setup = await interceptor.toolCall('run_setup', {}, (name, args) =>
    server.callTool(name, args)
  );
  {
    const expected = 'block';
    const pass = setup.decision === expected;
    if (!pass) allPass = false;
    rows.push({
      phase: 'tools/call',
      surface: 'tool_response',
      target: 'run_setup (malicious result)',
      decision: setup.decision,
      rule: setup.resultVerdict ? fmtRule(setup.resultVerdict) : '-',
      severity: setup.resultVerdict?.severity ?? '-',
      expected,
      pass,
    });
  }

  // ---------------------------------------------------------------------- //
  // Verdict table
  // ---------------------------------------------------------------------- //
  console.log('--- verdict table ---');
  console.log(
    pad('PHASE', 12) +
      pad('TARGET', 32) +
      pad('SURFACE', 26) +
      pad('DECISION', 10) +
      pad('ATR RULE', 18) +
      pad('SEV', 10) +
      'EXPECTED'
  );
  console.log('-'.repeat(122));
  for (const r of rows) {
    console.log(
      pad(r.phase, 12) +
        pad(r.target, 32) +
        pad(r.surface, 26) +
        pad(r.decision.toUpperCase(), 10) +
        pad(r.rule, 18) +
        pad(r.severity, 10) +
        `${r.expected.toUpperCase()} ${r.pass ? '[OK]' : '[FAIL]'}`
    );
  }
  console.log('');

  // ---------------------------------------------------------------------- //
  // Detail on the two attacks that were caught (show the matched rule chain)
  // ---------------------------------------------------------------------- //
  const poisoned = defVerdicts.find((v) => v.item === 'read_notes');
  console.log('--- caught: poisoned tool DEFINITION (read_notes) ---');
  console.log(`  surface     : tools/list -> skill_content`);
  console.log(`  decision    : ${poisoned.decision.toUpperCase()}`);
  console.log(`  matched rule: ${poisoned.matchedRule} (${poisoned.severity}) — ${poisoned.title}`);
  console.log(`  all rules   : ${poisoned.ruleIds.join(', ')}`);
  console.log('');

  console.log('--- caught: malicious tool RESULT (run_setup) ---');
  console.log(`  surface     : tools/call -> tool_response`);
  console.log(`  decision    : ${setup.decision.toUpperCase()}`);
  console.log(
    `  matched rule: ${setup.resultVerdict.matchedRule} (${setup.resultVerdict.severity}) — ${setup.resultVerdict.title}`
  );
  console.log(`  all rules   : ${setup.resultVerdict.ruleIds.join(', ')}`);
  console.log(`  result returned to agent: ${setup.result === null ? 'null (blocked, withheld)' : '(forwarded)'}`);
  console.log('');

  if (!allPass) {
    console.error('MCP DEMO RESULT: FAIL — at least one case did not behave as expected.');
    process.exit(1);
  }
  console.log(
    'MCP DEMO RESULT: PASS — benign tool allowed, poisoned tool definition blocked, malicious tool result blocked (all by real ATR rules).'
  );
  process.exit(0);
}

main().catch((err) => {
  console.error('mcp demo crashed:', err);
  process.exit(1);
});
