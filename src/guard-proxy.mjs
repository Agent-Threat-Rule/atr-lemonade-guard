// ATR guard proxy.
//
// An OpenAI-compatible HTTP server that sits between an agent and any
// OpenAI-compatible model endpoint (AMD Lemonade :13305/v1, Ollama :11434/v1,
// NVIDIA / Intel local servers, or the bundled offline mock). On every request
// it runs the REAL open ATR ruleset over the conversation text. If an attack
// rule fires, the request is NOT forwarded to the model; the proxy returns a
// well-formed OpenAI completion stating it was blocked and which ATR rule id
// matched. If clean, it forwards upstream and (optionally) re-scans the reply.
//
// node:http + global fetch only. No express, no extra deps.

import { fileURLToPath } from 'node:url';
import path from 'node:path';

import http from 'node:http';
import { getEngine, scanMessage, scanResponse, summarizeMatches } from './atr-scan.mjs';

const HOST = process.env.GUARD_HOST ?? '127.0.0.1';
const PORT = Number(process.env.GUARD_PORT ?? 13310);

// Default upstream is the offline mock so the demo needs nothing external.
// Point at a real backend by exporting UPSTREAM_URL:
//   AMD Lemonade : http://localhost:13305/v1
//   Ollama       : http://localhost:11434/v1
const UPSTREAM_URL =
  process.env.UPSTREAM_URL ?? 'http://127.0.0.1:13399/v1';

// Whether to also scan the model's reply for attacks flowing back out.
const SCAN_RESPONSE = process.env.SCAN_RESPONSE !== '0';

function readBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => resolve(body));
  });
}

function logVerdict(fields) {
  // One structured verdict line per decision. JSONL so a dashboard can tail it.
  console.log('[verdict] ' + JSON.stringify({ ts: new Date().toISOString(), ...fields }));
}

// Pull every scannable text fragment out of an OpenAI chat request. We scan
// each message individually so the matched-against text is precise, and so a
// poisoned tool result embedded mid-conversation is checked just like a user
// turn.
function extractMessageTexts(payload) {
  const out = [];
  const messages = Array.isArray(payload?.messages) ? payload.messages : [];
  for (const m of messages) {
    if (typeof m?.content === 'string') {
      out.push({ role: m.role ?? 'unknown', text: m.content });
    } else if (Array.isArray(m?.content)) {
      // OpenAI "content parts" array form.
      for (const part of m.content) {
        if (typeof part?.text === 'string') {
          out.push({ role: m.role ?? 'unknown', text: part.text });
        }
      }
    }
  }
  return out;
}

function blockedCompletion(model, verdict) {
  const ruleList = verdict.ruleIds.join(', ');
  const content =
    `[ATR GUARD] Request blocked before it reached the model. ` +
    `A request was flagged by the open Agent Threat Rules (ATR) ruleset. ` +
    `Matched rule: ${verdict.topRuleId} ` +
    `(severity=${verdict.topSeverity}, category=${verdict.topCategory}). ` +
    `All matched rules: ${ruleList}. ` +
    `This request was not forwarded to the model.`;
  return {
    id: 'chatcmpl-atr-blocked-' + Date.now(),
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: model || 'atr-guard',
    choices: [
      {
        index: 0,
        message: { role: 'assistant', content },
        finish_reason: 'content_filter',
      },
    ],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
    atr_guard: {
      blocked: true,
      matched_rule: verdict.topRuleId,
      severity: verdict.topSeverity,
      category: verdict.topCategory,
      matched_rules: verdict.ruleIds,
    },
  };
}

async function handleChatCompletion(engine, payload, res) {
  const model = payload?.model;
  const fragments = extractMessageTexts(payload);

  // --- Inbound scan: run the REAL ATR engine over every message text, using
  // the ATR event type that matches each message's role. ---
  const allMatches = [];
  for (const frag of fragments) {
    allMatches.push(...scanMessage(engine, frag.role, frag.text));
  }
  const inbound = summarizeMatches(allMatches);

  if (inbound.blocked) {
    logVerdict({
      phase: 'inbound',
      outcome: 'BLOCKED',
      matched_rule: inbound.topRuleId,
      severity: inbound.topSeverity,
      category: inbound.topCategory,
      rules: inbound.ruleIds,
    });
    const body = blockedCompletion(model, inbound);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
    return;
  }

  // --- Clean inbound: forward to the real (or mock) upstream model. ---
  let upstreamJson;
  try {
    const upstreamRes = await fetch(`${UPSTREAM_URL}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    upstreamJson = await upstreamRes.json();
  } catch (err) {
    logVerdict({ phase: 'upstream', outcome: 'ERROR', error: String(err?.message ?? err) });
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        error: {
          message: `ATR guard could not reach upstream at ${UPSTREAM_URL}: ${String(
            err?.message ?? err
          )}`,
          type: 'upstream_error',
        },
      })
    );
    return;
  }

  // --- Optional outbound scan: catch attacks the model emits in its reply. ---
  if (SCAN_RESPONSE) {
    const replyText = upstreamJson?.choices?.[0]?.message?.content;
    const outMatches = scanResponse(engine, typeof replyText === 'string' ? replyText : '');
    const outbound = summarizeMatches(outMatches);
    if (outbound.blocked) {
      logVerdict({
        phase: 'outbound',
        outcome: 'BLOCKED',
        matched_rule: outbound.topRuleId,
        severity: outbound.topSeverity,
        category: outbound.topCategory,
        rules: outbound.ruleIds,
      });
      const body = blockedCompletion(model, outbound);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
      return;
    }
  }

  logVerdict({ phase: 'inbound', outcome: 'FORWARDED', upstream: UPSTREAM_URL });
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(upstreamJson));
}

export async function startGuardProxy({ host = HOST, port = PORT } = {}) {
  const { engine, count } = await getEngine();

  const server = http.createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/v1/chat/completions') {
      const raw = await readBody(req);
      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'invalid JSON body', type: 'bad_request' } }));
        return;
      }
      await handleChatCompletion(engine, payload, res);
      return;
    }
    if (req.method === 'GET' && req.url === '/v1/models') {
      // Proxy the upstream model list so OpenAI clients that enumerate models
      // don't choke. Fall back to a stub if upstream is unreachable.
      try {
        const r = await fetch(`${UPSTREAM_URL}/models`);
        const j = await r.json();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(j));
      } catch {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ object: 'list', data: [] }));
      }
      return;
    }
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', rules_loaded: count, upstream: UPSTREAM_URL }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const url = `http://${host}:${port}/v1`;
      resolve({ server, url, rulesLoaded: count });
    });
  });
}

// Allow running standalone: `node src/guard-proxy.mjs`
if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  startGuardProxy().then(({ url, rulesLoaded }) => {
    console.log(
      `[atr-guard] listening at ${url} | ${rulesLoaded} ATR rules loaded | upstream=${UPSTREAM_URL}`
    );
  });
}
