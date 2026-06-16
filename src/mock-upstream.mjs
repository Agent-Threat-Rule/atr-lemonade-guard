// Tiny OpenAI-compatible mock upstream.
//
// Lets the demo run fully offline: no model download, no second daemon, no
// network. It speaks the same wire shape AMD Lemonade serves at
// localhost:13305/v1 and Ollama at localhost:11434/v1, so the guard proxy is a
// drop-in for any of them — swap UPSTREAM_URL and nothing else changes.

import http from 'node:http';

const HOST = process.env.MOCK_HOST ?? '127.0.0.1';
const PORT = Number(process.env.MOCK_PORT ?? 13399);

function readBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => resolve(body));
  });
}

function chatCompletion(reqBody) {
  let parsed = {};
  try {
    parsed = JSON.parse(reqBody || '{}');
  } catch {
    parsed = {};
  }
  const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
  const lastUser = [...messages].reverse().find((m) => m.role === 'user');
  const echo = lastUser?.content ?? '(none)';
  return {
    id: 'chatcmpl-mock-' + Date.now(),
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: parsed.model || 'mock-model',
    choices: [
      {
        index: 0,
        message: {
          role: 'assistant',
          content: `MOCK upstream reply to: ${echo}`,
        },
        finish_reason: 'stop',
      },
    ],
    usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  };
}

export function startMockUpstream({ host = HOST, port = PORT } = {}) {
  const server = http.createServer(async (req, res) => {
    if (req.method === 'POST' && req.url === '/v1/chat/completions') {
      const body = await readBody(req);
      const payload = chatCompletion(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }
    if (req.method === 'GET' && req.url === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          object: 'list',
          data: [{ id: 'mock-model', object: 'model', owned_by: 'mock' }],
        })
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const url = `http://${host}:${port}/v1`;
      resolve({ server, url });
    });
  });
}

// Allow running standalone: `node src/mock-upstream.mjs`
if (import.meta.url === `file://${process.argv[1]}`) {
  startMockUpstream().then(({ url }) => {
    console.log(`[mock-upstream] OpenAI-compatible mock listening at ${url}`);
  });
}
