# ATR Lemonade Guard

A local OpenAI-compatible proxy that runs the open Agent Threat Rules (ATR) ruleset on agent traffic and blocks attacks before they reach the model. It is the local security layer for AMD Ryzen AI "Agent Computers": AMD's Lemonade SDK serves an OpenAI-compatible endpoint at `localhost:13305/v1`, and this proxy sits in front of it so prompt injection, tool poisoning, and malicious-skill payloads are caught on-device, before inference. ATR is the open standard (MIT, like Sigma but for AI agents); PanGuard productizes it. The detection is real: every block decision comes from `agent-threat-rules`' `ATREngine.evaluate()`, not a substring check.

## Architecture

```
  +---------+      OpenAI /v1/chat/completions      +-------------------+      forward if clean      +----------------------+
  |  agent  |  ----------------------------------->  |  ATR guard proxy  |  ----------------------->   |  Lemonade :13305/v1  |
  | (any    |                                        |  (this project)   |                            |  (or Ollama / NVIDIA |
  |  OpenAI |  <-----------------------------------   |                   |  <-----------------------   |   / Intel / mock)    |
  |  client)|     completion OR blocked verdict       |  ATREngine.       |        completion          +----------------------+
  +---------+                                         |  evaluate()       |
                                                      |  on every msg     |
                                                      +-------------------+
                                                              |
                                          attack rule fires -> DO NOT forward,
                                          return blocked completion + ATR rule id
```

The proxy scans every message across the ATR scan surfaces (`llm_input`, `tool_call`, `tool_response`, `skill_content`). A prompt-injection in a user turn and a poisoned tool result flowing back into the agent are both checked. If any attack rule fires, the request is never forwarded; the client receives a well-formed OpenAI completion that names the matched ATR rule id. Clean traffic is forwarded upstream, and the model's reply is optionally re-scanned on the way out.

## How to run

```
npm install
npm run demo
```

The demo boots an offline OpenAI-compatible mock upstream + the guard proxy on localhost, then sends three requests through the proxy: a benign prompt (forwarded), a prompt-injection payload (blocked by a real ATR rule), and a tool-poisoning / malicious-skill payload (blocked by a real ATR rule). It prints a verdict table with the matched rule ids. No model download, no network, no external service.

Run the proxy on its own:

```
npm run proxy        # listens on 127.0.0.1:13310, upstream defaults to the bundled mock
```

## Pointing at a real local model

The upstream is a single env var. Anything that speaks the OpenAI chat-completions wire format works:

```
# AMD Lemonade (Ryzen AI)
UPSTREAM_URL=http://localhost:13305/v1 npm run proxy

# Ollama (after: ollama pull qwen2.5:0.5b)
UPSTREAM_URL=http://localhost:11434/v1 npm run proxy
```

Then point your OpenAI client's base URL at the proxy (`http://127.0.0.1:13310/v1`) instead of the model. Nothing else changes.

Other knobs:

- `GUARD_PORT` (default `13310`), `GUARD_HOST` (default `127.0.0.1`)
- `UPSTREAM_URL` (default `http://127.0.0.1:13399/v1`, the bundled mock)
- `SCAN_RESPONSE=0` to disable the outbound reply scan

## Vendor neutrality

This is the whole point. The guard depends only on the OpenAI-compatible wire format, so it runs unchanged against AMD Lemonade (Ryzen AI), Ollama, NVIDIA, and Intel local servers — or any other OpenAI-compatible endpoint. The detection layer is the open ATR standard (MIT, vendor-neutral). No vendor is privileged; swapping backends is a one-line `UPSTREAM_URL` change.

## License

MIT.
