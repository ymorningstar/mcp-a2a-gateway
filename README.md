# mcp-a2a-gateway

**Put one policy-controlled MCP server between your model and a fleet of A2A agents — and make every routed call auditable.**

[![License: MIT](https://img.shields.io/badge/License-MIT-success)](LICENSE)
[![CI](https://github.com/ymorningstar/mcp-a2a-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/ymorningstar/mcp-a2a-gateway/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/Node-20%2B-blue)
![MCP](https://img.shields.io/badge/MCP-stdio%20server-success)
![Redaction](https://img.shields.io/badge/Secrets-redacted%20before%20egress-success)
![Zero-Trust](https://img.shields.io/badge/Policy-default%20deny-success)

![Live Demo](docs/demo.gif)

*Recorded from a real run: Allowlist, secret redaction, denied tool, and verified audit chain.*

Connecting an MCP client directly to remote agents hands the model every remote capability and every credential path at once. There is no list of what it is allowed to call, no stripping of tokens it pastes into arguments, and no durable record of what it sent. This gateway is the trust boundary: a TypeScript MCP server that exposes **only** the tools named in a policy file, redacts secrets in both directions, rate-limits each agent, and writes a SHA-256 hash chain of every decision.

```text
$ node dist/main.js demo
initialize: server mcp-a2a-gateway (2025-06-18)
tools: check_schedule
call check_schedule: Technician T-17 is free 08:00-12:00. echo={"skill":"check_schedule","arguments":{"window":"2026-03-05 morning","technician":"T-17","api_key":"[REDACTED:api-key]"}} auth=[REDACTED:bearer]
call delete_work_order: tool delete_work_order is not allowed by policy
audit: 2 entries | verified true | head f6f12619f85cdf5f...
```

Read the third line closely: the demo passes an `api_key` in the tool arguments, and the local A2A stub echoes its request back. The key is already `[REDACTED:api-key]` — the agent never saw it. The stub's reply carries a bearer token, and that is `[REDACTED:bearer]` before it reaches the model. The fourth line shows default deny: a tool that was never in the policy list cannot be called, and the attempt is in the audit chain.

## The shape of the boundary

```mermaid
flowchart LR
    M[MCP client] -->|stdio JSON-RPC| G[mcp-a2a-gateway]
    P[(policy.json)] --> G
    G -->|1. allowlist lookup| D{allowed?}
    D -->|no| X[deny + audit]
    D -->|yes| R1[redact arguments]
    R1 --> L{token bucket}
    L -->|over limit| X
    L -->|ok| A[POST A2A message/send]
    A --> R2[redact response]
    R2 --> H[(SHA-256 audit chain)]
    R2 --> M
    X --> H
```

The gateway is deliberately small: no discovery, no OAuth dance, no retry of non-idempotent calls. Its job is to make the boundary explicit and observable.

## Install and link the CLI

From a fresh clone. Node 20 or newer.

**Windows (PowerShell)**

```powershell
git clone https://github.com/ymorningstar/mcp-a2a-gateway.git
cd mcp-a2a-gateway
npm ci
npm run build
npm link
mcp-a2a-gateway demo
```

**macOS / Linux**

```bash
git clone https://github.com/ymorningstar/mcp-a2a-gateway.git
cd mcp-a2a-gateway
npm ci
npm run build
npm link
mcp-a2a-gateway demo
```

The package is not on npm yet; `npm link` is what puts `mcp-a2a-gateway` on your PATH. You can also run `node dist/main.js` directly.

### Windows without Node.js

Every tagged build publishes a standalone `mcp-a2a-gateway-<version>-windows-x64.exe` under [Releases](https://github.com/ymorningstar/mcp-a2a-gateway/releases/latest). It is a single CLI binary with the Node.js runtime embedded by `@yao-pkg/pkg`, not an installer. Verify it against the published `SHA256SUMS.txt` before running:

```powershell
certutil -hashfile .\mcp-a2a-gateway-0.2.1-windows-x64.exe SHA256
.\mcp-a2a-gateway-0.2.1-windows-x64.exe --version
.\mcp-a2a-gateway-0.2.1-windows-x64.exe validate --policy examples\policy.json
```

The binary is unsigned, so SmartScreen may show a warning on first run. MCP clients that spawn a command can point at the `.exe` exactly like they point at `node dist/main.js`.

## Bring your own model keys (BYOK)

`mcp-a2a-gateway llm` is a self-contained model gateway for agents that should reach models through the same trust boundary: **85 providers** (free, cloud, local, and a custom base URL), keys encrypted at rest with AES-256-GCM, live `models` discovery with a curated fallback, ordered `provider:model` fallback chains, a per-provider circuit breaker, jittered 429/5xx backoff, a JSONL usage ledger, and an explicit deterministic offline mode.

```powershell
mcp-a2a-gateway llm providers --kind free
$env:OPENAI_API_KEY | mcp-a2a-gateway llm vault set openai
mcp-a2a-gateway llm models openai              # live, falls back to curated
mcp-a2a-gateway llm ask "Explain this diff" --chain "openai:gpt-4.1-mini,ollama:llama3.2"
mcp-a2a-gateway llm usage --limit 5
```

Keys are never printed or written to the ledger. The vault is AES-256-GCM with a 32-byte master key from `LLM_VAULT_KEY` (64 hex chars or base64) or `~/.mcp-a2a-gateway/llm-vault.key`, created `0600` on first use. `--offline` returns a line prefixed `[offline deterministic]` and labels the mode, so nobody mistakes it for a model reply. Catalog rows that need SDK-specific request signing (for example AWS Bedrock or Vertex service accounts) fail with a clear error; the curated fallback and every OpenAI-compatible provider still work. The catalog is a starting point, not an endorsement: endpoints and free tiers move, so use `llm models` and the `custom` provider.

## Point an MCP client at it

```json
{
  "mcpServers": {
    "gateway": {
      "command": "mcp-a2a-gateway",
      "args": ["mcp", "--policy", "/absolute/path/policy.json", "--audit", "/absolute/path/audit.jsonl"]
    }
  }
}
```

`--audit` is optional; without it the chain lives in memory only. With it, every decision is appended synchronously as one JSON line.

## Policy file

```json
{
  "version": 1,
  "deny": ["delete_*"],
  "agents": {
    "dispatch": {
      "url": "http://127.0.0.1:8787/a2a",
      "callsPerMinute": 30,
      "tools": {
        "check_schedule": {
          "skill": "check_schedule",
          "description": "Look up technician availability for a work order.",
          "inputSchema": {"type": "object", "properties": {"window": {"type": "string"}}}
        }
      }
    }
  }
}
```

| Field | Rule |
|---|---|
| `version` | must be `1` |
| `deny` | optional list of exact names or `prefix_*` patterns; matching tools are hidden and denied even if defined |
| `agents.<name>` | `^[a-z][a-z0-9_-]{0,63}$` |
| `agents.<name>.url` | http or https |
| `agents.<name>.tokenEnv` | optional env-var name; the token is read at call time and never logged |
| `agents.<name>.callsPerMinute` | integer 1–600, default 60 |
| `agents.<name>.tools` | non-empty; tool names must be unique across all agents |

Unknown fields are rejected at every level, so a typo cannot silently widen the boundary. Validate before deploying:

```text
$ mcp-a2a-gateway validate --policy examples/policy.json
policy ok: 2 agents, 3 tools
  check_parts -> inventory
  check_schedule -> dispatch
  create_work_order -> dispatch
```

## What gets redacted

`redactText` runs on every string leaf in tool arguments **before** the A2A request leaves the process, and on every text part of the response **before** it returns to the model.

| Kind | Example shape |
|---|---|
| `private-key` | PEM `BEGIN ... PRIVATE KEY` blocks |
| `bearer` | `Bearer <20+ chars>` |
| `api-key` | `sk-...` |
| `aws-access-key` | `AKIA...` |
| `github-token` | `ghp_...`, `gho_...`, `ghs_...` |
| `slack-token` | `xoxb-...` and siblings |
| `password` | `password=...`, `pwd: ...` |

Preview the redactor without starting a server:

```text
$ mcp-a2a-gateway redact "Authorization: Bearer abcdefghijklmnop1234 and password=hunter2hunter2"
redactions: 2 (bearer, password)
Authorization: [REDACTED:bearer] and [REDACTED:password]
```

## Audit chain

Each entry stores hashes, never the payloads. `mcp-a2a-gateway audit report examples/demo-audit.jsonl` on the demo chain prints:

```text
entries: 2 | verified true | head f6f12619f85cdf5f...
decisions: allowed=1, denied=1
tools: check_schedule=1, delete_work_order=1
redactions: 2
```

`mcp-a2a-gateway audit verify FILE` exits `1` on the first broken link or modified entry; `audit report FILE` adds decision/tool counts and total redactions. The chain hashes a canonical JSON body (`prevHash`, `seq`, decision, request/response hashes), so an edited decision is detectable even though the request text itself is not retained.

## A2A wire subset

The gateway sends one JSON-RPC method over HTTP:

```json
{"jsonrpc":"2.0","id":"<uuid>","method":"message/send",
 "params":{"message":{"role":"user","parts":[{"kind":"text","text":"{\"skill\":\"check_schedule\",\"arguments\":{...}}"}]}}}
```

It accepts a JSON-RPC `result` whose text lives in `parts`, `message.parts`, or `artifact.parts`. Requests time out after 10 seconds by default; response bodies are bounded at 1 MiB while streaming, not after buffering.

## Three uses that justify the hop

**1. One MCP surface for many vendors.** Each vendor agent keeps its own URL and token env var. The model sees a flat, small tool list that comes from your policy — not from whatever the vendors advertise.

**2. A deny list that actually holds.** Put `delete_*`, `refund_*`, or `export_*` in `deny` even if they exist in an agent's tool map. They disappear from `tools/list`, and a direct `tools/call` is denied and audited.

**3. Incident reconstruction.** The audit chain answers "which tool was called, against which agent, allowed or denied, with how many redactions" for every call — and `audit verify` proves nobody edited the log after the fact.

## Performance

Node 24.11 / Windows 11 / Intel Core 5 210H — method in [benchmarks/RESULTS.md](benchmarks/RESULTS.md):

| Work | Throughput |
|---|---:|
| `redactText` (3 secrets per input) | ~160,000 calls/s |
| policy parsing | ~119,000 parses/s |
| audit append + chain | ~34,700 entries/s |
| audit verify | ~15,600 entries/s |
| `tools/call` through a local stub agent | ~379 calls/s |

The last row is dominated by a fresh local HTTP connection per call; the gateway's own work is sub-millisecond.

## Honest limits

- **No dynamic discovery.** The policy is the capability list; there is no "ask the agent what it can do" step.
- **No retries.** A failed non-idempotent call stays failed and is audited as `error`.
- **Per-process rate limits.** Two gateway processes pointing at one agent get two buckets.
- **Lexical redaction only.** Secrets hidden in base64 or split across fields are not detected; treat it as defense in depth, not a DLP product.
- **No auth between MCP client and gateway.** The trust boundary is the process boundary plus the policy file; run the client and gateway in the same trust domain.

## Troubleshooting

**`error: agents.dispatch.tools must be a non-empty object`** — a typo emptied the tool map; the parser refuses to start with zero capabilities rather than exposing nothing silently.

**A tool is missing from `tools/list`.** Check `deny` first, then whether it is defined under an agent. The `validate` command prints exactly what will be exposed.

**`agent dispatch failed: agent did not answer within 10000 ms`** — increase the gateway timeout in code (`timeoutMs`) or fix the agent; the failure is also in the audit chain with decision `error`.

**`audit verify` fails after an edit.** The file was modified outside the gateway. Keep the original; the report names the first broken entry.

## License

MIT © Youssif Abdelfattah — see [LICENSE](LICENSE).
