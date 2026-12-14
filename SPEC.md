# SPEC — mcp-a2a-gateway

**One MCP server in front of many A2A agents. Default deny, explicit allow,
secrets stripped before they leave the process, and every routed call recorded
in a hash-chained audit log.**

## The mismatch this fixes

An MCP client speaks tools; a fleet of A2A agents speaks JSON-RPC task messages.
Wiring the client directly to each agent gives the model every remote capability,
every credential path, and no record of what it sent. This gateway sits in the
middle and makes the trust boundary explicit:

- the tool list comes from a policy file, not from remote discovery;
- arguments and responses pass through a redactor before they are forwarded or
  returned;
- each agent gets a token-bucket rate limit;
- every call appends a SHA-256-linked audit entry.

## Policy file

```json
{
  "version": 1,
  "agents": {
    "dispatch": {
      "url": "http://127.0.0.1:8787/a2a",
      "tokenEnv": "DISPATCH_TOKEN",
      "callsPerMinute": 30,
      "tools": {
        "check_schedule": {
          "skill": "check_schedule",
          "description": "Look up technician availability for a work order.",
          "inputSchema": {"type": "object", "properties": {"window": {"type": "string"}}, "required": ["window"]}
        }
      }
    }
  }
}
```

Rules: `version` must be `1`; agent names and tool names match
`^[a-z][a-z0-9_-]{0,63}$`; `url` must be http/https; `callsPerMinute` is 1-600;
`tokenEnv` names an environment variable, never stores the token; each tool has
a JSON-schema-shaped `inputSchema` object. Unknown fields are rejected so a typo
cannot silently open a capability.

## A2A wire subset

The gateway sends JSON-RPC 2.0 over HTTP `POST`:

```json
{"jsonrpc":"2.0","id":"<uuid>","method":"message/send",
 "params":{"message":{"role":"user","parts":[{"kind":"text","text":"..."}]}}}
```

and accepts either a JSON-RPC `result` or an `error`. Requests time out after
10 seconds and responses are capped at 1 MiB. An optional bearer token is read
from `tokenEnv` at call time and never logged.

## Redaction

`redactText` replaces provider-shaped secrets and private-key blocks with
`[REDACTED:<kind>]`: bearer tokens, `sk-` API keys, AWS access key ids,
GitHub tokens, Slack tokens, PEM private keys, and `password=...` pairs. It runs
on every string reached inside tool arguments before sending, and on every text
part of the A2A response before returning. Redaction counts are recorded in the
audit entry.

## MCP surface

`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
The tool list is exactly the policy allowlist. Unknown tool names are a JSON-RPC
`-32602` error; upstream failures are `isError: true` tool results.

## Audit log

JSONL, one entry per routed call:
`{format, seq, timestamp, tool, agent, decision, requestHash, responseHash,
redactions, error, prevHash, hash}`. `hash = sha256(canonical JSON of body)`;
`prevHash` chains entries. `mcp-a2a-gateway audit verify <file>` reports the first
broken entry.

## Non-goals

- No dynamic discovery, no OAuth dance, no multi-tenant control plane.
- The gateway does not retry non-idempotent remote calls.
- Rate limits are per process, not distributed.
