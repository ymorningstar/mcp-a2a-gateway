# Measured benchmarks

Produced by `node scripts/benchmark.mjs` on the machine below; every row is a
real timer around real code.

| Component | |
|---|---|
| CPU | Intel(R) Core(TM) 5 210H |
| RAM | 16 GB |
| OS | Windows 11 (10.0.26300), Node v24.11.0 x64 |
| Gateway | 0.1.0, compiled `dist/` |

Median of three repetitions except the HTTP roundtrip (single pass of 1,000
sequential calls against a local stub agent). One process, normal desktop load.

| Work | Volume | Time | Throughput |
|---|---:|---:|---:|
| `redactText` (3 secrets per input) | 20,000 calls | 125.1 ms | 159,872 calls/s |
| `parsePolicy` | 5,000 parses | 42.1 ms | 118,889 parses/s |
| Audit append (SHA-256 chain) | 20,000 entries | 576.4 ms | 34,698 entries/s |
| Audit verify | 20,000 entries | 1,282.7 ms | 15,593 entries/s |
| `tools/call` over local HTTP | 1,000 calls | 2,641.2 ms | 379 calls/s |

## What dominates each row

- **Redaction** is regex-bound; three patterns match per input string. It is
  cheap enough to run on every argument and every response.
- **Policy parsing** happens once per process start in real use; the row exists
  to show that a restart with a large policy is not a latency event.
- **Audit append** pays two SHA-256 hashes plus a canonical JSON serialization
  per entry. The chain is what makes tampering detectable.
- **Verify** re-serializes and re-hashes every entry, so it costs about 2.3× an
  append; run it on demand, not per request.
- **`tools/call`** includes JSON-RPC handling, policy lookup, redaction, a fresh
  local HTTP connection to the stub agent, and audit append. Most of the 2.6 ms
  per call is HTTP connection setup, not gateway logic.

## Reproduce

```powershell
npm ci
npm run build
node scripts/benchmark.mjs
```

`--quick` shrinks every loop for CI smoke runs.

## Limits

- The HTTP row uses a local stub and sequential calls; real agents add network
  latency and the number says nothing about concurrency.
- Laptop CPU under desktop load; expect ±30% between runs.
- Audit append writes synchronously to disk when `--audit` is used; this table
  measures the in-memory chain plus hashing, not fsync.
