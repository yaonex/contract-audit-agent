# contract-audit-agent

Smart contract security audit agent: Slither triage -> context engineering ->
RAG-backed Discoverer agents -> PoC-based Verifier -> Judge -> MD/JSON report,
with a benchmark-driven evaluation harness.

- `agent/`  Python: LLM orchestration (LangGraph + custom tool loop), RAG, Slither, Foundry PoC
- `server/` Go: task queue, concurrent scheduler, SSE progress (Phase 2)
- `eval/`   Benchmarks, baselines, metrics, ablations
- `proto/`  gRPC contract shared by Python and Go

## Quick start (Phase 1)
```bash
cp .env.example .env          # set AUDIT_LLM_API_KEY (any OpenAI-compatible endpoint)
make sync                     # install the Python project (uv)
make setup-solc               # install the pinned solc (see Makefile)
make test                     # unit tests (no network; the paid-API tests are opt-in)

make audit FILE=samples/vulnerable/Bank.sol
```

The audit command writes `reports/audit_<contract>_<timestamp>.{json,md}` and exits with:

| code | meaning |
| :--- | :--- |
| 0 | completed, no degradations |
| 1 | terminated early (fatal error / budget exhausted) — a report is still written |
| 2 | usage error (missing file, bad option, model not on the verified list) |
| 3 | completed, but at least one degradation was recorded (results may be partial) |

Useful flags: `--json` (machine-readable report on stdout), `--no-write`, `--out-dir`,
`--model`, `--prompt-version`, `--cache-mode off|readwrite|replay`, `--max-cost-usd`.

See `docs/` for architecture, agent design, and evaluation results.
