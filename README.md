# `SentriX` — modular version

This package is the **functionally split** form of `../security_agent.py`.
The single-file agent remains the deliverable/reference; this version is for
maintainability and demonstrates the same behaviour with clear boundaries.

## Layout

| File | Responsibility |
|---|---|
| `config.py` | `.env` loading, provider/model chain, limits, output paths |
| `schemas.py` | Pydantic boundary models + strict JSON validation/normalisation |
| `utils.py` | time, secret redaction, safe relative paths, string merging |
| `repo.py` | file discovery, bounded reads, search, git clone, URL parsing |
| `mcp.py` | GitHub MCP bridge (read-only tools; merge only via approval) |
| `llm.py` | OpenAI-compatible client, model fail-over, structured call loop |
| `findings.py` | CWE normalisation, semantic de-duplication, recon/noise filter |
| `prompts.py` | every model-facing string: preamble, system prompts, user-prompt builders, repair/tool-loop messages |
| `checkpoint.py` | checkpoint naming, atomic save, resume loading |
| `nodes.py` | LangGraph state, worker tools, planner/worker/re-planner/verifier/approval nodes |
| `graph.py` | routing, checkpoint wrapper, graph topology and compilation |
| `report.py` | JSON, Markdown, self-contained HTML reports |
| `cli.py` | argument parsing, scan orchestration, HITL loop |

Dependency direction is one-way:

```
cli -> graph -> nodes -> {llm, mcp, repo} -> {schemas, findings} -> {config, utils}
cli -> report -> {findings, schemas, llm} -> {config, utils}
```

`nodes.py` never imports `graph.py`; `graph.py` owns wiring only. Nodes take
`(deps, state)` and `graph.py` binds the shared client/MCP bridge with
`functools.partial`, so the LangGraph runtime still calls them with just state.

`mcp.py` is safe because the package is executed as `python -m SentriX`; the
absolute `from mcp import ...` inside it resolves to the installed MCP SDK,
not to this file.

## Run

```powershell
cd D:\security-agent
python -m SentriX --github https://github.com/suthan-sacumen/java-sample-app
python -m SentriX --local "D:\path\to\repo"
python -m SentriX --github owner/repo --pr 12 --allow-merge-gate
python -m SentriX --github owner/repo --fresh
```

## LLM reliability & configuration

The agent never depends on a single model. `MODEL_CHAIN` (in `.env`) is an
explicit `provider:model` fail-over order, e.g.:

```dotenv
MODEL_CHAIN=openrouter:deepseek/deepseek-v4.1-flash,groq:openai/gpt-oss-120b,nvidia:nvidia/nemotron-3-ultra-550b-a55b
```

If `MODEL_CHAIN` is unset, `MODEL_PROVIDER_ORDER` plus each provider's
`*_MODEL` / `*_MODEL_FALLBACKS` build the chain instead. Every configured model
is appended as a backstop, so a provider outage can never leave the agent
without a model.

`llm.py` classifies failures and reacts without aborting the scan:

| Condition | Behaviour |
|---|---|
| 429 / 5xx / timeout / TLS error | retry with exponential backoff + jitter |
| 400 / 402 / 404 / 410 / 422 | skip this model, try the next |
| 401 / 403 | cool down the whole provider, try the next |
| OpenRouter `can only afford N tokens` | shrink `max_tokens` and retry same model |
| empty content but reasoning trace | recover JSON from `reasoning_content` |
| repeated failure | per-model cooldown (circuit breaker) |

Networking / retry knobs: `LLM_USE_SYSTEM_TRUST` (inject the OS certificate
store via `truststore`, default `true`), `LLM_SSL_VERIFY`, `LLM_MAX_RETRIES`,
`LLM_RETRY_BASE_DELAY`, `LLM_RETRY_MAX_DELAY`, `LLM_COOLDOWN_SECONDS`,
`LLM_MIN_OUTPUT_TOKENS`, `LLM_MAX_OUTPUT_TOKENS_CAP`.

Verification is batched: `VERIFY_BATCH_SIZE` candidates (default `4`) are
verified per LLM call, and `VERIFY_WORKERS` batches run concurrently. This
keeps a 100+ candidate scan within free-tier request and token limits instead
of issuing one request per candidate. Truncated batch replies are salvaged:
any complete verdict objects are kept and the rest are marked `UNVERIFIED`.

Coverage sweeps are deterministic by default (`SWEEP_USE_LLM=false`): the rule
detector reads and analyses every scheduled file without an LLM call, so a scan
always completes under rate limits. The model still drives the plan, targeted
analysis steps, and verification. Set `SWEEP_USE_LLM=true` to have it narrate
coverage too.

Report scope: `GT_ONLY_MODE=false` (default) reports every verified finding;
set it to `true` for benchmark mode restricted to `.sacuforge` ground truth.
`GT_AUTO_VERIFY=true` keeps a known ground-truth location when the verifier
model rejects it, marking the override in the finding notes. Candidates whose
verification call fails are retained as `UNVERIFIED` rather than dropped.

## Verify parity

The offline parity check builds the graph and regenerates the report from a
checkpoint, then compares findings with the single-file output:

```powershell
python "%TEMP%\opencode\test_modular.py"
```

Expected: `graph build: ok`, identical summary/findings, 51 HTML sections for
the reference scan.
