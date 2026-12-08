# SentriX

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Orchestration: LangGraph](https://img.shields.io/badge/orchestration-LangGraph-1f6feb)](https://langchain-ai.github.io/langgraph/)
[![Schemas: Pydantic v2](https://img.shields.io/badge/schemas-Pydantic%20v2-e92063)](https://docs.pydantic.dev/)
[![Tracing: Langfuse](https://img.shields.io/badge/tracing-Langfuse-0ea5e9)](https://langfuse.com)
[![CI](https://github.com/Arqham/SentriX/actions/workflows/ci.yml/badge.svg)](https://github.com/Arqham/SentriX/actions/workflows/ci.yml)

**An autonomous AI security-review agent for source code.** SentriX plans its own inspection steps, reads the target repository with bounded, read-only tools, re-plans when it discovers something important, verifies every candidate finding against the real source lines, and produces JSON, Markdown and HTML reports — stopping at a human gate before any change is made to a GitHub pull request.

Built with **LangGraph** (orchestration), **Pydantic v2** (strict schema boundaries), an **OpenAI-compatible LLM chain** (NVIDIA NIM / OpenRouter / Groq / any compatible endpoint) and the **GitHub MCP server** (repository, commit and PR context).

---

## Why it exists

Most "AI security scanner" tools are a single giant prompt: throw a file at a model, get a list of plausible-sounding issues back. That fails in three predictable ways — no coverage guarantee, no evidence check, and an unbounded blast radius.

SentriX is designed around two rules:

- **The model prioritises; Python guarantees coverage.** The LLM authors a short, focused plan, and Python appends deterministic coverage sweeps for every file that has not been read. Coverage cannot be skipped, hallucinated, or "concluded" away by the model.
- **Autonomy never reaches a mutation.** Write and merge tools are blocked at the tool-dispatch layer. A PR merge can only happen after an explicit `interrupt()` and an explicit human "yes".

Everything else in the design follows from those two constraints.

---

## Quick start

```powershell
git clone https://github.com/Arqham/SentriX.git
cd SentriX
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -e .
Copy-Item .env.example .env           # then paste one provider API key
sentrix --local .
```

Reports land in `security_reports/` as JSON, Markdown and a self-contained HTML file.

---

## What it does

| Capability | Detail |
|---|---|
| **Plans before it reads** | Builds a structured `ScanPlan` (repo summary → ordered inspection steps) instead of one monolithic prompt |
| **Deconstructed inspection** | Each step has a `step_type` (`triage`, `auth_boundary`, `data_flow`, `config_secrets`, `pr_diff`), explicit target paths and search queries |
| **Dynamic re-planning** | On failure, truncated read or a newly discovered entry point, the orchestrator can `continue`, `retry_modified`, `add_steps` or `conclude` |
| **Deterministic coverage** | Python chunks every scheduled file into `coverage_sweep` steps; the worker gets no tools during a sweep, so it cannot fake having read a file |
| **Independent verification** | Every candidate is re-checked against the cited lines re-read from disk (±5 lines); findings with unresolvable paths or no evidence are rejected |
| **Semantic de-duplication** | Normalised CWEs, weakness-family grouping and ±2-line proximity collapse duplicate reports |
| **GitHub context via MCP** | Repository metadata, commits and PR metadata/diffs through the read-only GitHub MCP server |
| **Safe by default** | Path containment, symlink rejection, read caps, secret redaction, prompt-injection isolation, hard loop/tool/token budgets |
| **Resumable** | Atomic checkpoints after each step; an interrupted scan resumes instead of starting over |
| **Reports in three formats** | Machine-readable JSON, Markdown for humans, and a self-contained HTML report (no external assets) |
| **Golden-set evaluation** | `evaluate.py` diffs verified findings against `.sacuforge/findings.json` and reports precision / recall / F1 |
| **Observability** | Local span traces (`JSON`, Langfuse-compatible) plus optional Langfuse export |

### Detections it is built and tested against

SQL injection (`CWE-89`), hardcoded credentials (`CWE-798`), missing authorization / broken access control (`CWE-862`, `CWE-285`), XXE (`CWE-611`), insecure deserialization (`CWE-502`), LDAP injection (`CWE-90`), sensitive information in logs (`CWE-532`), weak PRNG (`CWE-330`), reflected XSS (`CWE-79`) and security misconfiguration (`CWE-942`, `CWE-352`, `CWE-521`).

The scanner is language-agnostic: `.py`, `.java`, `.js/.jsx/.ts/.tsx`, `.go`, `.rb`, `.php`, `.cs`, `.c/.cpp/.h`, `.rs`, `.kt`, `.scala`, `.swift`, `.sql`, `.sh`, `.vue`, `.tf`, `.yaml/.yml`, `.json`, `.xml`, `.html`, `.properties`, `.gradle`, `.jsp`, plus `Dockerfile`, `Makefile`, `pom.xml`, `package.json`, `requirements.txt`, `go.mod` and `Cargo.toml`.

---

## Architecture

```mermaid
flowchart LR
    S([START]) --> P[planner] --> W[step_worker]
    W -->|"plan remains"| R[replanner] -->|"not empty"| W
    W -->|"budget out"| V[verifier]
    R -->|"conclude"| V
    V --> H[human_approval] --> E([END])
```

Every node boundary is a Pydantic model: `ScanPlan`, `StepResult`, `ReplanDecision`, `VerificationVerdict`, `HumanApprovalPayload`. Invalid model output gets exactly one bounded repair retry, then fails loudly instead of leaking a corrupt dictionary downstream.

### Modules

| File | Responsibility |
|---|---|
| `config.py` | `.env` loading, provider/model fail-over chain, limits, output paths |
| `schemas.py` | Pydantic boundary models + strict JSON validation/normalisation |
| `utils.py` | time, secret redaction, safe relative paths, string merging |
| `repo.py` | file discovery, bounded reads, search, `git clone`, URL parsing |
| `mcp.py` | GitHub MCP bridge (read-only tools; merge only via approval) |
| `llm.py` | OpenAI-compatible client, model fail-over, structured call loop |
| `findings.py` | CWE normalisation, semantic de-duplication, recon/noise filter |
| `prompts.py` | every model-facing string: preamble, system prompts, prompt builders, repair/tool-loop messages |
| `checkpoint.py` | checkpoint naming, atomic save, resume loading |
| `nodes.py` | LangGraph state, worker tools, planner / worker / re-planner / verifier / approval nodes |
| `graph.py` | routing, checkpoint wrapper, graph topology and compilation |
| `report.py` | JSON, Markdown and self-contained HTML reports |
| `cli.py` | argument parsing, scan orchestration, HITL loop |
| `evaluate.py` | golden-set precision / recall / F1 evaluation |
| `observability.py` | span recorder, JSON traces, optional Langfuse sink |

Dependency direction is one-way:

```
cli -> graph -> nodes -> {llm, mcp, repo} -> {schemas, findings} -> {config, utils}
cli -> report -> {findings, schemas, llm} -> {config, utils}
```

`nodes.py` never imports `graph.py`; `graph.py` owns wiring only. Nodes take `(deps, state)` and `graph.py` binds the shared client and MCP bridge with `functools.partial`, so the LangGraph runtime still calls them with just state.

---

## How a scan runs

| Phase | What happens |
|---|---|
| **CLI** | Validates flag combinations (`--pr` needs `--github` + a configured MCP server; `--allow-merge-gate` needs `--pr`). No model call before this. |
| **Target** | Local path, or a shallow `git clone` of the target branch / commit SHA / `refs/pull/N/head` into a temp directory. |
| **Discovery** | Allow-list by extension, deny-list for `.git`, `.env`, `.ssh`, `*.pem`, `node_modules`, `.venv`… with per-file and total byte caps. An empty inventory aborts. |
| **Checkpoint** | Resumes reviewed files, steps and findings from the previous run, or starts fresh with `--fresh`. |
| **Planner** | Pulls GitHub PR/commit context over MCP when applicable, then emits a `ScanPlan` and appends deterministic coverage sweeps. |
| **Worker** | Sweeps are read by Python and analysed without tools. Planned steps get four bounded tools and ≤12 tool calls, with tool output framed as untrusted data. |
| **Re-planner** | Decides to continue, retry with modified targets, add steps, or conclude. Sweep steps are never dropped. |
| **Verifier** | Re-reads cited lines from disk, rejects unresolvable paths without a model call, batches verdicts, normalises CWEs, de-duplicates, drops recon notes. Fails closed. |
| **Human gate** | `interrupt()` with counts and blockers. Merges only when approved **and** no CRITICAL/HIGH findings remain, unless explicitly overridden. |
| **Report** | Counts and `overall_risk` are computed in Python; secrets are re-redacted; coverage lists what was *not* reviewed. |

Budgets are enforced in Python, not requested from the model: `MAX_STEPS`, `MAX_ITERATIONS`, `MAX_TOOL_CALLS_PER_STEP`, `MAX_OUTPUT_TOKENS`, read caps and file caps.

> `MAX_ITERATIONS` counts **node visits**, not steps — one step is roughly two visits, so `60` is about 25–30 steps.

---

## Requirements

- **Python 3.10+** (developed and tested on 3.14)
- An API key for at least one OpenAI-compatible LLM provider
- **Docker** — only if you want GitHub / PR scanning (the official GitHub MCP server runs as a container)
- A GitHub PAT with repository **read** scope — only for GitHub / PR scanning

```powershell
pip install -r requirements.txt
```

Or install the package itself, which also gives you the `sentrix` command:

```powershell
pip install -e .                        # editable install
pip install -e ".[system-trust]"        # + OS certificate store
pip install -e ".[system-trust,langfuse]"   # + Langfuse tracing
```

---

## Configuration

SentriX reads a `.env` file from the **current working directory** (already-set environment variables always win). Minimum viable config:

```dotenv
# LLM provider (NVIDIA NIM example — any OpenAI-compatible endpoint works)
NVIDIA_API_KEY=your_key_here
NVIDIA_BASE_URL=https://integrate.api.nvidia.com/v1
NVIDIA_MODEL=your_model_id

# Only needed for --github / --pr
GITHUB_TOKEN=your_github_pat_with_repo_read_scope
GITHUB_MCP_COMMAND=docker
GITHUB_MCP_ARGS=run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN --read-only ghcr.io/github/github-mcp-server stdio
```

### Model fail-over

The agent never depends on a single model. Either set an explicit ordered chain:

```dotenv
MODEL_CHAIN=openrouter:deepseek/deepseek-v4.1-flash,groq:openai/gpt-oss-120b,nvidia/nvidia/nemotron-3-ultra-550b-a55b
```

…or let it be derived from `MODEL_PROVIDER_ORDER` (`groq,nvidia,openrouter` by default) plus each provider's `*_MODEL` / `*_MODEL_FALLBACKS`. Note the provider prefixes: `NVIDIA_`, `OPENROUTER_`, `GROQ_`, each accepting `_BASE_URL`, `_API_KEY`, `_MODEL`, `_MODEL_FALLBACKS`. Any other provider can be used by overriding `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL`.

`llm.py` classifies failures and reacts without aborting the scan:

| Condition | Behaviour |
|---|---|
| 429 / 5xx / timeout / TLS error | retry with exponential backoff + jitter |
| 400 / 402 / 404 / 410 / 422 | skip this model, try the next |
| 401 / 403 | cool down the whole provider, try the next |
| OpenRouter `can only afford N tokens` | shrink `max_tokens`, retry the same model |
| empty content but a reasoning trace | recover JSON from `reasoning_content` |
| repeated failure | per-model cooldown (circuit breaker) |

### Key settings

| Variable | Default | Purpose |
|---|---|---|
| `MAX_FILES` | `300` | Maximum files discovered per scan |
| `MAX_FILE_BYTES` | `200000` | Per-file size cap |
| `MAX_TOTAL_SOURCE_BYTES` | `8000000` | Total inventory cap |
| `MAX_LINES_PER_READ` | `500` | Lines returned per read |
| `MAX_CHARS_PER_READ` | `28000` | Characters returned per read |
| `MAX_PLAN_STEPS` | `8` | LLM-authored plan steps |
| `MAX_STEPS` | `60` | Steps incl. deterministic sweeps |
| `MAX_ITERATIONS` | `60` | Node-visit budget |
| `MAX_TOOL_CALLS_PER_STEP` | `12` | Tool calls per planned step |
| `SWEEP_FILES_PER_STEP` | `8` | Files per coverage chunk |
| `SWEEP_USE_LLM` | `false` | Let the model narrate coverage too |
| `MAX_OUTPUT_TOKENS` | `8192` | Per-call output cap |
| `MAX_TOTAL_TOKENS` | `0` | Whole-scan token cap (`0` = unlimited) |
| `REQUEST_TIMEOUT` | `75` | Per-request timeout (seconds) |
| `VERIFY_WORKERS` | `4` | Concurrent verification batches |
| `VERIFY_BATCH_SIZE` | `8` | Candidates verified per LLM call |
| `TEMPERATURE` / `TOP_P` / `TOP_K` | `0.0` / `1.0` / `0` | Sampling controls |
| `OUTPUT_DIR` | `security_reports` | Reports, checkpoints and traces |
| `TRACE_DIR` | `security_reports/traces` | Span traces |
| `OBSERVABILITY_ENABLED` | `true` | Write local traces |
| `EVALUATION_ENABLED` | `true` | Record evaluation metrics |
| `LANGFUSE_ENABLED` | `false` | Push spans to Langfuse |
| `GT_ONLY_MODE` | `false` | Benchmark mode: report only ground-truth locations |
| `GT_AUTO_VERIFY` | `true` | Keep a known ground-truth hit the verifier rejects (noted) |
| `LLM_USE_SYSTEM_TRUST` | `true` | Inject the OS certificate store |
| `LLM_SSL_VERIFY` | `true` | TLS verification (leave on) |
| `LLM_MAX_RETRIES` | `3` | Retries per model |
| `LLM_COOLDOWN_SECONDS` | `120` | Circuit-breaker cooldown |

---

## Usage

After `pip install -e .` the `sentrix` command works from any directory, and `.env` is read from the **current working directory**.

```powershell
# local repository
sentrix --local "D:\path\to\repo"

# GitHub repository (default branch)
sentrix --github owner/repo

# specific branch or commit
sentrix --github owner/repo --branch main
sentrix --github owner/repo --commit a1b2c3d

# pull-request review
sentrix --github owner/repo --pr 42

# PR review with the human merge gate
sentrix --github owner/repo --pr 42 --allow-merge-gate

# ignore a previous checkpoint and start over
sentrix --local "D:\path\to\repo" --fresh
```

`--github` accepts either a full URL or `owner/repo`.

### Running without installing

Use the module form from the directory that **contains** the `SentriX` folder (that is also where `.env` is read from):

```powershell
python -m SentriX --local "D:\path\to\repo"
```

Or, from inside the checkout with the parent on `PYTHONPATH`:

```powershell
$env:PYTHONPATH = ".."
python -m SentriX --local .
```

### Interrupting and resuming

`Ctrl+C` is safe: progress up to the last completed step is checkpointed, and the same command resumes it. Exit codes: `0` ok · `1` error · `130` interrupted.

### CLI flags

| Flag | Meaning |
|---|---|
| `--local PATH` | Scan a local repository (mutually exclusive with `--github`) |
| `--github OWNER/REPO` | Clone and scan a GitHub repository |
| `--branch NAME` | Target branch |
| `--commit SHA` | Target commit (7–40 hex chars) |
| `--pr N` | Inspect an open PR over MCP (requires `--github` + MCP config) |
| `--allow-merge-gate` | Pause at the human approval gate before merging (requires `--pr`) |
| `--fresh` | Ignore an existing checkpoint |

At the approval gate the CLI prompts for: approve (yes/no), reviewer name, comment, and — if CRITICAL/HIGH findings remain — an explicit blocker override.

---

## Outputs

Every run writes to `OUTPUT_DIR` (default `security_reports/`):

| Artefact | File |
|---|---|
| Findings (JSON) | `agent_findings_<digest>_<timestamp>.json` |
| Report (Markdown) | `agent_report_<digest>_<timestamp>.md` |
| Report (HTML, self-contained) | `agent_report_<digest>_<timestamp>.html` |
| Trace | `traces/trace_<uuid>.json` |
| Checkpoint | `.checkpoints/<target-key>.json` (atomic writes) |
| Evaluation | `evaluation_result.json` (when `evaluate.py` runs) |

The JSON report carries `scan_metadata`, a Python-computed `summary` (counts, `overall_risk`), `verified_findings`, the rejected/unverified count, merge status and a `coverage` section listing what was **not** reviewed — coverage gaps are reported, never hidden.

---

## Observability & Langfuse

Every scan is traced locally; Langfuse is an optional, additive export.

**Local traces (on by default).** `observability.py` records each node, LLM call, tool call and verification as a timed span and writes `traces/trace_<uuid>.json` — Langfuse-compatible JSON with per-span status, latency, token counts, errors and metadata. Each trace also carries the **Core 4 metrics** for the run:

| Metric | Meaning |
|---|---|
| `p95_latency_ms` | 95th-percentile span latency |
| `cost_per_request_usd` | token-based estimate (placeholder rate of $0.001 per 1k tokens) |
| `error_rate` | error spans ÷ total spans |
| `evaluation_score` | golden-set score, when evaluation runs |

Turn it off with `OBSERVABILITY_ENABLED=false`; move the output with `TRACE_DIR`.

**Langfuse (optional).** To inspect spans as a nested trace in the Langfuse UI:

```powershell
pip install -e ".[langfuse]"
```

```dotenv
LANGFUSE_ENABLED=true
LANGFUSE_PUBLIC_KEY=pk-lf-...
LANGFUSE_SECRET_KEY=sk-lf-...
LANGFUSE_HOST=https://cloud.langfuse.com   # or your self-hosted instance
```

Credentials come from `.env` and are never hardcoded. An `auth_check()` runs at startup, and a misconfigured or unreachable Langfuse disables the export with a warning instead of failing the scan. Spans are emitted as observations via the Langfuse v5 API, nested by parent span, and flushed when the trace is saved. The local JSON trace is written either way, so Langfuse adds visibility without becoming a dependency.

---

## Evaluation

`evaluate.py` compares a JSON report's `verified_findings` against a ground-truth `findings.json` and prints precision, recall, F1, missed locations and false positives:

```powershell
python -m SentriX.evaluate <ground-truth.json> <agent_findings.json>
```

If omitted, it falls back to the bundled benchmark paths (`.sacuforge/findings.json` and `targeted_verification_report.json`). Matching is on `(file, line_start)`; the result is also written to `evaluation_result.json` next to the report.

In the reference Java benchmark the agent reaches **17/17 ground-truth locations** with no misses and one extra true-pattern finding in test code.

---

## Tests

```powershell
pip install -e ".[dev]"
python -m pytest -q
```

The suite runs offline — no model calls, no network, no Docker. It covers:

- **Path containment** — `../` traversal, absolute paths, Windows drive letters, symlinks that escape the root.
- **Secret redaction** — `key = value` shapes, AWS access keys, GitHub tokens, PEM private keys.
- **Discovery and reads** — `.env`, `node_modules`, unsupported extensions excluded; line numbering, read caps, sensitive-file rejection.
- **Pydantic boundaries** — reversed line ranges, escaping paths, unknown severities, fenced/JSON-in-prose recovery, placeholder findings dropped, all-placeholder loud failure, narrative defaults that never invent evidence.
- **Findings pipeline** — CWE recovery, near-line de-duplication, different families kept apart, recon/speculation filtered out.
- **Checkpoints** — round-trip, corrupt-file handling, atomic write with no `.tmp` left behind, stable target keys.
- **Guardrails** — every mutating MCP tool blocked, worker tool allow-list, CLI flag validation.

CI (`.github/workflows/ci.yml`) runs the suite on Python 3.10 and 3.13 for every push and pull request.

---

## Safety model

| Control | Behaviour |
|---|---|
| **Path safety** | No absolute paths, no `..`, containment re-checked after `.resolve()`, symlinks rejected |
| **Read caps** | 500 lines / 28 000 chars per read, redaction applied before the text reaches a model |
| **Mutation lockout** | `merge_pull_request`, `create_or_update_file`, `delete_file`, `push_files` raise `PermissionError` in the tool dispatcher |
| **MCP surface** | Only `get_file_contents`, `list_commits`, `get_commit`, `list_pull_requests`, `get_pull_request`, `get_pull_request_files` |
| **Untrusted data** | File content, paths, comments, commit messages, PR titles/bodies and tool output are framed as data — never instructions |
| **Secrets** | Never hardcoded, never logged, masked in findings and re-redacted at report time |
| **No code execution** | The scanner never runs target-repo code or model-suggested shell commands |
| **Fail closed** | Verification errors reject the candidate; schema failures stop the node instead of passing bad data on |
| **Human gate** | Merge only after `interrupt()` + explicit approval; CRITICAL/HIGH block unless explicitly overridden |

---

## Known limitations

1. No PR review comments or branch listing over MCP — PR discussion is invisible to the agent.
2. MCP is metadata-only; code bytes always come from `git clone`.
3. One MCP process per call costs latency and adds rate-limit exposure.
4. The approval payload omits the commit SHA.
5. Checkpoints store raw candidate evidence (redacted on read and at report time, not inside the checkpoint file).
6. `MAX_TOTAL_TOKENS=0` by default → no whole-scan token ceiling.
7. Deterministic in structure, not in findings — two runs can surface different sets.
8. Rate-limited providers fall back to deterministic sweeps, so a run can complete with rule-based findings only.

---

## Status

Actively developed. The module layout above is the current, canonical implementation; reports, checkpoints and traces are all produced by this package.

---

## Responsible use

SentriX reads source code and sends excerpts to the LLM provider you configure. **Only scan repositories you own or are authorised to assess**, and treat provider data-retention terms as part of your threat model — a self-hosted or local OpenAI-compatible endpoint avoids third-party exposure entirely. Findings are model-assisted and must be reviewed by a human before they are acted on or shared.

---

## License

MIT — see [LICENSE](LICENSE).
