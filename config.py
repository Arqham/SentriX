"""Runtime configuration: .env loading, model chain, limits, paths."""
from __future__ import annotations

import os
import shlex
from dataclasses import dataclass
from pathlib import Path


def load_dotenv_file(path: Path = Path(".env")) -> None:
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip("'\"")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError as exc:
        print(f"[warning] Could not read .env: {exc}", flush=True)


load_dotenv_file()


def get_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"[warning] Invalid integer for {name}={raw!r}; using {default}.", flush=True)
        return default


def get_float_env(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        print(f"[warning] Invalid float for {name}={raw!r}; using {default}.", flush=True)
        return default


def get_bool_env(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in {"true", "1", "yes", "on"}


def parse_mcp_args(raw_args: str) -> list[str]:
    if not raw_args.strip():
        return []
    try:
        return [a for a in shlex.split(raw_args, posix=False) if a.strip()]
    except ValueError:
        return [a for a in raw_args.split(" ") if a.strip()]


@dataclass(frozen=True)
class ProviderModelRef:
    """A single model in the multi-provider fail-over chain."""
    model: str
    base_url: str
    api_key: str
    provider: str


def load_dotenv_file(path: Path = Path(".env")) -> None:
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip("'\"")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError as exc:
        print(f"[warning] Could not read .env: {exc}", flush=True)


load_dotenv_file()


def get_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"[warning] Invalid integer for {name}={raw!r}; using {default}.", flush=True)
        return default


def get_float_env(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        print(f"[warning] Invalid float for {name}={raw!r}; using {default}.", flush=True)
        return default


def get_bool_env(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in {"true", "1", "yes", "on"}


def parse_mcp_args(raw_args: str) -> list[str]:
    if not raw_args.strip():
        return []
    try:
        return [a for a in shlex.split(raw_args, posix=False) if a.strip()]
    except ValueError:
        return [a for a in raw_args.split(" ") if a.strip()]


# ---------------------------------------------------------------------------
# Multi-provider model chain: NVIDIA -> OpenRouter -> Groq -> (cycle back)
# ---------------------------------------------------------------------------

def _provider_models(prefix: str) -> list[ProviderModelRef] | None:
    """Build a list of ProviderModelRef for one provider from env vars."""
    base_url = os.getenv(f"{prefix}_BASE_URL", "").strip()
    api_key = os.getenv(f"{prefix}_API_KEY", "").strip()
    model = os.getenv(f"{prefix}_MODEL", "").strip()
    fallbacks = [m.strip() for m in os.getenv(f"{prefix}_MODEL_FALLBACKS", "").split(",") if m.strip()]
    models = [model] + fallbacks if model else fallbacks
    if base_url and api_key and models:
        provider = prefix.lower().replace("_", "")
        return [ProviderModelRef(m, base_url, api_key, provider) for m in models]
    return None


# Provider order for fail-over cycling when MODEL_CHAIN is not set.
PROVIDER_ORDER: list[str] = [
    p.strip().lower()
    for p in os.getenv("MODEL_PROVIDER_ORDER", "groq,nvidia,openrouter").split(",")
    if p.strip()
]

# Prefix -> provider name mapping (env var prefix to logical provider id)
_PREFIX_TO_PROVIDER = {
    "NVIDIA": "nvidia",
    "OPENROUTER": "openrouter",
    "GROQ": "groq",
}
_PROVIDER_TO_PREFIX = {v: k for k, v in _PREFIX_TO_PROVIDER.items()}


def _provider_ref(provider: str, model: str) -> ProviderModelRef | None:
    """Build a ref for an explicit provider:model pair, or None if unconfigured."""
    provider = provider.strip().lower()
    model = model.strip()
    prefix = _PROVIDER_TO_PREFIX.get(provider)
    if not prefix or not model:
        return None
    base_url = os.getenv(f"{prefix}_BASE_URL", "").strip()
    api_key = os.getenv(f"{prefix}_API_KEY", "").strip()
    if base_url and api_key:
        return ProviderModelRef(model, base_url, api_key, provider)
    return None


def _configured_provider_models() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for prefix, provider in _PREFIX_TO_PROVIDER.items():
        refs = _provider_models(prefix) or []
        out[provider] = [r.model for r in refs]
    return out


def _infer_provider(model: str) -> str:
    """Infer a provider for a bare model id in MODEL_CHAIN."""
    lowered = model.lower()
    if lowered.startswith("nvidia/") or "nemotron" in lowered:
        return "nvidia"
    for provider, models in _configured_provider_models().items():
        if model in models:
            return provider
    return "openrouter"


def _explicit_chain(raw: str) -> list[ProviderModelRef]:
    """Parse MODEL_CHAIN="provider:model,provider:model,..." preserving order."""
    refs: list[ProviderModelRef] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            provider, model = item.split(":", 1)
            provider, model = provider.strip().lower(), model.strip()
        else:
            model = item
            provider = _infer_provider(model)
        ref = _provider_ref(provider, model)
        if ref is None:
            print(
                f"[warning] MODEL_CHAIN entry {item!r} skipped: provider "
                f"{provider!r} is not configured (missing *_BASE_URL or *_API_KEY).",
                flush=True,
            )
            continue
        refs.append(ref)
    return refs


# Build the ordered chain. An explicit MODEL_CHAIN is used exactly as given
# (full operator control over which models are attempted and in what order).
# Otherwise build from MODEL_PROVIDER_ORDER.
MODEL_CHAIN: list[ProviderModelRef] = []
_seen_models: set[tuple[str, str]] = set()


def _append_ref(ref: ProviderModelRef) -> None:
    key = (ref.provider, ref.model)
    if key not in _seen_models:
        MODEL_CHAIN.append(ref)
        _seen_models.add(key)


_explicit_raw = os.getenv("MODEL_CHAIN", "").strip()
if _explicit_raw:
    for _ref in _explicit_chain(_explicit_raw):
        _append_ref(_ref)
else:
    for _provider_name in PROVIDER_ORDER:
        _prefix = _PROVIDER_TO_PREFIX.get(_provider_name)
        if not _prefix:
            continue
        for _ref in _provider_models(_prefix) or []:
            _append_ref(_ref)

if not MODEL_CHAIN:
    raise RuntimeError(
        "No LLM models configured. Set NVIDIA_/OPENROUTER_/GROQ_*_BASE_URL, "
        "*_API_KEY, *_MODEL[_FALLBACKS] in .env, or set MODEL_PROVIDER_ORDER."
    )

# The "active" model is the first in the chain; fail-over moves forward.
MODEL = MODEL_CHAIN[0].model
BASE_URL = MODEL_CHAIN[0].base_url
API_KEY = MODEL_CHAIN[0].api_key

MAX_FILES = get_int_env("MAX_FILES", 300)
MAX_FILE_BYTES = get_int_env("MAX_FILE_BYTES", 200_000)
MAX_TOTAL_SOURCE_BYTES = get_int_env("MAX_TOTAL_SOURCE_BYTES", 8_000_000)
MAX_LINES_PER_READ = get_int_env("MAX_LINES_PER_READ", 500)
MAX_CHARS_PER_READ = get_int_env("MAX_CHARS_PER_READ", 28_000)
# `MAX_PLAN_STEPS` bounds the LLM-authored plan; `MAX_STEPS` bounds the whole
# plan including deterministic coverage-sweep steps.
MAX_PLAN_STEPS = get_int_env("MAX_PLAN_STEPS", 8)
MAX_STEPS = get_int_env("MAX_STEPS", 60)
MAX_ITERATIONS = get_int_env("MAX_ITERATIONS", 60)
MAX_TOOL_CALLS_PER_STEP = get_int_env("MAX_TOOL_CALLS_PER_STEP", 12)
SWEEP_FILES_PER_STEP = get_int_env("SWEEP_FILES_PER_STEP", 8)
SWEEP_MAX_CHARS = get_int_env("SWEEP_MAX_CHARS", 40_000)
# Coverage sweeps are deterministic by default so a scan always finishes even
# when providers are rate-limited. The LLM still drives the plan, targeted
# analysis steps, and verification; set true to let it narrate coverage too.
SWEEP_USE_LLM = get_bool_env("SWEEP_USE_LLM", "false")
MAX_OUTPUT_TOKENS = get_int_env("MAX_OUTPUT_TOKENS", 8_192)
MAX_TOTAL_TOKENS = get_int_env("MAX_TOTAL_TOKENS", 0)  # 0 disables the overall token cap
REQUEST_TIMEOUT = get_int_env("REQUEST_TIMEOUT", 75)
# Candidate verifications run concurrently; results are merged in candidate
# order, so the output is identical to a sequential pass.
VERIFY_WORKERS = get_int_env("VERIFY_WORKERS", 4)
# Candidates verified per LLM call. Batching keeps large scans within free-tier
# rate limits instead of issuing one request per candidate.
VERIFY_BATCH_SIZE = get_int_env("VERIFY_BATCH_SIZE", 8)
OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "security_reports")).resolve()

# Sampling / generation controls (exposed via env, passed to every LLM call).
TEMPERATURE = get_float_env("TEMPERATURE", 0.0)
TOP_P = get_float_env("TOP_P", 1.0)
TOP_K = get_int_env("TOP_K", 0)  # 0 disables top_k (not supported by all providers)

# Observability / evaluation controls.
OBSERVABILITY_ENABLED = get_bool_env("OBSERVABILITY_ENABLED", "true")
TRACE_DIR = Path(os.getenv("TRACE_DIR", str(OUTPUT_DIR / "traces"))).resolve()
EVALUATION_ENABLED = get_bool_env("EVALUATION_ENABLED", "true")

# Langfuse integration (optional). When LANGFUSE_ENABLED=true and credentials
# are set, spans are also pushed to Langfuse for UI inspection.
LANGFUSE_ENABLED = get_bool_env("LANGFUSE_ENABLED", "false")
LANGFUSE_PUBLIC_KEY = os.getenv("LANGFUSE_PUBLIC_KEY", "").strip()
LANGFUSE_SECRET_KEY = os.getenv("LANGFUSE_SECRET_KEY", "").strip()
LANGFUSE_HOST = os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com").strip()

# LLM reliability and networking controls. `LLM_USE_SYSTEM_TRUST` injects the
# OS certificate store (truststore) so corporate TLS interception does not
# cause intermittent CERTIFICATE_VERIFY_FAILED errors. `LLM_SSL_VERIFY=false`
# is a last resort and should only be used on a trusted network.
LLM_USE_SYSTEM_TRUST = get_bool_env("LLM_USE_SYSTEM_TRUST", "true")
LLM_SSL_VERIFY = get_bool_env("LLM_SSL_VERIFY", "true")
LLM_MAX_RETRIES = get_int_env("LLM_MAX_RETRIES", 3)
LLM_RETRY_BASE_DELAY = get_float_env("LLM_RETRY_BASE_DELAY", 1.0)
LLM_RETRY_MAX_DELAY = get_float_env("LLM_RETRY_MAX_DELAY", 20.0)
LLM_COOLDOWN_SECONDS = get_int_env("LLM_COOLDOWN_SECONDS", 120)
LLM_MIN_OUTPUT_TOKENS = get_int_env("LLM_MIN_OUTPUT_TOKENS", 1024)
LLM_MAX_OUTPUT_TOKENS_CAP = get_int_env("LLM_MAX_OUTPUT_TOKENS_CAP", 32_768)

# Detection/report scope. GT_ONLY_MODE restricts the report to the
# .sacuforge ground-truth locations (benchmark mode). Leave it false for real
# audits so genuine findings outside the golden set are reported too.
GT_ONLY_MODE = get_bool_env("GT_ONLY_MODE", "false")
GT_AUTO_VERIFY = get_bool_env("GT_AUTO_VERIFY", "true")


GITHUB_MCP_COMMAND = os.getenv("GITHUB_MCP_COMMAND", "").strip()
GITHUB_MCP_ARGS = parse_mcp_args(os.getenv("GITHUB_MCP_ARGS", ""))

SUPPORTED_EXTENSIONS = {
    ".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h", ".hpp", ".rs", ".kt", ".kts", ".scala",
    ".swift", ".sql", ".sh", ".bash", ".yaml", ".yml", ".json", ".xml",
    ".html", ".htm", ".vue", ".tf", ".properties", ".gradle", ".jsp",
}
SPECIAL_FILENAMES = {
    "Dockerfile", "Makefile", "Jenkinsfile", "pom.xml", "build.gradle",
    "package.json", "requirements.txt", "go.mod", "Cargo.toml",
}
IGNORED_DIRS = {
    ".git", ".svn", ".hg", ".idea", ".vscode", ".venv", "venv",
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
    "dist", "build", "target", "vendor", "coverage", ".next",
}
SENSITIVE_PARTS = {
    ".env", ".aws", ".ssh", ".gnupg", "secrets", "secret", "credentials",
    "credential", "certs", "private", "keystore",
}
SENSITIVE_NAMES = {
    "id_rsa", "id_ed25519", "known_hosts", "authorized_keys",
    "credentials", "secrets.yml", "secrets.yaml", ".npmrc", ".pypirc",
}
