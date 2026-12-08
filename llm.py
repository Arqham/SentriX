"""OpenAI-compatible client, model fail-over, and tool/schema call loop.

The fail-over layer is intentionally defensive: a single dead model, an
exhausted provider budget, a decommissioned model id, or a transient TLS /
rate-limit error must never abort the scan. Models are tried in the order
defined by ``MODEL_CHAIN`` (or provider order), with retries, cooldowns, and
budget-aware ``max_tokens`` reduction.
"""
from __future__ import annotations

import json
import random
import re
import sys
import time
from types import SimpleNamespace
from typing import Any

from openai import OpenAI
from pydantic import BaseModel, ValidationError

from .config import (
    LLM_COOLDOWN_SECONDS,
    LLM_DEBUG_LOG,
    LLM_DEBUG_LOG_CONTENT,
    LLM_MAX_OUTPUT_TOKENS_CAP,
    LLM_MAX_RETRIES,
    LLM_MIN_OUTPUT_TOKENS,
    LLM_RETRY_BASE_DELAY,
    LLM_RETRY_MAX_DELAY,
    LLM_SSL_VERIFY,
    LLM_USE_SYSTEM_TRUST,
    MAX_CHARS_PER_READ,
    MAX_OUTPUT_TOKENS,
    MAX_TOOL_CALLS_PER_STEP,
    MODEL_CHAIN,
    REQUEST_TIMEOUT,
    TEMPERATURE,
    TOP_K,
    TOP_P,
    get_api_key,
    get_base_url,
    get_model,
)
from .observability import TraceRecorder
from .prompts import (
    PREAMBLE,
    TOOL_CALL_CAP_MESSAGE,
    empty_output_prompt,
    schema_repair_prompt,
    untrusted_tool_content,
)
from .schemas import (
    StepResult,
    log_validation_failure,
    validate_model_json,
)
from .utils import redact_secrets


# ---------------------------------------------------------------------------
# TLS / corporate proxy support
# ---------------------------------------------------------------------------

def _install_system_trust() -> None:
    """Use the OS certificate store when available.

    Python's default bundle (certifi) does not include corporate root CAs, so
    TLS-intercepted endpoints fail intermittently with a self-signed-certificate
    error. truststore makes httpx/requests use the Windows/macOS/Linux store.
    """
    if not LLM_USE_SYSTEM_TRUST:
        return
    try:
        import truststore  # type: ignore[import-not-found]

        truststore.inject_into_ssl()
    except Exception as exc:  # pragma: no cover - optional dependency
        print(
            f"[llm] system trust store unavailable ({type(exc).__name__}: {exc}); "
            "falling back to the default certificate bundle.",
            file=sys.stderr,
            flush=True,
        )


_install_system_trust()


class EmptyOutputError(Exception):
    """Raised when an LLM returns an empty response body."""


# Active position in the multi-provider model chain. Fail-over moves forward
# through the chain, cycling back to the first provider after the last.
_ACTIVE_INDEX = 0

# Per-provider OpenAI client cache, keyed by (base_url, api_key, verify).
_CLIENT_CACHE: dict[tuple[str, str, bool], OpenAI] = {}

# Runtime health state. A model that fails repeatedly is skipped for a cooldown
# period instead of being retried on every single call.
_MODEL_FAILURES: dict[tuple[str, str], int] = {}
_MODEL_COOLDOWN_UNTIL: dict[tuple[str, str], float] = {}
_PROVIDER_COOLDOWN_UNTIL: dict[str, float] = {}
_MODELS_USED: list[str] = []
_STATS: dict[str, int] = {
    "calls": 0,
    "failovers": 0,
    "retries": 0,
    "empty_outputs": 0,
    "skipped_models": 0,
}


def active_model() -> str:
    try:
        return MODEL_CHAIN[_ACTIVE_INDEX].model if MODEL_CHAIN else get_model()
    except RuntimeError:
        return ""


def active_provider() -> str:
    return MODEL_CHAIN[_ACTIVE_INDEX].provider if MODEL_CHAIN else "unknown"


def models_used() -> list[str]:
    """Return the distinct provider/model pairs that produced output."""
    return list(_MODELS_USED)


def llm_stats() -> dict[str, int]:
    return dict(_STATS)


# Debug log file handle (opened on first write)
_DEBUG_LOG_HANDLE = None


def _debug_log_entry(entry: dict[str, Any]) -> None:
    """Write a JSONL entry to the debug log file if enabled."""
    global _DEBUG_LOG_HANDLE
    if not LLM_DEBUG_LOG:
        return
    if _DEBUG_LOG_HANDLE is None:
        try:
            _DEBUG_LOG_HANDLE = open(LLM_DEBUG_LOG, "a", encoding="utf-8")
        except OSError:
            return
    try:
        import json as _json
        _DEBUG_LOG_HANDLE.write(_json.dumps(entry, ensure_ascii=False) + "\n")
        _DEBUG_LOG_HANDLE.flush()
    except Exception:
        pass


def _log_llm_call(
    provider: str,
    model: str,
    attempt: int,
    position: int,
    start_time: float,
    prompt_tokens: int,
    completion_tokens: int,
    finish_reason: str,
    error_class: str | None = None,
    status_code: int | None = None,
    request_body: dict | None = None,
    response_body: dict | None = None,
) -> None:
    """Log an LLM call attempt to the debug log."""
    if not LLM_DEBUG_LOG:
        return
    entry = {
        "timestamp": time.time(),
        "provider": provider,
        "model": model,
        "attempt": attempt,
        "failover_position": position,
        "latency_ms": int((time.time() - start_time) * 1000),
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
        "finish_reason": finish_reason,
        "error_class": error_class,
        "status_code": status_code,
    }
    if LLM_DEBUG_LOG_CONTENT:
        entry["request"] = request_body
        entry["response"] = response_body
    _debug_log_entry(entry)


def _get_client(ref: Any) -> OpenAI:
    """Return a cached client for this model's provider (base_url + api_key)."""
    cache_key = (ref.base_url, ref.api_key, LLM_SSL_VERIFY)
    client = _CLIENT_CACHE.get(cache_key)
    if client is None:
        import httpx

        http_client = httpx.Client(
            verify=LLM_SSL_VERIFY,
            timeout=REQUEST_TIMEOUT,
            follow_redirects=True,
        )
        client = OpenAI(
            api_key=ref.api_key,
            base_url=ref.base_url,
            timeout=REQUEST_TIMEOUT,
            max_retries=0,  # this module owns retries/fail-over
            http_client=http_client,
        )
        _CLIENT_CACHE[cache_key] = client
    return client


def get_llm_client() -> OpenAI:
    """Return the client for the currently active model's provider."""
    return _get_client(MODEL_CHAIN[_ACTIVE_INDEX])


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------

_TRANSIENT_STATUS_CODES = {408, 409, 425, 429, 500, 502, 503, 504, 529}
_PROVIDER_STATUS_CODES = {401, 403}
_MODEL_STATUS_CODES = {400, 402, 404, 405, 410, 415, 422}
_TRANSIENT_ERROR_NAMES = {
    "RateLimitError",
    "APIConnectionError",
    "APITimeoutError",
    "InternalServerError",
    "ServiceUnavailableError",
    "ConnectError",
    "ReadTimeout",
    "ConnectTimeout",
    "TimeoutException",
}


def _status_code(exc: BaseException) -> int | None:
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status
    response = getattr(exc, "response", None)
    code = getattr(response, "status_code", None)
    return code if isinstance(code, int) else None


def _is_transient_api_error(exc: BaseException) -> bool:
    status = _status_code(exc)
    if status in _TRANSIENT_STATUS_CODES:
        return True
    if type(exc).__name__ in _TRANSIENT_ERROR_NAMES:
        return True
    text = str(exc).lower()
    return any(
        marker in text
        for marker in (
            "timeout",
            "timed out",
            "connection reset",
            "connection refused",
            "temporarily overloaded",
            "overloaded",
            "certificate verify failed",
            "ssl",
        )
    )


def _affordable_tokens(text: str) -> int | None:
    """Parse OpenRouter's 'can only afford N tokens' budget error."""
    match = re.search(r"can only afford\s+(\d+)", text, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _retry_after_seconds(exc: BaseException) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    raw = headers.get("retry-after")
    if raw is None:
        return None
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return None


def _sleep_backoff(attempt: int, exc: BaseException | None = None) -> None:
    delay = min(
        LLM_RETRY_BASE_DELAY * (2 ** max(0, attempt - 1)),
        LLM_RETRY_MAX_DELAY,
    )
    retry_after = _retry_after_seconds(exc) if exc is not None else None
    if retry_after is not None:
        delay = max(delay, min(retry_after, LLM_RETRY_MAX_DELAY))
    delay += random.uniform(0.0, min(1.0, delay * 0.25))
    time.sleep(delay)


# ---------------------------------------------------------------------------
# Model health / ordering
# ---------------------------------------------------------------------------

def _model_key(ref: Any) -> tuple[str, str]:
    return (ref.provider, ref.model)


def _is_model_available(ref: Any) -> bool:
    now = time.time()
    if _PROVIDER_COOLDOWN_UNTIL.get(ref.provider, 0.0) > now:
        return False
    return _MODEL_COOLDOWN_UNTIL.get(_model_key(ref), 0.0) <= now


def _record_success(ref: Any) -> None:
    key = _model_key(ref)
    _MODEL_FAILURES.pop(key, None)
    _MODEL_COOLDOWN_UNTIL.pop(key, None)
    _PROVIDER_COOLDOWN_UNTIL.pop(ref.provider, None)
    label = f"{ref.provider}/{ref.model}"
    if not _MODELS_USED or _MODELS_USED[-1] != label:
        _MODELS_USED.append(label)
    _STATS["calls"] += 1


def _record_failure(ref: Any, *, provider: bool = False) -> None:
    key = _model_key(ref)
    failures = _MODEL_FAILURES.get(key, 0) + 1
    _MODEL_FAILURES[key] = failures
    cooldown = min(LLM_COOLDOWN_SECONDS * failures, 3_600)
    _MODEL_COOLDOWN_UNTIL[key] = time.time() + cooldown
    if provider:
        _PROVIDER_COOLDOWN_UNTIL[ref.provider] = time.time() + cooldown
    _STATS["skipped_models"] += 1


def _ordered_indices() -> list[int]:
    """Return chain indices starting at the active model, skipping cooldowns."""
    n = len(MODEL_CHAIN)
    order = [(_ACTIVE_INDEX + offset) % n for offset in range(n)]
    available = [idx for idx in order if _is_model_available(MODEL_CHAIN[idx])]
    if available:
        return available

    # Every model is cooling down. Clear expired entries; if all are still
    # cooling, try the full chain anyway rather than failing without a request.
    now = time.time()
    for key, until in list(_MODEL_COOLDOWN_UNTIL.items()):
        if until <= now:
            _MODEL_COOLDOWN_UNTIL.pop(key, None)
    for provider, until in list(_PROVIDER_COOLDOWN_UNTIL.items()):
        if until <= now:
            _PROVIDER_COOLDOWN_UNTIL.pop(provider, None)
    available = [idx for idx in order if _is_model_available(MODEL_CHAIN[idx])]
    if available:
        return available
    print(
        "[llm] All models are in cooldown; retrying the full chain.",
        file=sys.stderr,
        flush=True,
    )
    return order


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------

def _extract_json_object(text: str) -> str:
    """Return the first parseable JSON object embedded in *text*, or ''."""
    stripped = text.strip()
    if not stripped:
        return ""
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped, flags=re.IGNORECASE)
        stripped = re.sub(r"\s*```$", "", stripped)
    candidates = [stripped]
    start, end = stripped.find("{"), stripped.rfind("}")
    if start >= 0 and end > start:
        candidates.append(stripped[start:end + 1])
    for candidate in candidates:
        try:
            json.loads(candidate)
            return candidate
        except Exception:
            pass

    # Scan brace-balanced substrings (reasoning traces may contain prose).
    for match in re.finditer(r"\{", stripped):
        depth = 0
        for pos in range(match.start(), len(stripped)):
            char = stripped[pos]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    candidate = stripped[match.start():pos + 1]
                    try:
                        json.loads(candidate)
                        return candidate
                    except Exception:
                        break
    return ""


def _response_text(resp: Any) -> str:
    """Return usable content, recovering JSON from reasoning fields if needed."""
    message = resp.choices[0].message
    content = message.content if isinstance(message.content, str) else ""
    if content.strip():
        return content
    for attr in ("reasoning_content", "reasoning"):
        value = getattr(message, attr, None)
        if isinstance(value, str) and value.strip():
            extracted = _extract_json_object(value)
            if extracted:
                return extracted
    return ""


def _synthetic_response(resp: Any, text: str) -> Any:
    """Wrap recovered text so callers see the same response shape."""
    return SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(content=text, tool_calls=None),
                finish_reason="stop",
            )
        ],
        usage=getattr(resp, "usage", None),
    )


def _bump_max_tokens(kwargs: dict[str, Any]) -> dict[str, Any]:
    current = int(kwargs.get("max_tokens") or MAX_OUTPUT_TOKENS)
    bumped = min(max(current * 2, LLM_MIN_OUTPUT_TOKENS * 2), LLM_MAX_OUTPUT_TOKENS_CAP)
    if bumped == current:
        return kwargs
    updated = dict(kwargs)
    updated["max_tokens"] = bumped
    return updated


def _nudge_for_json(kwargs: dict[str, Any]) -> dict[str, Any]:
    messages = list(kwargs.get("messages") or [])
    marker = "previous response was empty"
    if any(marker in str(message.get("content", "")).lower() for message in messages):
        return kwargs
    messages.append(
        {
            "role": "user",
            "content": (
                "Your previous response was empty. Return ONLY the requested JSON "
                "object now, with no prose and no markdown fences."
            ),
        }
    )
    updated = dict(kwargs)
    updated["messages"] = messages
    return updated


def _adapt_bad_request(kwargs: dict[str, Any], text: str) -> dict[str, Any] | None:
    """Retry a 400 caused by an unsupported parameter, never by dropping tools."""
    lowered = text.lower()
    adjusted = dict(kwargs)
    changed = False
    if "called a tool" in lowered or "tool_choice" in lowered:
        # Some providers (e.g. Groq gpt-oss) emit a tool call even when tools
        # were not offered. Nudge the model to answer in JSON instead.
        messages = list(adjusted.get("messages") or [])
        already = any(
            "do not call any tools" in str(m.get("content", "")).lower()
            for m in messages
        )
        if not already:
            messages.append({
                "role": "user",
                "content": (
                    "Do not call any tools. Return ONLY the final JSON object "
                    "for the requested schema now."
                ),
            })
            adjusted["messages"] = messages
            changed = True
        for param in ("tools", "tool_choice"):
            if param in adjusted:
                adjusted.pop(param, None)
                changed = True
    if any(param in lowered for param in ("temperature", "top_p", "top_k")):
        for param in ("temperature", "top_p", "top_k"):
            if param in adjusted:
                adjusted.pop(param, None)
                changed = True
    if "max_tokens" in lowered and "max_tokens" in adjusted:
        current = int(adjusted.get("max_tokens") or MAX_OUTPUT_TOKENS)
        reduced = max(LLM_MIN_OUTPUT_TOKENS, min(current // 2, 4_096))
        if reduced < current:
            adjusted["max_tokens"] = reduced
            changed = True
    if "response_format" in lowered and "response_format" in adjusted:
        adjusted.pop("response_format", None)
        changed = True
    return adjusted if changed else None


# ---------------------------------------------------------------------------
# Chat completion with fail-over
# ---------------------------------------------------------------------------

def create_chat_completion(client: OpenAI, **kwargs: Any) -> Any:
    """Chat completion with retries and multi-provider fail-over.

    - transient errors (429/5xx/timeouts/TLS) are retried with backoff;
    - model-level errors (400/402/404/410/422) move to the next model;
    - auth errors cool down the whole provider;
    - OpenRouter budget errors shrink ``max_tokens`` and retry the same model;
    - empty content is retried with a larger token budget and, if the model
      exposed a reasoning trace containing JSON, that JSON is recovered.
    - conversation context (including partial responses) is preserved across
      model fallbacks so the next model continues from where the previous left off.
    """
    global _ACTIVE_INDEX
    if not MODEL_CHAIN:
        raise RuntimeError(
            "No LLM model configured. Set provider *_BASE_URL, *_API_KEY, *_MODEL in .env."
        )

    kwargs.setdefault("temperature", TEMPERATURE)
    kwargs.setdefault("top_p", TOP_P)
    if TOP_K:
        kwargs.setdefault("top_k", TOP_K)
    if not kwargs.get("max_tokens"):
        kwargs["max_tokens"] = MAX_OUTPUT_TOKENS

    max_attempts = max(1, LLM_MAX_RETRIES)
    last_exc: Exception | None = None

    # Preserve conversation context across model fallbacks
    messages = list(kwargs.get("messages", []))

    for position, index in enumerate(_ordered_indices()):
        ref = MODEL_CHAIN[index]
        _ACTIVE_INDEX = index
        attempt = 0
        adaptations = 0
        model_kwargs = dict(kwargs)
        model_kwargs["messages"] = messages  # use accumulated context

        while attempt < max_attempts:
            attempt += 1
            call_start = time.time()
            try:
                provider_client = _get_client(ref)
                resp = provider_client.chat.completions.create(model=ref.model, **model_kwargs)
                message = resp.choices[0].message

                # Extract usage info for logging
                usage = getattr(resp, "usage", None)
                prompt_tokens = getattr(usage, "prompt_tokens", 0) or 0
                completion_tokens = getattr(usage, "completion_tokens", 0) or 0
                finish_reason = getattr(resp.choices[0], "finish_reason", "unknown") or "unknown"

                # A tool call legitimately has empty content; return it as-is.
                if getattr(message, "tool_calls", None):
                    _record_success(ref)
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        prompt_tokens, completion_tokens, finish_reason,
                    )
                    if position > 0:
                        _STATS["failovers"] += 1
                        print(
                            f"[llm] Failed over to {ref.provider}/{ref.model}.",
                            file=sys.stderr,
                            flush=True,
                        )
                    return resp

                text = _response_text(resp)
                if not text.strip():
                    _STATS["empty_outputs"] += 1
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        prompt_tokens, completion_tokens, finish_reason,
                        error_class="EmptyOutputError",
                    )
                    if attempt < max_attempts:
                        model_kwargs = _nudge_for_json(_bump_max_tokens(model_kwargs))
                        print(
                            f"[llm] {ref.provider}/{ref.model} returned empty output; "
                            f"retrying with max_tokens={model_kwargs.get('max_tokens')}.",
                            file=sys.stderr,
                            flush=True,
                        )
                        _sleep_backoff(attempt)
                        continue
                    raise EmptyOutputError(
                        f"{ref.provider}/{ref.model} returned empty output"
                    )

                if text != (message.content or ""):
                    resp = _synthetic_response(resp, text)
                _record_success(ref)
                _log_llm_call(
                    ref.provider, ref.model, attempt, position, call_start,
                    prompt_tokens, completion_tokens, finish_reason,
                )
                if position > 0:
                    _STATS["failovers"] += 1
                    print(
                        f"[llm] Failed over to {ref.provider}/{ref.model}.",
                        file=sys.stderr,
                        flush=True,
                    )
                return resp

            except EmptyOutputError as exc:
                last_exc = exc
                _log_llm_call(
                    ref.provider, ref.model, attempt, position, call_start,
                    0, 0, "error", error_class="EmptyOutputError",
                )
                if attempt < max_attempts:
                    model_kwargs = _nudge_for_json(_bump_max_tokens(model_kwargs))
                    _sleep_backoff(attempt)
                    continue
                print(
                    f"[llm] {ref.provider}/{ref.model} empty output; trying next model.",
                    file=sys.stderr,
                    flush=True,
                )
                _record_failure(ref)
                break

            except Exception as exc:
                last_exc = exc
                status = _status_code(exc)
                error_text = str(exc)

                # Try to capture any partial response from the failed model
                # If the exception has a response attached, extract assistant message
                partial_msg = getattr(exc, "response", None)
                if partial_msg is not None:
                    try:
                        pm = partial_msg.choices[0].message
                        if pm and (pm.content or getattr(pm, "tool_calls", None)):
                            assistant_msg: dict[str, Any] = {"role": "assistant", "content": pm.content}
                            if getattr(pm, "tool_calls", None):
                                assistant_msg["tool_calls"] = [
                                    {
                                        "id": tc.id,
                                        "type": "function",
                                        "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                                    }
                                    for tc in pm.tool_calls
                                ]
                            messages.append(assistant_msg)
                    except Exception:
                        pass

                if status == 402:
                    affordable = _affordable_tokens(error_text)
                    current = int(model_kwargs.get("max_tokens") or 0)
                    if affordable and current > affordable and adaptations < 2:
                        # Allow a small emergency budget even below the normal
                        # minimum: a short planner/verifier JSON is better than
                        # skipping an otherwise healthy premium model.
                        reduced = min(current, affordable - 128)
                        if 128 <= reduced < current:
                            adaptations += 1
                            model_kwargs = dict(model_kwargs)
                            model_kwargs["max_tokens"] = reduced
                            attempt -= 1
                            print(
                                f"[llm] {ref.provider}/{ref.model} budget allows "
                                f"{affordable} tokens; retrying with max_tokens={reduced}.",
                                file=sys.stderr,
                                flush=True,
                            )
                            continue
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        0, 0, "error", error_class="InsufficientBudgetError", status_code=status,
                    )
                    print(
                        f"[llm] {ref.provider}/{ref.model} has insufficient budget "
                        f"({redact_secrets(error_text)[:120]}); trying next model.",
                        file=sys.stderr,
                        flush=True,
                    )
                    _record_failure(ref)
                    break

                if status in _PROVIDER_STATUS_CODES:
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        0, 0, "error", error_class="AuthError", status_code=status,
                    )
                    print(
                        f"[llm] {ref.provider} authentication/permission failure "
                        f"({status}); cooling down provider and trying next model.",
                        file=sys.stderr,
                        flush=True,
                    )
                    _record_failure(ref, provider=True)
                    break

                if status == 400:
                    adjusted = _adapt_bad_request(model_kwargs, error_text)
                    if adjusted is not None and adaptations < 2:
                        adaptations += 1
                        model_kwargs = adjusted
                        attempt -= 1
                        print(
                            f"[llm] {ref.provider}/{ref.model} rejected a request "
                            "parameter; retrying without it.",
                            file=sys.stderr,
                            flush=True,
                        )
                        continue
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        0, 0, "error", error_class="BadRequestError", status_code=status,
                    )
                    print(
                        f"[llm] {ref.provider}/{ref.model} bad request "
                        f"({redact_secrets(error_text)[:120]}); trying next model.",
                        file=sys.stderr,
                        flush=True,
                    )
                    _record_failure(ref)
                    break

                if status in _MODEL_STATUS_CODES:
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        0, 0, "error", error_class="ModelUnavailableError", status_code=status,
                    )
                    print(
                        f"[llm] {ref.provider}/{ref.model} unavailable "
                        f"(HTTP {status}: {redact_secrets(error_text)[:100]}); "
                        "trying next model.",
                        file=sys.stderr,
                        flush=True,
                    )
                    _record_failure(ref)
                    break

                if _is_transient_api_error(exc):
                    if attempt < max_attempts:
                        _STATS["retries"] += 1
                        _log_llm_call(
                            ref.provider, ref.model, attempt, position, call_start,
                            0, 0, "error", error_class=type(exc).__name__, status_code=status,
                        )
                        print(
                            f"[llm] {ref.provider}/{ref.model} transient failure "
                            f"({type(exc).__name__}: {redact_secrets(error_text)[:100]}); "
                            f"retry {attempt}/{max_attempts}.",
                            file=sys.stderr,
                            flush=True,
                        )
                        _sleep_backoff(attempt, exc)
                        continue
                    _log_llm_call(
                        ref.provider, ref.model, attempt, position, call_start,
                        0, 0, "error", error_class=type(exc).__name__, status_code=status,
                    )
                    print(
                        f"[llm] {ref.provider}/{ref.model} still failing after "
                        f"{max_attempts} attempts; trying next model.",
                        file=sys.stderr,
                        flush=True,
                    )
                    _record_failure(ref)
                    break

                # Unknown error: log it, cool the model down, and keep going.
                _log_llm_call(
                    ref.provider, ref.model, attempt, position, call_start,
                    0, 0, "error", error_class=type(exc).__name__, status_code=status,
                )
                print(
                    f"[llm] {ref.provider}/{ref.model} unexpected error "
                    f"({type(exc).__name__}: {redact_secrets(error_text)[:120]}); "
                    "trying next model.",
                    file=sys.stderr,
                    flush=True,
                )
                _record_failure(ref)
                break

    raise RuntimeError(
        f"All {len(MODEL_CHAIN)} configured model(s) failed. Last error: {last_exc}"
    ) from last_exc


# ---------------------------------------------------------------------------
# Schema boundary
# ---------------------------------------------------------------------------

def _finalize_with_schema(
    client: OpenAI,
    messages: list[dict[str, Any]],
    schema: type[BaseModel],
    raw_text: str,
    tokens_used: int,
) -> tuple[BaseModel, int]:
    try:
        parsed = validate_model_json(raw_text, schema)
        return parsed, tokens_used
    except (ValidationError, ValueError) as exc:
        err_summary = log_validation_failure(schema.__name__, exc)
        preview = redact_secrets(raw_text.strip())[:1200] or "<EMPTY_OUTPUT>"
        print(
            f"[{schema.__name__} raw output preview] {preview}",
            file=sys.stderr,
            flush=True,
        )
        prior_preview = raw_text.strip()[:8000] if raw_text.strip() else "<EMPTY_OUTPUT>"
        repair_messages = list(messages) + [
            {
                "role": "user",
                "content": schema_repair_prompt(
                    schema_name=schema.__name__,
                    validation_errors=err_summary,
                    previous_output=prior_preview,
                    is_step_result=schema is StepResult,
                ),
            }
        ]
        repair_resp = create_chat_completion(
            client,
            messages=repair_messages,
            temperature=0.0,
            max_tokens=MAX_OUTPUT_TOKENS,
        )
        if getattr(repair_resp, "usage", None):
            tokens_used += int(getattr(repair_resp.usage, "total_tokens", 0) or 0)
        repaired_text = (repair_resp.choices[0].message.content or "").strip()
        try:
            parsed = validate_model_json(repaired_text, schema)
            return parsed, tokens_used
        except (ValidationError, ValueError) as retry_exc:
            log_validation_failure(f"{schema.__name__} (after retry)", retry_exc)
            raise RuntimeError(
                f"Loud boundary failure for {schema.__name__}: {err_summary}"
            ) from retry_exc


def call_structured_llm(
    client: OpenAI,
    system_prompt: str,
    user_prompt: str,
    schema: type[BaseModel],
    tools: list[dict[str, Any]] | None = None,
    tool_executor: Any = None,
    max_tool_calls: int = MAX_TOOL_CALLS_PER_STEP,
    trace: TraceRecorder | None = None,
    trace_name: str = "llm_call",
) -> tuple[BaseModel, set[str], int]:
    """
    Executes bounded tool calls (if provided) and validates the final response
    against `schema` at the boundary. Allows at most 1 repair retry on ValidationError.
    """
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": PREAMBLE + "\n" + system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    read_files: set[str] = set()
    tool_calls_used = 0
    tokens_used = 0
    llm_span_id = trace.start_span(trace_name, metadata={"schema": schema.__name__}) if trace else ""

    for _ in range(max_tool_calls + 2):
        kwargs: dict[str, Any] = {
            "messages": messages,
            "temperature": TEMPERATURE,
            "top_p": TOP_P,
            "max_tokens": MAX_OUTPUT_TOKENS,
        }
        if TOP_K:
            kwargs["top_k"] = TOP_K
        if tools and tool_executor and tool_calls_used < max_tool_calls:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        elif tools and tool_executor and tool_calls_used >= max_tool_calls:
            # Tool budget exhausted: tell the model to stop calling tools so
            # providers that eagerly emit tool calls return the final JSON.
            nudge = (
                "Tool budget exhausted. Do not call any tools. Return ONLY the "
                f"final JSON object for {schema.__name__} now."
            )
            if not any(
                "tool budget exhausted" in str(m.get("content", "")).lower()
                for m in messages
            ):
                messages.append({"role": "user", "content": nudge})

        resp = create_chat_completion(client, **kwargs)
        if getattr(resp, "usage", None):
            tokens_used += int(getattr(resp.usage, "total_tokens", 0) or 0)

        msg = resp.choices[0].message
        raw_content = msg.content if isinstance(msg.content, str) else ""
        assistant_msg: dict[str, Any] = {"role": "assistant", "content": raw_content or None}
        if msg.tool_calls:
            assistant_msg["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                for tc in msg.tool_calls
            ]
        messages.append(assistant_msg)

        if msg.tool_calls and tool_executor:
            for call in msg.tool_calls:
                tool_calls_used += 1
                if tool_calls_used > max_tool_calls:
                    output = {"error": TOOL_CALL_CAP_MESSAGE}
                else:
                    try:
                        args = json.loads(call.function.arguments or "{}")
                        if not isinstance(args, dict):
                            raise ValueError("Tool arguments must be a JSON object")
                        output = tool_executor(call.function.name, args, read_files)
                    except Exception as exc:
                        output = {"error": redact_secrets(str(exc))[:400]}
                messages.append({
                    "role": "tool",
                    "tool_call_id": call.id,
                    "content": untrusted_tool_content(
                        json.dumps(output, ensure_ascii=False)
                    )[:MAX_CHARS_PER_READ],
                })
            continue

        raw_text = raw_content.strip()
        if not raw_text and tool_calls_used > 0:
            synth_messages = messages + [
                {
                    "role": "user",
                    "content": empty_output_prompt(schema.__name__),
                }
            ]
            synth_resp = create_chat_completion(
                client,
                messages=synth_messages,
                temperature=TEMPERATURE,
                top_p=TOP_P,
                max_tokens=MAX_OUTPUT_TOKENS,
            )
            if getattr(synth_resp, "usage", None):
                tokens_used += int(getattr(synth_resp.usage, "total_tokens", 0) or 0)
            raw_text = (synth_resp.choices[0].message.content or "").strip()

        parsed, tokens_used = _finalize_with_schema(client, messages, schema, raw_text, tokens_used)
        if trace:
            trace.finish_span(
                llm_span_id,
                status="ok",
                input_tokens=0,
                output_tokens=0,
                total_tokens=tokens_used,
            )
        return parsed, read_files, tokens_used

    raise RuntimeError(f"Exceeded tool loop without valid {schema.__name__} output")
