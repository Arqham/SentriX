"""Observability & evaluation: per-step tracing and the Core 4 Metrics.

Records every agent step as a timed span (LLM calls, tool calls, verification),
then computes the Core 4 Metrics: p95 Latency, Cost per Request, Error Rate,
Evaluation Score. Traces are written as JSONL for inspection and, when
LANGFUSE_ENABLED=true, spans are also pushed to Langfuse for UI inspection.
"""
from __future__ import annotations

import json
import os
import statistics
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import (
    EVALUATION_ENABLED,
    LANGFUSE_ENABLED,
    LANGFUSE_HOST,
    LANGFUSE_PUBLIC_KEY,
    LANGFUSE_SECRET_KEY,
    OBSERVABILITY_ENABLED,
    TRACE_DIR,
)


@dataclass
class Span:
    """A single timed step within a trace."""
    span_id: str
    trace_id: str
    name: str
    parent_span_id: str | None
    start_time: float
    end_time: float | None = None
    latency_ms: float | None = None
    status: str = "in_progress"  # in_progress | ok | error
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def finish(self, status: str = "ok", error: str | None = None) -> None:
        self.end_time = time.time()
        self.latency_ms = (self.end_time - self.start_time) * 1000.0
        self.status = status
        self.error = error

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LangfuseSink:
    """Pushes recorded spans to Langfuse when credentials are configured.
    
    Uses Langfuse v5.x API (start_observation / start_as_current_observation).
    """

    def __init__(self, trace_id: str):
        self.enabled = LANGFUSE_ENABLED and bool(LANGFUSE_PUBLIC_KEY) and bool(LANGFUSE_SECRET_KEY)
        self._lf = None
        self._trace_id = trace_id
        self._spans: dict[str, Any] = {}
        self._observation_contexts: dict[str, Any] = {}
        if self.enabled:
            try:
                from langfuse import Langfuse  # type: ignore
                self._lf = Langfuse(
                    public_key=LANGFUSE_PUBLIC_KEY,
                    secret_key=LANGFUSE_SECRET_KEY,
                    host=LANGFUSE_HOST or "https://cloud.langfuse.com",
                )
                # Verify connection
                self._lf.auth_check()
            except Exception as exc:  # langfuse unavailable or misconfigured
                self.enabled = False
                print(f"[observability] Langfuse disabled ({exc})", flush=True)

    def start_span(self, span_id: str, name: str, parent_span_id: str | None,
                   metadata: dict[str, Any] | None) -> None:
        if not self.enabled or self._lf is None:
            return
        try:
            # Use start_as_current_observation for proper nesting
            # Langfuse v5 uses observations (spans/generations/events)
            obs = self._lf.start_as_current_observation(
                name=name,
                observation_type="span",
                trace_id=self._trace_id,
                parent_observation_id=parent_span_id,
                input=metadata or {},
                metadata={"span_id": span_id},
            )
            self._spans[span_id] = obs
        except Exception:
            pass

    def finish_span(self, span_id: str, status: str = "ok",
                    error: str | None = None,
                    input_tokens: int = 0, output_tokens: int = 0,
                    total_tokens: int = 0) -> None:
        if not self.enabled:
            return
        obs = self._spans.pop(span_id, None)
        if obs is None:
            return
        try:
            obs.end(
                output={"status": status, "input_tokens": input_tokens,
                        "output_tokens": output_tokens, "total_tokens": total_tokens,
                        "error": error},
                level="ERROR" if status == "error" else "DEFAULT",
                status_message=error,
            )
        except Exception:
            pass

    def flush(self) -> None:
        if not self.enabled or self._lf is None:
            return
        try:
            self._lf.flush()
        except Exception:
            pass


class TraceRecorder:
    """Records spans for one scan and computes the Core 4 Metrics."""

    def __init__(self, trace_id: str | None = None):
        self.enabled = OBSERVABILITY_ENABLED
        self.trace_id = trace_id or str(uuid.uuid4())
        self.spans: list[Span] = []
        self._active: dict[str, Span] = {}
        self._started = time.time()
        self.evaluation_score: float | None = None
        self.evaluation_details: dict[str, Any] = {}

        if self.enabled:
            TRACE_DIR.mkdir(parents=True, exist_ok=True)
        self.langfuse = LangfuseSink(trace_id)

    def start_span(self, name: str, parent_span_id: str | None = None,
                   metadata: dict[str, Any] | None = None) -> str:
        if not self.enabled:
            return ""
        span_id = str(uuid.uuid4())
        span = Span(
            span_id=span_id,
            trace_id=self.trace_id,
            name=name,
            parent_span_id=parent_span_id,
            start_time=time.time(),
            metadata=metadata or {},
        )
        self.spans.append(span)
        self._active[span_id] = span
        self.langfuse.start_span(span_id, name, parent_span_id, metadata)
        return span_id

    def finish_span(self, span_id: str, status: str = "ok",
                    error: str | None = None,
                    input_tokens: int = 0, output_tokens: int = 0,
                    total_tokens: int = 0) -> None:
        if not self.enabled or not span_id:
            return
        span = self._active.pop(span_id, None)
        if span is None:
            return
        span.finish(status=status, error=error)
        span.input_tokens = input_tokens
        span.output_tokens = output_tokens
        span.total_tokens = total_tokens
        self.langfuse.finish_span(span_id, status, error, input_tokens, output_tokens, total_tokens)

    def record_metric(self, name: str, value: Any) -> None:
        if not self.enabled:
            return
        if not hasattr(self, "_metrics"):
            self._metrics: dict[str, Any] = {}
        self._metrics[name] = value

    def set_evaluation(self, score: float, details: dict[str, Any]) -> None:
        self.evaluation_score = score
        self.evaluation_details = details

    def latencies_ms(self) -> list[float]:
        return [s.latency_ms for s in self.spans if s.latency_ms is not None]

    def error_count(self) -> int:
        return sum(1 for s in self.spans if s.status == "error")

    def total_span_count(self) -> int:
        return len(self.spans)

    def total_tokens(self) -> int:
        return sum(s.total_tokens for s in self.spans)

    def p95_latency_ms(self) -> float:
        lats = self.latencies_ms()
        if not lats:
            return 0.0
        return float(statistics.quantiles(lats, n=20)[18]) if len(lats) > 1 else lats[0]

    def error_rate(self) -> float:
        total = self.total_span_count()
        if total == 0:
            return 0.0
        return self.error_count() / total

    def cost_per_request(self) -> float:
        """Placeholder cost model: $0.001 per 1k tokens (adjust per provider)."""
        toks = self.total_tokens()
        return (toks / 1000.0) * 0.001 if toks else 0.0

    def compute_core4(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "p95_latency_ms": round(self.p95_latency_ms(), 2),
            "cost_per_request_usd": round(self.cost_per_request(), 6),
            "error_rate": round(self.error_rate(), 4),
            "evaluation_score": self.evaluation_score,
            "total_spans": self.total_span_count(),
            "error_spans": self.error_count(),
            "total_tokens": self.total_tokens(),
            "scan_wall_time_ms": round((time.time() - self._started) * 1000.0, 2),
        }

    def save(self) -> Path:
        if not self.enabled:
            raise RuntimeError("Observability is disabled")
        out = TRACE_DIR / f"trace_{self.trace_id}.json"
        payload = {
            "trace_id": self.trace_id,
            "spans": [s.to_dict() for s in self.spans],
            "core4": self.compute_core4(),
            "evaluation_details": self.evaluation_details,
        }
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.langfuse.flush()
        return out

    def summary(self) -> str:
        c4 = self.compute_core4()
        return (
            f"[observability] trace={self.trace_id[:8]} "
            f"spans={c4['total_spans']} "
            f"p95_latency={c4['p95_latency_ms']}ms "
            f"error_rate={c4['error_rate']} "
            f"cost_per_req=${c4['cost_per_request_usd']} "
            f"eval_score={c4['evaluation_score']}"
        )
