"""Latency percentiles (p50/p90/p99) and OpenTelemetry spans.

LatencyRecorder keeps local percentiles for the CLI and dashboard.

Spans are emitted when ``opentelemetry-api`` is installed (``pip install
'piisafe[otel]'``) and your app configures a TracerProvider; without one they
cost almost nothing. Set ``PIISAFE_OTEL=off`` to disable them entirely.

Spans never carry detected values: only hooks, entity types, counts, scores,
timings, tool names and session ids. Exceptions raised by your own tools are
recorded by class name only, since their messages may contain real data.

    piisafe.sanitize   one per sanitize / record call (on_prompt, on_tool_call …)
    piisafe.tool       one per wrapped tool call; the tool's own spans nest inside
    piisafe.restore    restore / reidentify
    piisafe.process    one per file run; per-line spans are suppressed
"""

from __future__ import annotations

import os
import random
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from piisafe._version import __version__

_RESERVOIR = 20_000


class LatencyRecorder:
    def __init__(self) -> None:
        self._samples: dict[str, list[float]] = {}
        self._counts: dict[str, int] = {}
        self.last: dict[str, float] = {}  # stage -> ms of the most recent call (for span attributes)

    @contextmanager
    def time(self, stage: str) -> Iterator[None]:
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.add(stage, (time.perf_counter() - t0) * 1000.0)

    def add(self, stage: str, ms: float) -> None:
        self.last[stage] = ms
        n = self._counts.get(stage, 0) + 1
        self._counts[stage] = n
        bucket = self._samples.setdefault(stage, [])
        if len(bucket) < _RESERVOIR:
            bucket.append(ms)
        else:  # reservoir sampling keeps memory bounded on huge files
            j = random.randrange(n)
            if j < _RESERVOIR:
                bucket[j] = ms

    def summary(self) -> dict[str, dict[str, float]]:
        out: dict[str, dict[str, float]] = {}
        for stage, values in self._samples.items():
            v = sorted(values)
            out[stage] = {
                "calls": self._counts[stage],
                "p50_ms": _pct(v, 50),
                "p90_ms": _pct(v, 90),
                "p99_ms": _pct(v, 99),
                "max_ms": round(v[-1], 4) if v else 0.0,
            }
        return out


def _pct(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * p / 100
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return round(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo), 4)


# ============================================================== OpenTelemetry

AttrValue = str | bool | int | float | Sequence[str]

# Inside a file run or a record walk the outer span summarises; inner sanitize
# calls don't each open their own.
_QUIET: ContextVar[bool] = ContextVar("piisafe_otel_quiet", default=False)
_TOOL_SPAN: ContextVar[Any] = ContextVar("piisafe_otel_tool_span", default=None)


def _load_tracer() -> Any:
    if os.environ.get("PIISAFE_OTEL", "").strip().lower() in ("0", "off", "false", "no"):
        return None
    try:
        from opentelemetry import trace
    except ImportError:
        return None
    # A proxy tracer: it starts recording once the app sets a TracerProvider,
    # even if that happens after piisafe is imported.
    return trace.get_tracer("piisafe", __version__)


_TRACER = _load_tracer()


def tracing_enabled() -> bool:
    return _TRACER is not None


def _clean(attrs: Mapping[str, Any]) -> dict[str, AttrValue]:
    out: dict[str, AttrValue] = {}
    for k, v in attrs.items():
        if v is None:
            continue
        if isinstance(v, (str, bool, int, float)):
            out[k] = v
        elif isinstance(v, (list, tuple, set, frozenset)):
            out[k] = [str(x) for x in v]
        else:
            out[k] = str(v)
    return out


@contextmanager
def span(name: str, attrs: Mapping[str, Any] | None = None, *, summarise: bool = False) -> Iterator[Any]:
    """Open a span (or do nothing). ``summarise=True`` suppresses nested piisafe spans."""
    if _TRACER is None or _QUIET.get():
        yield None
        return
    token = _QUIET.set(True) if summarise else None
    try:
        with _TRACER.start_as_current_span(
            name, attributes=_clean(attrs or {}), record_exception=False, set_status_on_exception=False
        ) as sp:
            try:
                yield sp
            except BaseException as exc:
                _fail(sp, exc)
                raise
    finally:
        if token is not None:
            _QUIET.reset(token)


@contextmanager
def tool_span(tool_name: str, session_id: str) -> Iterator[Any]:
    with span("piisafe.tool", {"piisafe.tool.name": tool_name, "piisafe.session_id": session_id}) as sp:
        token = _TOOL_SPAN.set(sp)
        try:
            yield sp
        finally:
            _TOOL_SPAN.reset(token)


def annotate(sp: Any, attrs: Mapping[str, Any]) -> None:
    if sp is not None:
        sp.set_attributes(_clean(attrs))


def annotate_tool(attrs: Mapping[str, Any]) -> None:
    """Add attributes to the enclosing piisafe.tool span, if there is one."""
    annotate(_TOOL_SPAN.get(), attrs)


def _fail(sp: Any, exc: BaseException) -> None:
    from opentelemetry.trace import Status, StatusCode

    from piisafe.exceptions import PIISafeError

    sp.set_attribute("error.type", type(exc).__qualname__)
    if isinstance(exc, PIISafeError):  # our messages name types and hooks, never values
        sp.set_attribute("piisafe.error", str(exc))
    blocked = getattr(exc, "entity_types", None)
    if blocked:
        sp.set_attribute("piisafe.blocked_types", [str(t) for t in blocked])
    sp.set_status(Status(StatusCode.ERROR, type(exc).__qualname__))
