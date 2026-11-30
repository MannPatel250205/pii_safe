"""OpenTelemetry spans: shape, nesting, and never a detected value."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry import trace  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402
from opentelemetry.trace import StatusCode  # noqa: E402

from piisafe import PIISafeGuard, Policy, PolicyBlockError, telemetry  # noqa: E402
from piisafe.io.processor import Processor  # noqa: E402

EMAIL = "raj.mehta@corp.com"
IP = "192.168.1.45"
SECRET = "hunter2!"

_EXPORTER = InMemorySpanExporter()


@pytest.fixture(scope="module", autouse=True)
def _provider():
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(_EXPORTER))
    trace.set_tracer_provider(provider)  # piisafe's proxy tracer picks it up
    yield


@pytest.fixture
def spans():
    _EXPORTER.clear()

    def get(name: str | None = None):
        out = _EXPORTER.get_finished_spans()
        return [s for s in out if name is None or s.name == name]

    yield get
    # whatever a test did, no span may carry a real value
    dump = json.dumps([{"name": s.name, "attrs": dict(s.attributes or {}),
                        "status": s.status.description} for s in _EXPORTER.get_finished_spans()], default=str)
    for value in (EMAIL, IP, SECRET, "raj.mehta"):
        assert value not in dump


@pytest.fixture
def guard():
    pol = Policy.default()
    pol.tools = Policy.from_dict({"tools": {"lookup_user": {"restore": ["EMAIL_ADDRESS"]}}}).tools
    g = PIISafeGuard(pol, session_id="otel", ephemeral=True, ner="off")
    yield g
    g.close()


def test_tracing_is_on_when_the_api_is_installed():
    assert telemetry.tracing_enabled()


def test_sanitize_span_attributes(guard, spans):
    guard.on_prompt(f"{EMAIL} accessed {IP}")
    (s,) = spans("piisafe.sanitize")
    a = s.attributes
    assert a["piisafe.hook"] == "on_prompt" and a["piisafe.session_id"] == "otel"
    assert a["piisafe.findings"] == 2 and list(a["piisafe.entity_types"]) == ["EMAIL_ADDRESS", "IP_ADDRESS"]
    assert a["piisafe.action.pseudonymise"] == 2 and a["piisafe.risk_score"] > 0
    assert a["piisafe.text_length"] == len(f"{EMAIL} accessed {IP}")
    assert {"piisafe.ms.tier1", "piisafe.ms.total"} <= set(a)


def test_record_walk_is_one_span(guard, spans):
    guard.on_tool_call("x", {"email": EMAIL, "src_ip": IP, "note": "hi", "n": 3})
    (s,) = spans()
    assert s.name == "piisafe.sanitize" and s.attributes["piisafe.record"] is True
    assert s.attributes["piisafe.hook"] == "on_tool_call" and s.attributes["piisafe.findings"] == 2


def test_block_marks_the_span_as_error(guard, spans):
    with pytest.raises(PolicyBlockError):
        guard.on_memory("note", f"password={SECRET}")
    (s,) = spans()
    assert s.status.status_code is StatusCode.ERROR
    assert s.attributes["error.type"] == "PolicyBlockError"
    assert "SECRET" in list(s.attributes["piisafe.blocked_types"])


def test_tool_span_nests_everything(guard, spans):
    guard.on_prompt(EMAIL)
    _EXPORTER.clear()
    tracer = trace.get_tracer("app")

    @guard.wrap_tool
    def lookup_user(email: str) -> dict:
        with tracer.start_as_current_span("app.directory_lookup"):
            return {"owner": email}

    assert lookup_user(email="MAIL_001") == {"owner": "MAIL_001"}
    (tool,) = spans("piisafe.tool")
    assert tool.attributes["piisafe.tool.name"] == "lookup_user"
    assert tool.attributes["piisafe.tool.aliases_restored"] == 1
    assert list(tool.attributes["piisafe.tool.restored_types"]) == ["EMAIL_ADDRESS"]
    children = [s for s in spans() if s.parent and s.parent.span_id == tool.context.span_id]
    assert sorted(c.attributes.get("piisafe.hook", c.name) for c in children) == \
        ["app.directory_lookup", "on_tool_call", "on_tool_result"]


def test_tool_errors_are_recorded_by_class_only(guard, spans):
    def lookup_user(email: str) -> None:
        raise LookupError(f"no such user {email}")

    with pytest.raises(LookupError):
        guard.call_tool("lookup_user", lookup_user, {"email": EMAIL})
    (tool,) = spans("piisafe.tool")
    assert tool.status.status_code is StatusCode.ERROR
    assert tool.attributes["error.type"] == "LookupError"
    assert not tool.events  # no recorded exception message


def test_file_run_is_one_span(guard, spans):
    src = io.StringIO("".join(f"user{i}@corp.com from 10.0.0.{i}\n" for i in range(20)))
    Processor(guard).run("text", src, io.StringIO())
    (s,) = spans()
    assert s.name == "piisafe.process"
    assert s.attributes["piisafe.records"] == 20 and s.attributes["piisafe.findings"] == 40


def test_restore_span(guard, spans):
    guard.on_prompt(EMAIL)
    _EXPORTER.clear()
    guard.restore("MAIL_001 and MAIL_001")
    (s,) = spans("piisafe.restore")
    assert s.attributes["piisafe.aliases_restored"] == 2 and s.attributes["piisafe.operation"] == "restore"


def test_env_switch_disables_tracing():
    env = {**os.environ, "PIISAFE_OTEL": "off"}
    out = subprocess.run([sys.executable, "-c", "from piisafe import telemetry; print(telemetry.tracing_enabled())"],
                         env=env, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"
