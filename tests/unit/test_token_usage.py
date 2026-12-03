"""CF-01: token telemetry from the production planners (Ollama, Gemini) into AgentState."""

from __future__ import annotations

import asyncio
import json

import pytest
from tests.unit.test_agent_repair import (
    GOOD_SQL,
    REPAIRABLE_SQL,
    RecordingGate,
    RecordingLiveEventSink,
    controller,
    strict_stack,
)

from sqlguard.agent.models import AgentRequest
from sqlguard.agent.planning import (
    GeminiPlanner,
    OllamaPlanner,
    Plan,
    PlannerBlockedError,
    PlannerError,
)
from sqlguard.lab import model as lab_model
from sqlguard.observability.usage import TokenUsage, add_usage, gemini_usage, ollama_usage

PLAN_JSON = json.dumps({"sql": "SELECT 1", "summary": "one"})


def gemini_body(**extra) -> bytes:
    body = {
        "candidates": [
            {"content": {"parts": [{"text": PLAN_JSON}]}, "finishReason": "STOP"},
        ],
        **extra,
    }
    return json.dumps(body).encode()


# ------------------------------------------------------------------------------------ parsers
def test_gemini_usage_reads_thought_tokens_and_total():
    usage = gemini_usage(
        {
            "promptTokenCount": 100,
            "candidatesTokenCount": 20,
            "thoughtsTokenCount": 30,
            "totalTokenCount": 150,
        }
    )
    assert usage == TokenUsage(100, 20, 30, 150)


def test_gemini_usage_missing_or_garbage_is_unknown_not_zero():
    assert gemini_usage(None) is None
    assert gemini_usage({}) is None
    assert gemini_usage({"cachedContentTokenCount": 5}) is None
    # Bad values count as 0 but the total is rebuilt from the parts that are valid.
    assert gemini_usage({"promptTokenCount": -1, "candidatesTokenCount": 7}) == TokenUsage(
        0, 7, 0, 7
    )


def test_ollama_usage_reads_eval_counters():
    assert ollama_usage({"prompt_eval_count": 40, "eval_count": 12}) == TokenUsage(40, 12, 0, 52)
    # Cached prompt: Ollama drops prompt_eval_count but still reports eval_count.
    assert ollama_usage({"eval_count": 9}) == TokenUsage(0, 9, 0, 9)
    assert ollama_usage({"message": {}}) is None
    assert ollama_usage("nope") is None


def test_add_usage_keeps_none_until_something_is_reported():
    assert add_usage(None, None) is None
    one = TokenUsage(1, 2, 3, 6)
    assert add_usage(None, one) == one
    assert add_usage(one, None) == one
    assert add_usage(one, one) == TokenUsage(2, 4, 6, 12)


def test_lab_model_reexports_the_shared_token_usage():
    assert lab_model.TokenUsage is TokenUsage


# ----------------------------------------------------------------------------- planner parse
def test_ollama_planner_attaches_usage_to_plan():
    planner = OllamaPlanner()
    body = json.dumps(
        {"message": {"content": PLAN_JSON}, "prompt_eval_count": 50, "eval_count": 8}
    ).encode()
    plan = planner._parse(body)
    assert plan == Plan(sql="SELECT 1", summary="one")  # usage is not part of equality
    assert plan.usage == TokenUsage(50, 8, 0, 58)


def test_ollama_planner_without_counters_reports_unknown():
    plan = OllamaPlanner()._parse(json.dumps({"message": {"content": PLAN_JSON}}).encode())
    assert plan.usage is None


def test_gemini_planner_attaches_usage_to_plan():
    planner = GeminiPlanner(api_key="k")
    metadata = {"promptTokenCount": 900, "candidatesTokenCount": 25, "thoughtsTokenCount": 75}
    plan = planner._parse(gemini_body(usageMetadata=metadata))
    assert plan.sql == "SELECT 1"
    assert plan.usage == TokenUsage(900, 25, 75, 1000)


def test_gemini_blocked_response_still_carries_billed_tokens():
    body = json.dumps(
        {
            "candidates": [{"finishReason": "SAFETY"}],
            "usageMetadata": {"promptTokenCount": 300, "totalTokenCount": 300},
        }
    ).encode()
    with pytest.raises(PlannerBlockedError) as raised:
        GeminiPlanner(api_key="k")._parse(body)
    assert raised.value.usage == TokenUsage(300, 0, 0, 300)


def test_gemini_malformed_plan_still_carries_billed_tokens():
    body = json.dumps(
        {
            "candidates": [{"content": {"parts": [{"text": "not json"}]}}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 3},
        }
    ).encode()
    with pytest.raises(PlannerError) as raised:
        GeminiPlanner(api_key="k")._parse(body)
    assert raised.value.usage == TokenUsage(10, 3, 0, 13)


def test_unparseable_body_has_no_usage():
    with pytest.raises(PlannerError) as raised:
        GeminiPlanner(api_key="k")._parse(b"{{")
    assert raised.value.usage is None


# ------------------------------------------------------------------------- controller totals
class UsagePlanner:
    """Create then repair, each call reporting tokens (``None`` = provider reported nothing)."""

    def __init__(self, create_usage, repair_usage):
        self.create_usage = create_usage
        self.repair_usage = repair_usage

    async def create_plan(self, question, context):
        return Plan(sql=REPAIRABLE_SQL, summary="first", usage=self.create_usage)

    async def repair_plan(self, question, context, feedback):
        return Plan(sql=GOOD_SQL, summary="repair", usage=self.repair_usage)


class FailingPlanner:
    async def create_plan(self, question, context):
        error = PlannerBlockedError("blocked")
        error.usage = TokenUsage(input_tokens=70, total_tokens=70)
        raise error


def _run(planner, events=None):
    gate, tool, _ = strict_stack()
    ctrl = controller(planner, RecordingGate(gate), tool, events=events)
    return asyncio.run(ctrl.run(AgentRequest("question"))).state


def test_controller_sums_tokens_over_create_and_repair_and_traces_each_call():
    events = RecordingLiveEventSink()
    state = _run(UsagePlanner(TokenUsage(100, 10, 5, 115), TokenUsage(120, 12, 0, 132)), events)
    assert state.llm_call_count == 2
    assert state.usage_reported_calls == 2
    assert state.token_usage == TokenUsage(220, 22, 5, 247)
    completed = [
        e for e in events.events if e.event_type == "llm_call_completed" and e.status == "completed"
    ]
    assert [e.data["token_usage"]["total_tokens"] for e in completed] == [115, 132]


def test_controller_marks_partial_coverage_when_a_call_reports_nothing():
    state = _run(UsagePlanner(TokenUsage(100, 10, 0, 110), None))
    assert state.llm_call_count == 2
    assert state.usage_reported_calls == 1  # < llm_call_count: total is only a lower bound.
    assert state.token_usage == TokenUsage(100, 10, 0, 110)


def test_controller_without_reported_usage_stays_unknown():
    state = _run(UsagePlanner(None, None))
    assert state.token_usage is None and state.usage_reported_calls == 0


def test_controller_counts_tokens_of_a_failed_planner_call():
    events = RecordingLiveEventSink()
    state = _run(FailingPlanner(), events)
    assert state.failure_reason == "planner_blocked"
    assert state.token_usage == TokenUsage(input_tokens=70, total_tokens=70)
    failed = [e for e in events.events if e.event_type == "llm_call_completed"]
    assert failed[0].data["token_usage"]["input_tokens"] == 70


def test_controller_ignores_non_token_usage_objects():
    state = _run(UsagePlanner({"input_tokens": 5}, None))
    assert state.token_usage is None and state.usage_reported_calls == 0
