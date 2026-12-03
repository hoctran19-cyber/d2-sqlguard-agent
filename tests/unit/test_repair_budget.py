"""Reflection budget (``ExecutionBudget.max_repairs``) is separate from transport retries.

``max_repairs=0`` turns reflection off: a repairable gate/database error stops the run as
``BUDGET_EXHAUSTED`` / ``repair_budget_exhausted`` without asking the planner, while retryable
transport errors are still retried up to ``max_retries``. ``None`` keeps the legacy behavior.
"""

import asyncio

import pytest

from sqlguard.agent.controller import AgentController, RunScope
from sqlguard.agent.models import AgentRequest, ExecutionBudget, RunStatus
from sqlguard.agent.planning import Plan
from sqlguard.agent.runtime import build_query_runtime_factory
from sqlguard.mcp.tools import InProcessToolRegistry
from sqlguard.memory.store import InMemoryMemory
from sqlguard.observability.events import InMemoryEventSink
from sqlguard.security.gate import ReadOnlySQLGate
from sqlguard.security.policy import load_policy
from sqlguard.security.service import ExecutorError

POLICY = load_policy("business_financial_v1")
GOOD = "SELECT account_id FROM account"
BAD = "SELECT account_id_not_a_column FROM account"  # column_unknown: repairable


class ScriptedPlanner:
    """First proposal ``first``; every repair proposes the next of ``repairs`` (last repeats)."""

    def __init__(self, first: str, *repairs: str) -> None:
        self.first, self.repairs, self.repair_calls = first, list(repairs) or [first], 0

    async def create_plan(self, question, context):
        return Plan(sql=self.first, summary="first")

    async def repair_plan(self, question, context, feedback):
        sql = self.repairs[min(self.repair_calls, len(self.repairs) - 1)]
        self.repair_calls += 1
        return Plan(sql=sql, summary="repair")


class DownExecutor:
    """Executor that is always unavailable (retryable), counting attempts."""

    def __init__(self) -> None:
        self.attempts = 0

    async def execute(self, sql, *, role, timeout_seconds, max_rows):
        self.attempts += 1
        raise ExecutorError("db_unavailable", retryable=True)


@pytest.fixture
def env(financial_db):
    return {"SQLGUARD_QUERY_SOURCE": "sqlite", "SQLGUARD_SQLITE_PATH": str(financial_db)}


def run(env, planner, *, executor=None, **budget):
    factory = build_query_runtime_factory("operator", env, policy=POLICY, executor=executor)

    def scope(run_id):
        runtime = factory.for_run(run_id)
        return RunScope(runtime.gate, InProcessToolRegistry([runtime.tool]))

    controller = AgentController(
        planner=planner,
        tools=InProcessToolRegistry([]),
        security_gate=ReadOnlySQLGate(),
        memory=InMemoryMemory(),
        events=InMemoryEventSink(),
        budget=ExecutionBudget(**{"max_sql_attempts": 3, "max_retries": 2, **budget}),
        run_scope_factory=scope,
    )
    return asyncio.run(controller.run(AgentRequest("q"))).state


def test_reflection_on_repairs_a_repairable_denial(env):
    planner = ScriptedPlanner(BAD, GOOD)
    state = run(env, planner, max_repairs=2)
    assert state.status is RunStatus.SUCCEEDED
    assert state.repair_count == 1 and planner.repair_calls == 1


def test_reflection_off_stops_without_asking_the_planner(env):
    planner = ScriptedPlanner(BAD, GOOD)
    state = run(env, planner, max_repairs=0)
    assert state.status is RunStatus.BUDGET_EXHAUSTED
    assert state.failure_reason == "repair_budget_exhausted"
    assert planner.repair_calls == 0 and state.llm_call_count == 1


def test_repair_budget_bounds_the_loop_before_sql_attempts(env):
    planner = ScriptedPlanner(BAD, BAD)
    state = run(env, planner, max_repairs=1, max_sql_attempts=5)
    assert state.failure_reason == "repair_budget_exhausted"
    assert planner.repair_calls == 1 and state.sql_attempt_count == 2


def test_unset_repair_budget_keeps_the_legacy_bound(env):
    planner = ScriptedPlanner(BAD, BAD)
    state = run(env, planner, max_repairs=None)
    assert state.failure_reason == "sql_attempt_budget_exhausted"
    assert planner.repair_calls == 2


def test_reflection_off_still_retries_transport_errors(env):
    executor = DownExecutor()
    state = run(env, ScriptedPlanner(GOOD), executor=executor, max_repairs=0)
    assert state.status is RunStatus.FAILED and state.failure_reason == "db_unavailable"
    assert executor.attempts == 3 and state.retry_count == 2 and state.repair_count == 0


def test_negative_repair_budget_is_rejected():
    with pytest.raises(ValueError):
        ExecutionBudget(max_repairs=-1)
