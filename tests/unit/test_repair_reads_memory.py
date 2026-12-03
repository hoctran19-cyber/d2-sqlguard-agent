"""CF-08: before every repair the controller writes the error to short-term memory and re-reads it.

The planner's ``repair_plan`` gets the run's own history (gate violations, DB errors, earlier
repairs) as context notes, instead of the empty context read when the run started. Only error
codes are stored: no SQL, no question and no database values.
"""

import asyncio

from sqlguard.agent.controller import AgentController, RunScope
from sqlguard.agent.models import AgentRequest, ExecutionBudget, RunStatus
from sqlguard.agent.planning import Plan
from sqlguard.agent.runtime import build_query_runtime_factory
from sqlguard.mcp.tools import InProcessToolRegistry
from sqlguard.memory.store import InMemoryMemory
from sqlguard.observability.events import InMemoryEventSink
from sqlguard.security.gate import ReadOnlySQLGate
from sqlguard.security.policy import load_policy

POLICY = load_policy("business_financial_v1")
GOOD = "SELECT account_id FROM account"
BAD = "SELECT account_id_not_a_column FROM account"  # gate: column_unknown (repairable)


class RecordingPlanner:
    def __init__(self, *sqls: str) -> None:
        self.sqls, self.create_context, self.repair_contexts = list(sqls), None, []

    async def create_plan(self, question, context):
        self.create_context = context
        return Plan(sql=self.sqls.pop(0), summary="first")

    async def repair_plan(self, question, context, feedback):
        self.repair_contexts.append(context)
        return Plan(sql=self.sqls.pop(0), summary="repair")


def run(financial_db, planner, memory=None, **budget):
    env = {"SQLGUARD_QUERY_SOURCE": "sqlite", "SQLGUARD_SQLITE_PATH": str(financial_db)}
    factory = build_query_runtime_factory("operator", env, policy=POLICY)

    def scope(run_id):
        runtime = factory.for_run(run_id)
        return RunScope(runtime.gate, InProcessToolRegistry([runtime.tool]))

    events = InMemoryEventSink()
    controller = AgentController(
        planner=planner,
        tools=InProcessToolRegistry([]),
        security_gate=ReadOnlySQLGate(),
        memory=memory or InMemoryMemory(),
        events=events,
        budget=ExecutionBudget(
            **{"max_sql_attempts": 3, "max_retries": 2, "max_repairs": 2, **budget}
        ),
        run_scope_factory=scope,
    )
    return asyncio.run(controller.run(AgentRequest("q", run_id="r1"))).state, events


def test_repair_sees_the_gate_violation_of_this_run(financial_db):
    planner = RecordingPlanner(BAD, GOOD)
    state, _ = run(financial_db, planner)
    assert state.status is RunStatus.SUCCEEDED
    assert planner.create_context == ()  # Nothing written yet when the run starts.
    assert planner.repair_contexts == [("security_rejection:column_unknown",)]


def test_second_repair_sees_both_earlier_repairs(financial_db):
    planner = RecordingPlanner(BAD, BAD, GOOD)
    state, _ = run(financial_db, planner)
    assert state.status is RunStatus.SUCCEEDED and state.repair_count == 2
    assert planner.repair_contexts[1] == (
        "security_rejection:column_unknown",
        "security_rejection:column_unknown",
    )


def test_memory_holds_only_codes_never_sql_or_question(financial_db):
    memory = InMemoryMemory()
    run(financial_db, RecordingPlanner(BAD, GOOD), memory=memory)
    stored = " ".join(memory.get("r1"))
    assert "SELECT" not in stored and "account_id_not_a_column" not in stored


def test_repair_retrieval_is_traced(financial_db):
    _, events = run(financial_db, RecordingPlanner(BAD, GOOD))
    retrievals = [e for e in events.events if e.event_type == "context_retrieval_completed"]
    assert len(retrievals) == 2  # Run start + one repair.


def test_reflection_off_writes_no_repair_entry(financial_db):
    memory = InMemoryMemory()
    planner = RecordingPlanner(BAD, GOOD)
    state, _ = run(financial_db, planner, memory=memory, max_repairs=0)
    assert state.failure_reason == "repair_budget_exhausted"
    assert planner.repair_contexts == []
    assert not any(v.startswith("security_rejection") for v in memory.get("r1"))
