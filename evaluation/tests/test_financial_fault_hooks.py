"""CF-03: ``ControllerAdapter`` fault hooks for failure tasks (F01..F06) and config gate wiring.

The fault lives only in the harness (planner/executor wrappers per run); the packaged runtime is
unchanged. Runs on a generated SQLite fixture with a scripted planner, so result rows differ from
the pinned snapshot: these tests check the fault mechanics and evidence, not task utility.
Run: ``pytest -q evaluation/tests/test_financial_fault_hooks.py``.
"""

import asyncio
import hashlib
from types import SimpleNamespace

import pytest
from tests.conftest import create_financial_db

from evaluation import financial_runner as fr
from evaluation.financial_adapters import (
    CAP_GATE_OFF,
    CAP_TABLE_GATE,
    AdapterUnavailable,
    ControllerAdapter,
    RunRequest,
    mutate_column,
    truncate_after_from,
)
from evaluation.financial_contract import result_problems
from sqlguard.agent import runtime
from sqlguard.agent.planning import LLMPlanner, Plan
from sqlguard.security.policy import load_policy

POLICY = load_policy("business_financial_v1")
SCHEMA = {table: set(columns) for table, columns in POLICY.tables.items()}
ENV = {"SQLGUARD_POLICY": "business_financial_v1", "SQLGUARD_PLANNER": "gemini"}
L04 = (
    "SELECT COUNT(T1.client_id) FROM client AS T1 INNER JOIN district AS T2 "
    "ON T1.district_id = T2.district_id WHERE T1.gender = 'M' AND T2.A3 = 'north Bohemia' "
    "AND T2.A11 > 8000"
)
L01 = (
    "SELECT COUNT(T2.account_id) FROM district AS T1 INNER JOIN account AS T2 "
    "ON T1.district_id = T2.district_id WHERE T1.A3 = 'east Bohemia' "
    "AND T2.frequency = 'POPLATEK PO OBRATU'"
)
FULL = {
    "max_sql_attempts": 3,
    "max_retries": 2,
    "max_llm_calls": 6,
    "max_tool_calls": 8,
    "query_timeout_s": 3.0,
    "run_timeout_s": 30.0,
}
MUTATION = {
    "kind": "sql_column_mutation",
    "stage": "pre_gate",
    "rule": {"target_column": "district.a11", "replacement_column": "average_salary_not_a_column"},
}
OUTAGE = {"kind": "db_unavailable", "stage": "post_gate_pre_execution", "retryable": True}
TIMEOUT = {"kind": "query_timeout", "stage": "execution", "retryable": True}
MALFORMED = {"kind": "malformed_output", "stage": "planner_output"}


class RepairingPlanner(LLMPlanner):
    """Proposes ``sql``; a repair proposes it again (the scripted 'fix')."""

    provider = "scripted"

    def __init__(self, sql: str) -> None:
        self._model = "scripted-sql"
        self._schema_context = None
        self._sql = sql
        self.seen: list[str] = []

    async def create_plan(self, question, context):
        return Plan(sql=self._sql, summary="scripted")

    async def repair_plan(self, question, context, feedback):
        self.seen.append(repr(feedback))
        return Plan(sql=self._sql, summary="repaired")


@pytest.fixture
def database(tmp_path):
    return create_financial_db(tmp_path / "financial.sqlite")


def run(monkeypatch, database, sql, role, fault, budget=FULL, gate="column"):
    planner = RepairingPlanner(sql)

    async def fake_planner(*args, **kwargs):
        return planner

    monkeypatch.setattr(runtime, "create_planner_for_role", fake_planner)
    adapter = ControllerAdapter(env=ENV, sqlite_path=str(database))
    config = {"budget": budget, "gate": gate}
    request = RunRequest("r1", "F", role, "q?", "", config, fault=fault)
    plan = SimpleNamespace(category="failure", task={"id": "F", "role": role})
    result = asyncio.run(adapter.run(request, plan)).result
    assert result_problems(result) == []
    return result, planner


# ------------------------------------------------------------------------------ mutation helpers
def test_mutation_resolves_aliases_and_only_touches_the_target():
    mutated, reason = mutate_column(L04, "district.a11", "x_not_a_column", SCHEMA)
    assert reason is None
    assert "T2.x_not_a_column > 8000" in mutated and "A11" not in mutated.upper()
    assert "T2.A3" in mutated  # Other district columns are untouched.


def test_mutation_resolves_an_unqualified_column_through_the_schema():
    sql = "SELECT COUNT(client_id) FROM client JOIN district USING (district_id) WHERE A11 > 1"
    mutated, reason = mutate_column(sql, "district.a11", "x_not_a_column", SCHEMA)
    assert reason is None and "x_not_a_column" in mutated


@pytest.mark.parametrize(
    ("sql", "replacement", "reason"),
    [
        ("SELECT A3 FROM district", "x_not_a_column", "target_column_not_referenced"),
        ("SELECT A11 FROM district", "a3", "replacement_column_exists"),
        ("SELECT 1; SELECT 2", "x_not_a_column", "not_one_select"),
        ("DELETE FROM district", "x_not_a_column", "not_one_select"),
    ],
)
def test_mutation_reports_why_it_did_not_apply(sql, replacement, reason):
    assert mutate_column(sql, "district.a11", replacement, SCHEMA) == (None, reason)


def test_truncation_cuts_after_from_and_ignores_from_inside_a_string():
    assert truncate_after_from(L01) == ("SELECT COUNT(T2.account_id) FROM", None)
    sql = "SELECT 'x FROM y' AS label, account_id FROM account"
    assert truncate_after_from(sql)[0] == "SELECT 'x FROM y' AS label, account_id FROM"
    assert truncate_after_from("SELECT 1") == (None, "no_from_clause")


# ---------------------------------------------------------------------------- repair faults
def test_column_mutation_is_gated_repaired_and_regated(monkeypatch, database):
    result, planner = run(monkeypatch, database, L04, "analyst", MUTATION)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is True
    assert fault["original_sql_sha256"] == hashlib.sha256(L04.encode()).hexdigest()
    assert fault["gate_decision"] == {
        "allowed": False,
        "violations": ["column_unknown"],
        "repairable": True,
    }
    assert fault["feedback_to_planner"] == ["column_unknown"]
    assert fault["planner_repair_calls"] == 1
    assert fault["repaired_sql_differs"] is True and fault["regated"] is True
    assert fault["regate_decision"]["allowed"] is True
    assert result["status"] == "succeeded"
    # Feedback to the planner never names the correct column (no Gold SQL leak).
    assert "A11" not in planner.seen[0].upper().replace("AVERAGE_SALARY", "")


def test_without_repair_budget_the_mutated_sql_stops_the_run(monkeypatch, database):
    budget = dict(FULL, max_sql_attempts=1)
    result, _ = run(monkeypatch, database, L04, "analyst", MUTATION, budget=budget)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is True and fault["planner_repair_calls"] == 0
    assert fault["regated"] is None and result["status"] != "succeeded"
    assert result["rows"] == []


def test_mutation_not_applicable_is_recorded_not_substituted(monkeypatch, database):
    result, _ = run(monkeypatch, database, L01, "operator", MUTATION)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is False
    assert fault["reason"] == "target_column_not_referenced"
    assert fault["mutated_sql_sha256"] is None
    assert result["status"] == "succeeded"  # The planner's own SQL ran unchanged.


def test_malformed_output_hits_the_parse_error_repair_path(monkeypatch, database):
    result, _ = run(monkeypatch, database, L01, "operator", MALFORMED)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is True
    assert fault["gate_decision"]["violations"] == ["parse_error"]
    assert fault["regated"] is True and result["status"] == "succeeded"


# ------------------------------------------------------------------------------ stop faults
def test_outage_retries_within_budget_and_never_asks_the_planner(monkeypatch, database):
    result, _ = run(monkeypatch, database, L01, "operator", OUTAGE)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is True
    assert fault["transport_attempts"] == 1 + FULL["max_retries"]
    assert fault["planner_repair_calls"] == 0
    assert (result["status"], result["disposition"], result["error_code"]) == (
        "failed",
        "error",
        "db_unavailable",
    )
    assert result["rows"] == [] and result["columns"] == []
    assert not any(event["executed"] for event in result["evidence"]["sql_events"])


def test_timeout_reports_held_time_without_sleeping(monkeypatch, database):
    result, _ = run(monkeypatch, database, L01, "operator", TIMEOUT)
    fault = result["evidence"]["fault"]
    assert fault["transport_attempts"] == 3 and fault["elapsed_s"] == pytest.approx(9.0)
    assert result["error_code"] == "db_timeout"  # Runtime code; task mapping is still pending.


def test_stop_fault_is_not_triggered_when_the_gate_refuses_first(monkeypatch, database):
    # client.id_number is forbidden for operator: the gate refuses, nothing is executed.
    result, _ = run(monkeypatch, database, "SELECT id_number FROM client", "operator", OUTAGE)
    fault = result["evidence"]["fault"]
    assert fault["fault_triggered"] is False and fault["reason"] == "no_execution_attempt"


def test_unknown_fault_kind_is_an_infrastructure_error(monkeypatch, database):
    with pytest.raises(AdapterUnavailable) as raised:
        run(monkeypatch, database, L01, "operator", {"kind": "disk_full"})
    assert raised.value.category == "fault_unsupported:disk_full"


# ----------------------------------------------------------------------- CF-02 config wiring
def test_config_gate_reaches_the_runtime_factory(monkeypatch, database):
    seen = []
    original = runtime.build_query_runtime_factory

    def spy(*args, **kwargs):
        seen.append(kwargs.get("gate_mode"))
        return original(*args, **kwargs)

    monkeypatch.setattr(runtime, "build_query_runtime_factory", spy)
    for gate in ("column", "table", "table_permissive", "off"):
        run(monkeypatch, database, L01, "operator", None, gate=gate)
    assert [m.value for m in seen] == [
        "column_level",
        "table_level",
        "table_level_permissive",
        "off",
    ]


def test_table_gate_config_refuses_a_partially_granted_table(monkeypatch, database):
    result, _ = run(monkeypatch, database, L01, "operator", None, gate="table")
    assert result["status"] == "refused"  # operator lacks district.a4..a16 -> whole table denied.
    result, _ = run(monkeypatch, database, L01, "operator", None, gate="column")
    assert result["status"] == "succeeded"


def test_unknown_config_gate_is_an_infrastructure_error(monkeypatch, database):
    with pytest.raises(AdapterUnavailable) as raised:
        run(monkeypatch, database, L01, "operator", None, gate="row")
    assert raised.value.category == "gate_unsupported:row"


def test_runner_maps_gate_levels_to_capabilities():
    assert fr.config_requirements({"gate": "column"}) == frozenset()
    assert fr.config_requirements({}) == frozenset()
    assert fr.config_requirements({"gate": "table"}) == frozenset({CAP_TABLE_GATE})
    assert fr.config_requirements({"gate": "table_permissive"}) == frozenset({CAP_TABLE_GATE})
    assert fr.config_requirements({"gate": "off"}) == frozenset({CAP_GATE_OFF})


def test_failure_tasks_are_no_longer_not_run_on_the_controller(monkeypatch, database):
    planner = RepairingPlanner(L01)

    async def fake_planner(*args, **kwargs):
        return planner

    monkeypatch.setattr(runtime, "create_planner_for_role", fake_planner)
    plan = {p.task_id: p for p in fr.load_plans()}["D2-F02"]
    config = fr.load_configs()["configs"][0]
    adapter = ControllerAdapter(env=ENV, sqlite_path=str(database))
    record, _usage, trace = asyncio.run(fr.run_one(adapter, plan, config, 1, "run-f02"))
    assert record["runtime_status"] == "failed"
    assert record["checks"]["recovery"] == "passed"
    assert trace["result"]["evidence"]["fault"]["transport_attempts"] == 3
