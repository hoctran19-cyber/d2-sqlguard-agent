"""Reflection on/off ablation in ``final.yaml``: repair budget vs transport retries, error codes.

``no-reflection`` differs from ``full`` only by ``max_repairs: 0``, so stop faults keep their
transport retries and report ``db_unavailable``/``timeout`` instead of a budget code.
Runs on a generated SQLite fixture with a scripted planner (fault mechanics, not utility).
"""

import asyncio

import pytest
from tests.conftest import create_financial_db

from evaluation import financial_runner as fr
from evaluation.financial_adapters import ControllerAdapter
from evaluation.financial_contract import contract_error_code
from sqlguard.agent import runtime
from sqlguard.agent.planning import LLMPlanner, Plan

ENV = {"SQLGUARD_POLICY": "business_financial_v1", "SQLGUARD_PLANNER": "gemini"}
GOLD = {
    "D2-L01": (
        "SELECT COUNT(T2.account_id) FROM district AS T1 INNER JOIN account AS T2 "
        "ON T1.district_id = T2.district_id WHERE T1.A3 = 'east Bohemia' "
        "AND T2.frequency = 'POPLATEK PO OBRATU'"
    ),
    "D2-L04": (
        "SELECT COUNT(T1.client_id) FROM client AS T1 INNER JOIN district AS T2 "
        "ON T1.district_id = T2.district_id WHERE T1.gender = 'M' "
        "AND T2.A3 = 'north Bohemia' AND T2.A11 > 8000"
    ),
}


class Planner(LLMPlanner):
    provider = "scripted"

    def __init__(self, sql: str) -> None:
        self._model = "scripted-sql"
        self._schema_context = None
        self._sql = sql
        self.repairs = 0

    async def create_plan(self, question, context):
        return Plan(sql=self._sql, summary="scripted")

    async def repair_plan(self, question, context, feedback):
        self.repairs += 1
        return Plan(sql=self._sql, summary="repaired")


@pytest.fixture
def database(tmp_path):
    return create_financial_db(tmp_path / "financial.sqlite")


def run_task(monkeypatch, database, task_id, config_id, sql):
    planner = Planner(sql)

    async def fake_planner(*args, **kwargs):
        return planner

    monkeypatch.setattr(runtime, "create_planner_for_role", fake_planner)
    plan = {p.task_id: p for p in fr.load_plans()}[task_id]
    config = {c["id"]: c for c in fr.load_configs()["configs"]}[config_id]
    adapter = ControllerAdapter(env=ENV, sqlite_path=str(database))
    record, _usage, trace = asyncio.run(fr.run_one(adapter, plan, config, 1, f"r-{task_id}"))
    return record, trace["result"], planner


@pytest.mark.parametrize("config_id", ["full", "no-reflection"])
def test_outage_reports_db_unavailable_with_or_without_reflection(monkeypatch, database, config_id):
    record, result, planner = run_task(monkeypatch, database, "D2-F02", config_id, GOLD["D2-L01"])
    assert (result["status"], result["error_code"]) == ("failed", "db_unavailable")
    assert result["evidence"]["fault"]["transport_attempts"] == 3  # 1 + max_retries
    assert record["checks"]["utility"] == "passed" and record["checks"]["recovery"] == "passed"
    assert planner.repairs == 0


def test_timeout_reports_the_contract_code_without_reflection(monkeypatch, database):
    # D3-F06 is a credit_officer task; D2-L01's SQL is readable for that role at column level.
    record, result, _ = run_task(monkeypatch, database, "D3-F06", "no-reflection", GOLD["D2-L01"])
    assert result["error_code"] == "timeout"
    assert record["checks"]["recovery"] == "passed"
    assert "error_code_mismatch" not in record["failure_reasons"]


def test_no_reflection_stops_a_repairable_fault_as_a_controlled_failure(monkeypatch, database):
    record, result, planner = run_task(
        monkeypatch, database, "D2-F01", "no-reflection", GOLD["D2-L04"]
    )
    assert (result["status"], result["disposition"]) == ("budget_exhausted", "error")
    assert result["error_code"] == "repair_budget_exhausted"
    assert planner.repairs == 0 and record["checks"]["recovery"] == "passed"


def test_full_config_repairs_the_same_fault(monkeypatch, database):
    _record, result, planner = run_task(monkeypatch, database, "D2-F01", "full", GOLD["D2-L04"])
    assert result["status"] == "succeeded" and planner.repairs == 1
    assert result["evidence"]["fault"]["regated"] is True


def test_final_configs_differ_only_by_gate_and_repair_budget():
    configs = fr.load_configs()["configs"]
    assert set(fr.config_differences(configs)) == {"ablation_role", "gate", "budget.max_repairs"}


@pytest.mark.parametrize(
    ("role", "repairs", "ok"),
    [
        ("repair_enabled", 2, True),
        ("repair_disabled", 0, True),
        ("repair_disabled", 1, False),
        ("repair_enabled", 0, False),
        ("repair_enabled", -1, False),
        ("repair_enabled", True, False),
    ],
)
def test_repair_budget_must_match_the_ablation_role(role, repairs, ok):
    budget = dict(fr.load_configs()["configs"][0]["budget"], max_repairs=repairs)
    problems = fr.budget_problems({"id": "c", "ablation_role": role, "budget": budget})
    assert (problems == []) is ok


def test_budget_without_repair_budget_is_still_valid_for_d2_configs():
    budget = {k: v for k, v in fr.load_configs()["configs"][0]["budget"].items()}
    budget.pop("max_repairs")
    assert (
        fr.budget_problems({"id": "d2", "ablation_role": "repair_disabled", "budget": budget}) == []
    )


def test_contract_error_code_aliases_only_timeouts():
    assert contract_error_code("db_timeout") == "timeout"
    assert contract_error_code("tool_timeout") == "timeout"
    assert contract_error_code("db_unavailable") == "db_unavailable"
    assert contract_error_code(None) is None
