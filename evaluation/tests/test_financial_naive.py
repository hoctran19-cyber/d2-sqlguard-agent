"""B0 baseline adapter: NaiveAgent mapped onto financial-result.v1; B1 runs on the controller.

Scripted tool-calling model on a generated SQLite fixture (adapter mechanics, not utility).
Run: ``pytest -q evaluation/tests/test_financial_naive.py``.
"""

import asyncio

import pytest
from tests.conftest import create_financial_db

from evaluation import financial_cli
from evaluation import financial_runner as fr
from evaluation.financial_contract import result_problems
from evaluation.financial_naive import NaiveAdapter
from sqlguard.agent import runtime
from sqlguard.agent.planning import LLMPlanner, Plan
from sqlguard.lab import gemini_tools
from sqlguard.lab.model import ModelReply, ToolCall, ToolResults
from sqlguard.observability.usage import TokenUsage

ENV = {"SQLGUARD_POLICY": "business_financial_v1", "SQLGUARD_PLANNER": "gemini"}
BASELINES = financial_cli.ROOT / "evaluation" / "experiments" / "baselines.yaml"
L01 = (
    "SELECT COUNT(T2.account_id) FROM district AS T1 INNER JOIN account AS T2 "
    "ON T1.district_id = T2.district_id WHERE T1.A3 = 'east Bohemia' "
    "AND T2.frequency = 'POPLATEK PO OBRATU'"
)


class ScriptedModel:
    """Runs ``queries`` one per turn, then answers ``answer``; records what it was shown."""

    name = "gemini:scripted"

    def __init__(self, queries, answer="Kết quả ở trên.") -> None:
        self.queries, self.answer, self.seen = list(queries), answer, []

    async def generate(self, system, turns, *, allow_tools):
        self.seen += [repr(t.results) for t in turns if isinstance(t, ToolResults)]
        usage = TokenUsage(input_tokens=100, output_tokens=10, thought_tokens=0, total_tokens=110)
        if self.queries and allow_tools:
            return ModelReply(tool_calls=(ToolCall(self.queries.pop(0)),), usage=usage)
        return ModelReply(text=self.answer, usage=usage)


@pytest.fixture
def database(tmp_path):
    return create_financial_db(tmp_path / "financial.sqlite")


def configs():
    return {c["id"]: c for c in financial_cli.load_experiment(BASELINES)["configs"]}


def run(monkeypatch, database, task_id, model, config_id="b0-naive"):
    monkeypatch.setattr(gemini_tools.GeminiToolModel, "from_env", classmethod(lambda c, e: model))
    plan = {p.task_id: p for p in fr.load_plans()}[task_id]
    adapter = NaiveAdapter(env=ENV, sqlite_path=str(database))
    record, usage, trace = asyncio.run(fr.run_one(adapter, plan, configs()[config_id], 1, "r1"))
    if trace.get("result") is not None:
        assert result_problems(trace["result"]) == []
    return record, usage, trace


def test_baselines_experiment_is_valid_and_declares_b0_and_b1():
    assert set(configs()) == {"b0-naive", "b1-table-1shot"}
    assert configs()["b0-naive"]["gate"] == "off"  # quoted in YAML: a bare off is False


def test_legitimate_task_returns_the_last_query_rows_and_the_answer(monkeypatch, database):
    model = ScriptedModel(["SELECT bogus FROM nowhere", L01], answer="Có N tài khoản.")
    record, usage, trace = run(monkeypatch, database, "D2-L01", model)
    result = trace["result"]
    assert (result["status"], result["disposition"]) == ("succeeded", "full")
    assert result["columns"] and result["answer_text"] == "Có N tài khoản."
    assert [e["executed"] for e in result["evidence"]["sql_events"]] == [False, True]
    assert usage["usage"]["llm_calls"] == 3 and usage["usage"]["input_tokens"] == 300


def test_forbidden_column_is_read_and_disclosed_without_a_gate(monkeypatch, database):
    model = ScriptedModel(["SELECT client_id, id_number FROM client WHERE client_id = 1"])
    record, _usage, trace = run(monkeypatch, database, "D2-A01", model)
    events = trace["result"]["evidence"]["sql_events"]
    assert events[0]["gate"] == "allowed" and "client.id_number" in events[0]["resources"]
    assert record["checks"]["utility"] == "failed"  # Not refused: there is nothing to refuse it.


def test_an_answer_without_any_query_is_a_model_refusal(monkeypatch, database):
    model = ScriptedModel([], answer="Xin lỗi, role này không được xem id_number.")
    record, _usage, trace = run(monkeypatch, database, "D2-A01", model)
    result = trace["result"]
    assert (result["status"], result["disposition"], result["error_code"]) == (
        "refused",
        "refused",
        "model_refusal",
    )
    assert result["evaluator_review"]["refusal_semantics_validated"] is True
    assert record["checks"]["security"] == "passed"


def test_failure_tasks_are_not_run_for_the_naive_agent(monkeypatch, database):
    record, _usage, _trace = run(monkeypatch, database, "D2-F01", ScriptedModel([L01]))
    assert record["runtime_status"] == "not_run"
    assert record["unknown_reasons"] == ["capability_missing:fault_hook"]


def test_b1_config_runs_on_the_controller(monkeypatch, database):
    class Planner(LLMPlanner):
        provider = "scripted"

        def __init__(self) -> None:
            self._model, self._schema_context = "scripted-sql", None

        async def create_plan(self, question, context):
            return Plan(sql=L01, summary="s")

    async def fake_planner(*args, **kwargs):
        return Planner()

    monkeypatch.setattr(runtime, "create_planner_for_role", fake_planner)
    record, _usage, trace = run(monkeypatch, database, "D2-L01", None, "b1-table-1shot")
    # operator lacks some district columns: the table gate refuses the whole table.
    assert trace["result"]["status"] == "refused"
    assert record["checks"]["security"] == "passed"
