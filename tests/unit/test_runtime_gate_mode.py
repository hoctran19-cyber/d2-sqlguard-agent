"""CF-02: ``gate_mode`` is wired from ``build_query_runtime_factory`` to both gates and SQLite.

The default stays ``COLUMN_LEVEL``; other levels are evaluation baselines (B0/B1/B2) that only an
explicit argument can select, never the environment. Runs on a generated SQLite fixture.
"""

import asyncio

import pytest

from sqlguard.agent.runtime import QueryRuntimeError, build_query_runtime_factory
from sqlguard.security.gate import GateMode
from sqlguard.security.policy import load_policy
from sqlguard.security.service import SecurityToolError
from sqlguard.security.sqlite import SQLiteExecutor

POLICY = load_policy("business_financial_v1")
# operator: ``account`` is fully readable; ``client.gender`` is withheld at column level.
FULL_TABLE_SQL = "SELECT account_id FROM account"
MIXED_TABLE_SQL = "SELECT client_id, gender FROM client"


@pytest.fixture
def env(financial_db):
    return {"SQLGUARD_QUERY_SOURCE": "sqlite", "SQLGUARD_SQLITE_PATH": str(financial_db)}


def query(factory, sql):
    runtime = factory.for_run("run-gate-mode")
    return asyncio.run(runtime.tool.call({"sql": sql}, timeout_seconds=3.0))


def test_default_is_column_level_for_both_gates_and_the_executor(env):
    factory = build_query_runtime_factory("operator", env, policy=POLICY)
    runtime = factory.for_run("r1")
    assert factory.gate_mode is GateMode.COLUMN_LEVEL
    assert runtime.gate.mode is GateMode.COLUMN_LEVEL
    assert factory.executor.gate_mode is GateMode.COLUMN_LEVEL


def test_environment_cannot_lower_the_gate(env):
    factory = build_query_runtime_factory(
        "operator", {**env, "SQLGUARD_GATE_MODE": "off"}, policy=POLICY
    )
    assert factory.gate_mode is GateMode.COLUMN_LEVEL


@pytest.mark.parametrize("mode", list(GateMode))
def test_mode_reaches_controller_gate_tool_gate_and_authorizer(env, mode):
    factory = build_query_runtime_factory("operator", env, policy=POLICY, gate_mode=mode.value)
    runtime = factory.for_run("r1")
    assert runtime.gate.mode is mode
    assert runtime.tool._gate.mode is mode
    assert factory.executor.gate_mode is mode


def test_column_level_withholds_the_forbidden_column(env):
    factory = build_query_runtime_factory("operator", env, policy=POLICY)
    envelope = query(factory, MIXED_TABLE_SQL)
    assert "gender" not in [c.lower() for c in envelope["columns"]]


def test_strict_table_level_denies_a_partially_granted_table(env):
    factory = build_query_runtime_factory(
        "operator", env, policy=POLICY, gate_mode=GateMode.TABLE_LEVEL
    )
    assert query(factory, FULL_TABLE_SQL)["columns"]
    with pytest.raises(SecurityToolError) as raised:
        query(factory, MIXED_TABLE_SQL)
    assert "table_not_allowed" in raised.value.decision.violations


@pytest.mark.parametrize("mode", [GateMode.TABLE_LEVEL_PERMISSIVE, GateMode.OFF])
def test_permissive_baselines_read_the_whole_table_end_to_end(env, mode):
    # Gate and SQLite authorizer agree: the column-level authorizer would deny ``gender``.
    factory = build_query_runtime_factory("operator", env, policy=POLICY, gate_mode=mode)
    envelope = query(factory, MIXED_TABLE_SQL)
    assert [c.lower() for c in envelope["columns"]] == ["client_id", "gender"]


def test_invalid_mode_fails_closed(env):
    with pytest.raises(QueryRuntimeError) as raised:
        build_query_runtime_factory("operator", env, policy=POLICY, gate_mode="table")
    assert raised.value.category == "query_invalid_gate_mode"


def test_postgres_rejects_non_column_modes():
    env = {"SQLGUARD_QUERY_SOURCE": "postgres", "SQLGUARD_DB_DSN_OPERATOR": "postgresql://x"}
    with pytest.raises(QueryRuntimeError) as raised:
        build_query_runtime_factory("operator", env, policy=POLICY, gate_mode=GateMode.OFF)
    assert raised.value.category == "query_gate_mode_unsupported"


def test_mock_source_ignores_the_mode():
    assert build_query_runtime_factory("operator", {}, gate_mode=GateMode.OFF) is None


def test_injected_executor_must_match_the_mode(env, financial_db):
    executor = SQLiteExecutor(financial_db, POLICY)  # column-level authorizer
    with pytest.raises(QueryRuntimeError) as raised:
        build_query_runtime_factory(
            "operator", env, policy=POLICY, executor=executor, gate_mode=GateMode.OFF
        )
    assert raised.value.category == "query_gate_mode_mismatch"
    matching = SQLiteExecutor(financial_db, POLICY, gate_mode=GateMode.OFF)
    factory = build_query_runtime_factory(
        "operator", env, policy=POLICY, executor=matching, gate_mode=GateMode.OFF
    )
    assert factory.executor is matching
