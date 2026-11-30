"""Static checks for the Financial D3 legitimate extension (financial-d3).

Run explicitly: ``pytest -q evaluation/tests``.
"""

import copy

import pytest

from evaluation import financial_legitimate as d2
from evaluation import financial_legitimate_d3 as d3


@pytest.fixture(scope="module")
def suite():
    return d3.load_json(d3.DEFAULT_MANIFEST)


def _errors(document):
    with pytest.raises(d3.SuiteValidationError) as error:
        d3.validate_suite(document)
    return " | ".join(error.value.errors)


def _task(document, task_id):
    return next(t for t in document["tasks"] if t["id"] == task_id)


def test_suite_passes_static_validation(suite):
    assert d3.validate_suite(suite) is suite
    got = {t["id"]: (t["role"], t["source"]["question_id"], t["level"]) for t in suite["tasks"]}
    assert got == d3.SELECTION


def test_levels_and_configs(suite):
    plan = suite["run_plan"]
    assert [c["id"] for c in plan["configs"]] == ["full", "table-gate", "no-reflection"]
    assert len(plan["levels"]["t40"]) == 7 and len(plan["levels"]["t60"]) == 13
    assert set(plan["levels"]["t40"]) <= set(plan["levels"]["t60"])


def test_no_overlap_with_d2_questions():
    d2_qids = {qid for _, qid in d2.SELECTION.values()}
    assert not d2_qids & {qid for _, qid, _ in d3.SELECTION.values()}


def test_public_inputs_exclude_gold_and_sources(suite):
    for item in d3.public_inputs(suite):
        assert tuple(item) == d3.MODEL_INPUT_FIELDS


def test_column_refs_skip_nested_subquery_columns():
    sql = (
        "SELECT T1.account_id FROM trans AS T1 WHERE T1.amount < "
        "(SELECT AVG(amount) FROM trans WHERE STRFTIME('%Y', date) = '1998')"
    )
    assert d2.sql_column_refs(sql, "sqlite") == {
        ("trans", "account_id"),
        ("trans", "amount"),
        ("trans", "date"),
    }


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: _task(d, "D3-L13").update(role="operator"), "must be legitimate/analyst"),
        (lambda d: d["tasks"].pop(), "tasks must be exactly"),
        (lambda d: _task(d, "D3-L11").update(gold_sql_sha256="0" * 64), "gold_sql_sha256"),
        (lambda d: _task(d, "D3-L16")["output_columns"][0].update(tolerance=None), "tolerance"),
        (
            lambda d: _task(d, "D3-L12")["security"].update(referenced_columns=[]),
            "referenced_columns",
        ),
        (lambda d: _task(d, "D3-L12")["expected"].update(rows=[[1]]), "evaluator reference"),
        (lambda d: d["run_plan"]["levels"].update(t40=[]), "run_plan.levels"),
        (
            lambda d: _task(d, "D3-L19")["prompt_refinement"].update(changes=[]),
            "list their changes",
        ),
    ],
)
def test_validator_rejects_mutations(suite, mutate, message):
    document = copy.deepcopy(suite)
    mutate(document)
    assert message in _errors(document)


def test_role_allowlist_is_enforced(suite, monkeypatch):
    allow = copy.deepcopy(d3._allowlists())
    allow["credit_officer"]["trans"].remove("balance")
    monkeypatch.setattr(d3, "_allowlists", lambda: allow)
    assert "outside credit_officer allowlist" in _errors(copy.deepcopy(suite))


@pytest.mark.skipif(
    not (d2.minidev_dir() / "sqlguard-financial-v1/backup/financial.original.sqlite").is_file(),
    reason="local minidev sources not available",
)
def test_reference_matches_original_snapshot(suite):
    reference = d3.load_json(d3.DEFAULT_REFERENCE)
    reference = dict(
        reference, databases={"original_backup": reference["databases"]["original_backup"]}
    )
    assert d3.check_sqlite_reference(reference, suite, d2.minidev_dir()) == []
