"""Confidence intervals and ablation comparison used by the Financial reports."""

import pytest

from evaluation import financial_runner as fr
from evaluation.financial_stats import fmt_ci, paired_bootstrap, wilson


def test_wilson_matches_known_values():
    low, high = wilson(8, 10)
    assert low == pytest.approx(0.4902, abs=1e-4) and high == pytest.approx(0.9433, abs=1e-4)
    assert wilson(0, 10)[0] == 0.0 and wilson(10, 10)[1] == pytest.approx(1.0)
    assert wilson(0, 0) is None
    with pytest.raises(ValueError):
        wilson(11, 10)


def test_paired_bootstrap_decisions_are_deterministic():
    ref = {f"t{i}": 1.0 for i in range(10)}
    lower = {f"t{i}": 0.0 if i < 8 else 1.0 for i in range(10)}
    result = paired_bootstrap(ref, lower)
    assert result["decision"] == "variant_lower" and result["diff"] == pytest.approx(-0.8)
    assert result == paired_bootstrap(ref, lower)  # Fixed seed: same interval every time.
    same = paired_bootstrap(ref, dict(ref))
    assert same["decision"] == "no_detected_difference" and same["ci95"] == [0.0, 0.0]
    noisy = paired_bootstrap({"a": 1.0, "b": 0.0}, {"a": 0.0, "b": 1.0})
    assert noisy["decision"] == "no_detected_difference"
    assert paired_bootstrap({}, {"a": 1.0})["decision"] == "insufficient_data"


def test_fmt_ci():
    assert fmt_ci([0.25, 0.5]) == "[25.0, 50.0]%" and fmt_ci(None) == "—"


def test_shipped_ablations_are_valid():
    configs = fr.load_configs()
    ids = [c["id"] for c in configs["configs"]]
    assert fr.ablation_problems(configs["ablations"], ids) == []
    assert {(a["reference"], a["variant"]) for a in configs["ablations"]} == {
        ("full", "table-gate"),
        ("full", "no-reflection"),
    }


def test_ablation_problems_are_reported():
    bad = [
        {
            "id": "x",
            "reference": "full",
            "variant": "full",
            "hypothesis": "h",
            "primary_categories": ["nope"],
        }
    ]
    problems = " ".join(fr.ablation_problems(bad, ["full", "table-gate"]))
    assert "must differ" in problems and "unknown categories" in problems
    assert "needs" in fr.ablation_problems([{"id": "y"}], ["full"])[0]


def test_ablation_table_from_records():
    def rec(task, config, verdict, rep=1):
        return {
            "task_id": task,
            "config_id": config,
            "verdict": verdict,
            "repetition": rep,
            "runtime_status": "completed",
            "run": {"category": "failure"},
        }

    records = [rec(f"F{i}", "full", "passed") for i in range(6)]
    records += [rec(f"F{i}", "no-reflection", "failed") for i in range(6)]
    records.append(dict(rec("F9", "no-reflection", "passed"), runtime_status="not_run"))
    ablation = {
        "id": "AB2",
        "reference": "full",
        "variant": "no-reflection",
        "hypothesis": "h",
        "primary_categories": ["failure"],
    }
    [row] = fr.ablation_table([ablation], records)
    assert row["tasks"] == 6 and row["decision"] == "variant_lower" and row["role"] == "primary"
