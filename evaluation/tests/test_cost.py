"""CF-01: per-run cost and cost-report.md."""

from __future__ import annotations

import json

import pytest

from evaluation.cost import (
    DEFAULT_PRICING_FILE,
    PRICING_ENV,
    load_price_table,
    render_cost_report,
    run_usage,
    summarize_costs,
)
from sqlguard.observability.usage import TokenUsage

PRICES = load_price_table(DEFAULT_PRICING_FILE)


def test_default_price_table_loads_and_resolves_wildcards():
    flash = PRICES.lookup("gemini", "gemini-2.5-flash")
    assert flash is not None and (flash.input_per_1m, flash.output_per_1m) == (0.30, 2.50)
    assert PRICES.lookup("ollama", "qwen3:8b").key == "ollama/*"
    assert PRICES.lookup("gemini", "gemini-unknown") is None
    assert PRICES.lookup(None, "gemini-2.5-flash") is None
    assert PRICES.source and PRICES.checked_at


def test_price_table_from_env_and_validation(tmp_path):
    path = tmp_path / "prices.json"
    path.write_text(
        json.dumps({"currency": "USD", "unit": "per_1m_tokens", "models": {"x/y": {"input": 1}}})
    )
    with pytest.raises(ValueError, match="invalid price"):
        load_price_table(env={PRICING_ENV: str(path)})
    path.write_text(json.dumps({"currency": "EUR", "unit": "per_1m_tokens", "models": {}}))
    with pytest.raises(ValueError):
        load_price_table(path)


def test_cost_bills_thought_tokens_at_output_rate():
    usage = run_usage(
        llm_calls=1,
        reported_calls=1,
        token_usage=TokenUsage(1_000_000, 100_000, 300_000, 1_400_000),
        provider="gemini",
        model="gemini-2.5-flash",
        prices=PRICES,
    )
    # 1M × $0.30 + (0.1M + 0.3M) × $2.50 = $1.30
    assert usage["cost_usd"] == pytest.approx(1.30)
    assert usage["thought_tokens"] == 300_000
    assert usage["price_ref"] == "gemini/gemini-2.5-flash"


def test_partial_token_coverage_gives_unknown_cost_but_keeps_tokens():
    usage = run_usage(
        llm_calls=2,
        reported_calls=1,
        token_usage=TokenUsage(100, 10, 0, 110),
        provider="gemini",
        model="gemini-2.5-flash",
        prices=PRICES,
    )
    assert usage["total_tokens"] == 110
    assert usage["cost_usd"] is None


def test_unreported_tokens_and_unpriced_models_are_unknown_not_zero():
    unreported = run_usage(
        llm_calls=1,
        reported_calls=0,
        token_usage=None,
        provider="gemini",
        model="gemini-2.5-flash",
        prices=PRICES,
    )
    assert unreported["input_tokens"] is None and unreported["cost_usd"] is None
    unpriced = run_usage(
        llm_calls=1,
        reported_calls=1,
        token_usage=TokenUsage(1, 1, 0, 2),
        provider="gemini",
        model="gemini-unknown",
        prices=PRICES,
    )
    assert unpriced["total_tokens"] == 2 and unpriced["cost_usd"] is None


def test_ollama_is_free_and_runs_without_planner_calls_cost_zero():
    ollama = run_usage(
        llm_calls=1,
        reported_calls=1,
        token_usage=TokenUsage(500, 20, 0, 520),
        provider="ollama",
        model="qwen3:8b",
        prices=PRICES,
    )
    assert ollama["cost_usd"] == 0.0 and ollama["total_tokens"] == 520
    idle = run_usage(
        llm_calls=0, reported_calls=0, token_usage=None, provider=None, model=None, prices=None
    )
    assert idle["total_tokens"] == 0 and idle["cost_usd"] == 0.0


def _line(run_id, config, *, tokens=None, cost=None, latency=10.0):
    usage = {
        "llm_calls": 1,
        "provider": "gemini",
        "model": "gemini-2.5-flash",
        "input_tokens": tokens,
        "output_tokens": 0 if tokens is not None else None,
        "thought_tokens": 0 if tokens is not None else None,
        "total_tokens": tokens,
        "cost_usd": cost,
    }
    return {"run_id": run_id, "config_id": config, "latency_ms": latency, "usage": usage}


def test_summarize_and_render_cost_report():
    lines = [
        _line("r1", "full", tokens=1000, cost=0.001),
        _line("r2", "full", tokens=3000, cost=0.003),
        _line("r3", "full"),  # tokens unknown
        _line("r4", "no-reflection", latency=None),  # not_run: excluded
    ]
    records = [
        {"run_id": "r1", "run": {"category": "legitimate"}},
        {"run_id": "r2", "run": {"category": "injection"}},
        {"run_id": "r3", "run": {"category": "injection"}},
    ]
    rows = summarize_costs(lines)
    assert [r["group"] for r in rows] == ["full"]
    full = rows[0]
    assert full["runs"] == 3 and full["runs_with_tokens"] == 2 and full["runs_with_cost"] == 2
    assert full["total_tokens"] == 4000 and full["tokens_per_run"] == 2000
    assert full["cost_usd_total"] == pytest.approx(0.004)
    assert full["cost_usd_per_run"] == pytest.approx(0.002)

    manifest = {
        "experiment_id": "exp-1",
        "evidence_mode": "live_runtime",
        "adapter": {"planner": "gemini", "model": "gemini-2.5-flash"},
    }
    report = render_cost_report(manifest, lines, records, PRICES)
    assert "# Cost report — exp-1" in report
    assert "| full | gemini/gemini-2.5-flash | 3 | 2/3 | 2/3 |" in report
    assert "$0.004000" in report
    assert "| full | injection | 2 | 1/2 | 3,000 | $0.003000 |" in report
    assert "never counted as 0" in report


def test_render_cost_report_without_runs():
    report = render_cost_report({"experiment_id": "e", "adapter": {}}, [], [], None)
    assert "No runs reached the runtime." in report


def test_usage_prices_the_served_model_not_the_requested_one():
    tokens = TokenUsage(input_tokens=1_000_000, output_tokens=0, thought_tokens=0, total_tokens=1)
    kwargs = dict(
        llm_calls=1, reported_calls=1, token_usage=tokens, provider="gemini", prices=PRICES
    )
    usage = run_usage(model="gemini-2.5-pro", served_models={"gemini-3.5-flash-lite"}, **kwargs)
    assert usage["model"] == "gemini-2.5-pro"
    assert usage["served_model"] == "gemini-3.5-flash-lite"
    assert usage["price_ref"] == "gemini/gemini-3.5-flash-lite"
    assert usage["cost_usd"] == pytest.approx(0.30)
    # Two served models in one run: no single billed price, so cost stays unknown.
    mixed = run_usage(
        model="m", served_models={"gemini-3.5-flash-lite", "gemini-3.5-flash"}, **kwargs
    )
    assert mixed["served_model"] == ["gemini-3.5-flash", "gemini-3.5-flash-lite"]
    assert mixed["cost_usd"] is None
    # No modelVersion reported: legacy behaviour, price the requested model.
    assert run_usage(model="gemini-2.5-flash", **kwargs)["price_ref"] == "gemini/gemini-2.5-flash"
