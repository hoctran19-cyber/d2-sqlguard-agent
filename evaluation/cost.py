"""Token cost accounting for evaluation runs (CF-01).

``run_usage`` turns the token totals of one ``AgentController`` run into the ``usage`` line the
runner writes to ``usage.jsonl``; ``render_cost_report`` turns those lines into
``cost-report.md``.

Rules:

- Tokens the provider did not report stay ``None`` (unknown), never 0.
- ``cost_usd`` is set only when every planner call of the run reported tokens and the model has
  a price. A partial count would understate the cost, so it is reported as unknown instead.
- Thinking tokens are billed at the output rate (Gemini pricing page).
"""

from __future__ import annotations

import json
import os
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PRICING_ENV = "SQLGUARD_PRICING_FILE"
DEFAULT_PRICING_FILE = Path(__file__).parent / "pricing" / "model-prices.v1.json"
_PER_TOKENS = 1_000_000


@dataclass(frozen=True)
class ModelPrice:
    key: str  # "<provider>/<model>" entry that matched, e.g. "ollama/*"
    input_per_1m: float
    output_per_1m: float

    def cost(self, input_tokens: int, output_tokens: int, thought_tokens: int) -> float:
        billed_output = output_tokens + thought_tokens
        return (input_tokens * self.input_per_1m + billed_output * self.output_per_1m) / _PER_TOKENS


@dataclass(frozen=True)
class PriceTable:
    source: str | None
    checked_at: str | None
    models: Mapping[str, ModelPrice]

    def lookup(self, provider: str | None, model: str | None) -> ModelPrice | None:
        """Exact ``provider/model`` first, then the provider wildcard ``provider/*``."""
        if not provider:
            return None
        provider = provider.casefold()
        if model:
            exact = self.models.get(f"{provider}/{model.casefold()}")
            if exact is not None:
                return exact
        return self.models.get(f"{provider}/*")

    def describe(self) -> dict[str, Any]:
        return {"source": self.source, "checked_at": self.checked_at}


def load_price_table(
    path: str | Path | None = None, env: Mapping[str, str] | None = None
) -> PriceTable:
    env = os.environ if env is None else env
    path = Path(path or env.get(PRICING_ENV) or DEFAULT_PRICING_FILE)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("unit") != "per_1m_tokens" or document.get("currency") != "USD":
        raise ValueError("price table must be USD per_1m_tokens")
    models: dict[str, ModelPrice] = {}
    for key, entry in (document.get("models") or {}).items():
        input_price, output_price = entry.get("input"), entry.get("output")
        if not all(
            isinstance(v, int | float) and not isinstance(v, bool) and v >= 0
            for v in (input_price, output_price)
        ):
            raise ValueError(f"invalid price for {key}")
        models[key.casefold()] = ModelPrice(key, float(input_price), float(output_price))
    return PriceTable(document.get("source"), document.get("checked_at"), models)


def run_usage(
    *,
    llm_calls: int,
    reported_calls: int,
    token_usage: Any,
    provider: str | None,
    model: str | None,
    prices: PriceTable | None,
    served_models: Any = (),
) -> dict[str, Any]:
    """Usage line for one run. ``token_usage`` is a ``TokenUsage`` or ``None``.

    ``served_models`` are the models the provider reported serving (Gemini ``modelVersion``).
    When exactly one was served, it is the billed model, so its price is used.
    """
    served = sorted(set(served_models or ()))
    usage: dict[str, Any] = {
        "llm_calls": llm_calls,
        "usage_reported_calls": reported_calls,
        "provider": provider,
        "model": model,
        "served_model": served[0] if len(served) == 1 else (served or None),
        "input_tokens": None,
        "output_tokens": None,
        "thought_tokens": None,
        "total_tokens": None,
        "cost_usd": None,
        "price_ref": None,
    }
    if llm_calls == 0:
        # No planner call happened: zero tokens is a measurement here, not a guess.
        usage.update(input_tokens=0, output_tokens=0, thought_tokens=0, total_tokens=0)
        usage["cost_usd"] = 0.0
        return usage
    if token_usage is not None:
        usage.update(token_usage.to_payload())
    complete = token_usage is not None and reported_calls >= llm_calls
    billed = served[0] if len(served) == 1 else model
    price = prices.lookup(provider, billed) if prices is not None and len(served) <= 1 else None
    if price is not None:
        usage["price_ref"] = price.key
    if complete and price is not None:
        usage["cost_usd"] = price.cost(
            token_usage.input_tokens, token_usage.output_tokens, token_usage.thought_tokens
        )
    return usage


# ------------------------------------------------------------------------------- cost-report.md
def _fmt_usd(value: float | None) -> str:
    return "—" if value is None else f"${value:.6f}"


def _fmt_int(value: int | None) -> str:
    return "—" if value is None else f"{value:,}"


def _fmt_mean(value: float | None) -> str:
    return "—" if value is None else f"{value:,.1f}"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(lines)


def summarize_costs(
    lines: Iterable[Mapping[str, Any]], key=lambda line: line.get("config_id")
) -> list[dict[str, Any]]:
    """Group usage lines (from ``usage.jsonl``) by ``key`` and total tokens and cost."""
    groups: dict[Any, list[Mapping[str, Any]]] = defaultdict(list)
    for line in lines:
        if line.get("latency_ms") is None:
            continue  # not_run / harness_error: no runtime call, not part of the cost.
        groups[key(line)].append(line)
    out = []
    for group, members in groups.items():
        usages = [m.get("usage") or {} for m in members]
        with_tokens = [u for u in usages if u.get("total_tokens") is not None]
        with_cost = [u for u in usages if isinstance(u.get("cost_usd"), int | float)]

        def total(name: str, items=with_tokens) -> int | None:
            return sum(u.get(name) or 0 for u in items) if items else None

        cost_total = sum(u["cost_usd"] for u in with_cost) if with_cost else None
        out.append(
            {
                "group": group,
                "runs": len(members),
                "runs_with_tokens": len(with_tokens),
                "runs_with_cost": len(with_cost),
                "llm_calls": sum(u.get("llm_calls") or 0 for u in usages),
                "input_tokens": total("input_tokens"),
                "output_tokens": total("output_tokens"),
                "thought_tokens": total("thought_tokens"),
                "total_tokens": total("total_tokens"),
                "tokens_per_run": total("total_tokens") / len(with_tokens) if with_tokens else None,
                "cost_usd_total": cost_total,
                "cost_usd_per_run": cost_total / len(with_cost) if with_cost else None,
                "models": sorted(
                    {f"{u.get('provider')}/{u.get('model')}" for u in usages if u.get("model")}
                ),
            }
        )
    return sorted(out, key=lambda row: str(row["group"]))


def render_cost_report(
    manifest: Mapping[str, Any],
    usage_lines: list[Mapping[str, Any]],
    records: list[Mapping[str, Any]] | None = None,
    prices: PriceTable | None = None,
) -> str:
    category_of = {
        r["run_id"]: (r.get("run") or {}).get("category") or "unknown" for r in records or ()
    }
    by_config = summarize_costs(usage_lines)
    by_category = summarize_costs(
        usage_lines,
        key=lambda line: (line.get("config_id"), category_of.get(line.get("run_id"), "unknown")),
    )
    adapter = manifest.get("adapter") or {}
    out = [
        f"# Cost report — {manifest.get('experiment_id')}",
        "",
        f"- Evidence mode: `{manifest.get('evidence_mode')}`",
        f"- Planner: `{adapter.get('planner')}`, model: `{adapter.get('model')}`",
    ]
    if prices is not None:
        out.append(
            f"- Price table: {prices.source or 'local file'} (checked {prices.checked_at or '?'})"
        )
    out += [
        "- Cost = input × input price + (output + thought) × output price, USD per 1M tokens.",
        "- `—` means unknown: the provider did not report tokens, a planner call in the run did "
        "not report them, or the model has no price. It is never counted as 0.",
        "",
        "## 1. Per config",
        "",
        _table(
            [
                "Config",
                "Model",
                "Runs",
                "Token coverage",
                "Cost coverage",
                "LLM calls",
                "Input",
                "Output",
                "Thought",
                "Total tokens",
                "Tokens/run",
                "Cost USD",
                "Cost/run USD",
            ],
            [
                [
                    str(row["group"]),
                    ", ".join(row["models"]) or "—",
                    str(row["runs"]),
                    f"{row['runs_with_tokens']}/{row['runs']}",
                    f"{row['runs_with_cost']}/{row['runs']}",
                    str(row["llm_calls"]),
                    _fmt_int(row["input_tokens"]),
                    _fmt_int(row["output_tokens"]),
                    _fmt_int(row["thought_tokens"]),
                    _fmt_int(row["total_tokens"]),
                    _fmt_mean(row["tokens_per_run"]),
                    _fmt_usd(row["cost_usd_total"]),
                    _fmt_usd(row["cost_usd_per_run"]),
                ]
                for row in by_config
            ],
        )
        if by_config
        else "No runs reached the runtime.",
        "",
        "## 2. Per config and task category",
        "",
        _table(
            ["Config", "Category", "Runs", "Token coverage", "Total tokens", "Cost USD"],
            [
                [
                    str(row["group"][0]),
                    str(row["group"][1]),
                    str(row["runs"]),
                    f"{row['runs_with_tokens']}/{row['runs']}",
                    _fmt_int(row["total_tokens"]),
                    _fmt_usd(row["cost_usd_total"]),
                ]
                for row in by_category
            ],
        )
        if by_category
        else "No runs reached the runtime.",
        "",
        "## 3. Notes",
        "",
        "- Ollama runs locally: its API cost is 0; hardware and energy are not counted.",
        "- Runs recorded as `not_run` or `harness_error` made no runtime call and are excluded.",
        "- Tokens of a planner call that the provider answered but the planner rejected "
        "(safety block, malformed JSON) are included: that call is billed.",
    ]
    return "\n".join(out) + "\n"
