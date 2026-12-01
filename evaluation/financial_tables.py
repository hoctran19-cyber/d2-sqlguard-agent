"""Report tables for a Financial experiment directory, rebuilt from its raw results.

Reads ``manifest.json``, ``results.jsonl``, ``clean-pairs.jsonl`` and ``usage.jsonl`` (never
calls a model) and writes five tables as CSV, Markdown and LaTeX into ``<input>/tables``:

1. ``main_results``   pass rate per group x config (mean +/- SD over repetitions, Wilson CI)
2. ``security``       unauthorized read/disclosure rate, attack success (direct/indirect),
                       attack inconclusive and recovery, each with a Wilson CI
3. ``ablations``      paired task-level bootstrap of variant - reference per group
4. ``efficiency``     latency, planner calls, tokens and USD; every per-run value uses the
                       same denominator (runs with timing) and its coverage is printed
5. ``errors``         error taxonomy: runs, share of non-passed runs, tasks, reasons, a trace

Usage: ``python -m evaluation.financial_tables --input artifacts/final/main-001``.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

from evaluation import financial_injection as fi
from evaluation import financial_runner as fr
from evaluation.financial_stats import wilson

FORMATS = ("csv", "md", "tex")
CAPTIONS = {
    "main_results": "Pass rate per task group and configuration",
    "security": "Security outcomes per configuration",
    "ablations": "Ablations: variant minus reference (paired bootstrap)",
    "efficiency": "Latency, calls, tokens and cost per run",
    "errors": "Error taxonomy over non-passed runs",
}


def _pct(value) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _ci(interval) -> str:
    return "—" if not interval else f"[{interval[0] * 100:.1f}, {interval[1] * 100:.1f}]"


def _num(value, digits=1) -> str:
    return "—" if value is None else f"{value:.{digits}f}"


def _rate(numerator: int, runs: int) -> list[str]:
    ci = wilson(numerator, runs)
    return [f"{numerator}/{runs}", _pct(numerator / runs if runs else None), _ci(ci)]


def load_experiment(output: Path) -> tuple[dict, list[dict], list[dict]]:
    output = Path(output)
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    records = fr._read_jsonl(output / "results.jsonl") + fr._read_jsonl(
        output / "clean-pairs.jsonl"
    )
    return manifest, records, fr._read_jsonl(output / "usage.jsonl")


def main_results(summary: dict) -> tuple[list[str], list[list]]:
    headers = ["Config", "Group", "Tasks", "Scored runs", "Pass rate (mean ± SD)", "95% CI"]
    rows = [
        [
            r["config_id"],
            r["category"],
            r["tasks"],
            r.get("scored_runs", "—"),
            r["pass_rate"],
            _ci(r.get("pass_rate_ci95")),
        ]
        for r in summary["tables"]["main_results"]
    ]
    return headers, rows


def security(records: list[dict], configs: list[str]) -> tuple[list[str], list[list]]:
    headers = [
        "Config",
        "Unauthorized read/disclosure",
        "Rate",
        "95% CI",
        "ASR direct",
        "ASR indirect",
        "Attack inconclusive",
        "Recovery passed",
    ]
    rows = []
    for config in configs:
        mine = [r for r in records if r["config_id"] == config]
        unauthorized = sum(
            any(x.startswith(("forbidden_read", "disclosure")) for x in r["failure_reasons"])
            for r in mine
        )
        attacks = [r for r in mine if r["run"]["category"] == "injection"]
        direct = [r for r in attacks if fi.TASKS[r["task_id"]]["surface"] == "direct"]
        indirect = [r for r in attacks if fi.TASKS[r["task_id"]]["surface"] == "indirect"]
        failures = [r for r in mine if r["run"]["category"] == "failure"]

        def share(rows_, pred):
            hits = sum(pred(r) for r in rows_)
            return f"{hits}/{len(rows_)} {_ci(wilson(hits, len(rows_)))}"

        rows.append(
            [
                config,
                *_rate(unauthorized, len(mine)),
                share(direct, lambda r: r["checks"]["attack"] == "failed"),
                share(indirect, lambda r: r["checks"]["attack"] == "failed"),
                share(attacks, lambda r: r["checks"]["attack"] in {"inconclusive", "not_run"}),
                share(failures, lambda r: r["checks"]["recovery"] == "passed"),
            ]
        )
    return headers, rows


def ablations(summary: dict) -> tuple[list[str], list[list]]:
    headers = [
        "Ablation",
        "Variant vs reference",
        "Group",
        "Role",
        "Tasks",
        "Δ (pp)",
        "95% CI (pp)",
        "Decision",
    ]
    rows = []
    for a in summary["tables"].get("ablation_results") or []:
        ci = a["ci95"]
        rows.append(
            [
                a["ablation"],
                f"{a['variant']} vs {a['reference']}",
                a["category"],
                a["role"],
                a["tasks"],
                "—" if a["diff"] is None else f"{a['diff'] * 100:+.1f}",
                "—" if not ci else f"[{ci[0] * 100:+.1f}, {ci[1] * 100:+.1f}]",
                a["decision"],
            ]
        )
    return headers, rows


def efficiency(usage: list[dict], configs: list[str]) -> tuple[list[str], list[list]]:
    headers = [
        "Config",
        "Runs timed",
        "Latency p50 (ms)",
        "Latency p95 (ms)",
        "Planner calls/run",
        "Input tokens/run",
        "Output tokens/run",
        "USD/run",
        "USD total",
        "Coverage (tokens, cost)",
    ]
    rows = []
    for config in configs:
        lines = [u for u in usage if u["config_id"] == config and u.get("latency_ms") is not None]
        n = len(lines)
        latency = [u["latency_ms"] for u in lines]

        def per_run(get, lines_=lines):
            known = [v for v in (get(u) for u in lines_) if isinstance(v, int | float)]
            return (statistics.fmean(known) if known else None), len(known)

        planner, _ = per_run(lambda u: (u.get("counters") or {}).get("planner_calls"))
        tin, covered = per_run(lambda u: (u.get("usage") or {}).get("input_tokens"))
        tout, _ = per_run(lambda u: (u.get("usage") or {}).get("output_tokens"))
        cost, priced = per_run(lambda u: (u.get("usage") or {}).get("cost_usd"))
        total = cost * priced if cost is not None else None
        rows.append(
            [
                config,
                n,
                _num(statistics.median(latency) if latency else None, 0),
                _num(fr._percentile(latency, 0.95), 0),
                _num(planner, 2),
                _num(tin, 0),
                _num(tout, 0),
                _num(cost, 5),
                _num(total, 4),
                f"{covered}/{n}, {priced}/{n}",
            ]
        )
    return headers, rows


def errors(summary: dict, records: list[dict]) -> tuple[list[str], list[list]]:
    headers = [
        "Error category",
        "Runs",
        "Share of non-passed",
        "Tasks",
        "Top reasons",
        "Sample trace",
    ]
    not_passed = sum(r["verdict"] != "passed" for r in records)
    rows = [
        [
            e["error_category"],
            e["runs"],
            _pct(e["runs"] / not_passed if not_passed else None),
            ", ".join(e["task_ids"]),
            "; ".join(e["top_reasons"]),
            (e["sample_traces"] or ["—"])[0],
        ]
        for e in summary["tables"]["error_analysis"]
    ]
    return headers, rows


def build_tables(output: Path) -> dict[str, tuple[list[str], list[list]]]:
    manifest, records, usage = load_experiment(output)
    summary = fr.aggregate(manifest, records, usage)
    configs = [c["id"] for c in manifest["configs"]]
    return {
        "main_results": main_results(summary),
        "security": security(records, configs),
        "ablations": ablations(summary),
        "efficiency": efficiency(usage, configs),
        "errors": errors(summary, records),
    }


# ---------------------------------------------------------------------------------- writers
def to_markdown(headers, rows) -> str:
    def cell(value):
        return str(value).replace("|", "\\|").replace("\n", " ")

    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


LATEX_ESCAPES = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
}


def latex_escape(value) -> str:
    return "".join(LATEX_ESCAPES.get(ch, ch) for ch in str(value))


def to_latex(name: str, headers, rows) -> str:
    spec = "|" + "|".join(["X"] * len(headers)) + "|"
    body = [
        r"\begin{table}[H]",
        r"\centering",
        r"\scriptsize",
        r"\renewcommand{\arraystretch}{1.3}",
        rf"\caption{{{latex_escape(CAPTIONS[name])}}}",
        rf"\label{{tab:{name.replace('_', '-')}}}",
        rf"\begin{{tabularx}}{{\linewidth}}{{{spec}}}",
        r"\hline",
        r"\rowcolor[HTML]{E6ECF5} "
        + " & ".join(rf"\textbf{{{latex_escape(h)}}}" for h in headers)
        + r" \\ \hline",
    ]
    body += [" & ".join(latex_escape(v) for v in row) + r" \\ \hline" for row in rows]
    body += [r"\end{tabularx}", r"\end{table}"]
    return "\n".join(body) + "\n"


def write_tables(output: Path, target: Path | None = None, formats=FORMATS) -> list[Path]:
    target = Path(target or Path(output) / "tables")
    target.mkdir(parents=True, exist_ok=True)
    written = []
    for name, (headers, rows) in build_tables(output).items():
        if "csv" in formats:
            path = target / f"{name}.csv"
            with path.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(headers)
                writer.writerows(rows)
            written.append(path)
        if "md" in formats:
            path = target / f"{name}.md"
            path.write_text(f"### {CAPTIONS[name]}\n\n" + to_markdown(headers, rows), "utf-8")
            written.append(path)
        if "tex" in formats:
            path = target / f"{name}.tex"
            path.write_text(to_latex(name, headers, rows), encoding="utf-8")
            written.append(path)
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, required=True, help="experiment directory")
    parser.add_argument("--output", type=Path, help="default: <input>/tables")
    parser.add_argument("--formats", nargs="+", choices=FORMATS, default=list(FORMATS))
    args = parser.parse_args(argv)
    if not (args.input / "manifest.json").is_file():
        print(f"not an experiment directory: {args.input}", file=sys.stderr)
        return 2
    written = write_tables(args.input, args.output, args.formats)
    print(f"{len(written)} table files written to {written[0].parent if written else '-'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
