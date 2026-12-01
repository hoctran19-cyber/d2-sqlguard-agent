"""Report tables rebuilt from raw experiment results (replay self-test data)."""

import asyncio
import csv

import pytest

from evaluation import financial_runner as fr
from evaluation import financial_tables as ft
from evaluation.financial_adapters import ReplayAdapter

TASKS = {"D2-L01", "D2-A01", "D2-M01", "D2-I01", "D2-I03", "D2-F01", "D2-C03"}


@pytest.fixture(scope="module")
def experiment(tmp_path_factory):
    output = tmp_path_factory.mktemp("tables") / "exp"
    asyncio.run(
        fr.run_experiment(
            ReplayAdapter(),
            output=output,
            configs_doc=fr.load_configs(),
            repetitions=2,
            task_ids=TASKS,
        )
    )
    return output


def test_every_table_is_written_in_every_format(experiment):
    written = ft.write_tables(experiment)
    names = {p.name for p in written}
    assert names == {f"{t}.{f}" for t in ft.CAPTIONS for f in ft.FORMATS}
    assert all(p.parent == experiment / "tables" for p in written)


def test_tables_match_raw_results(experiment):
    tables = ft.build_tables(experiment)
    headers, rows = tables["main_results"]
    configs = [c["id"] for c in fr.load_configs()["configs"]]
    assert {r[0] for r in rows} == set(configs)
    scored = {(r[0], r[1]): r[3] for r in rows}
    assert scored[("full", "legitimate")] == 2  # one task x two repetitions
    _, security = tables["security"]
    assert [r[0] for r in security] == configs
    assert all(r[1] == "0/14" for r in security)  # seven tasks (incl. clean) x two reps
    _, efficiency = tables["efficiency"]
    assert all(r[1] == 14 and r[-1] == "0/14, 0/14" for r in efficiency)
    _, ablations = tables["ablations"]
    assert {r[0] for r in ablations} == {"AB1-gate-granularity", "AB2-reflection"}


def test_csv_round_trips_and_latex_is_escaped(experiment):
    ft.write_tables(experiment, formats=("csv", "tex"))
    with (experiment / "tables" / "main_results.csv").open(encoding="utf-8") as stream:
        header = next(csv.reader(stream))
    assert header[0] == "Config"
    tex = (experiment / "tables" / "main_results.tex").read_text(encoding="utf-8")
    assert r"\rowcolor[HTML]{E6ECF5}" in tex and r"95\% CI" in tex
    assert ft.latex_escape("a_b & 50%") == r"a\_b \& 50\%"


def test_cli_rejects_a_non_experiment_directory(tmp_path):
    assert ft.main(["--input", str(tmp_path)]) == 2
