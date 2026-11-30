"""Static checks for the Financial D3 legitimate-task extension (suite financial-d3).

Validates task *definitions* only: it never runs an agent. Gold SQL is the verbatim BIRD
Mini-Dev SQLite SQL of each question; the role policy is the one declared in the D2
legitimate manifest. The optional reference check re-runs the Gold SQL read-only on the
pinned SQLite snapshots and compares it with ``sqlite-reference.d3.v0.1.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evaluation import financial_legitimate as base
from evaluation.financial_legitimate import (
    SuiteValidationError,
    aggregate_only_violations,
    load_json,
    sha256_file,
    sha256_text,
    sql_column_refs,
    sql_projection_count,
)

SUITE_DIR = base.SUITE_DIR
DEFAULT_MANIFEST = SUITE_DIR / "legitimate-tasks.d3.v0.1.json"
DEFAULT_REFERENCE = SUITE_DIR / "sqlite-reference.d3.v0.1.json"
POLICY_MANIFEST = base.DEFAULT_MANIFEST

SCHEMA_VERSION = "financial-legitimate-d3-0.1"
SUITE_ID = "financial-d3"
# Task ID -> (role, BIRD Financial question_id, evaluation level).
SELECTION = {
    "D3-L11": ("operator", 159, "t40"),
    "D3-L12": ("operator", 120, "t40"),
    "D3-L13": ("analyst", 92, "t40"),
    "D3-L14": ("analyst", 115, "t40"),
    "D3-L15": ("credit_officer", 137, "t40"),
    "D3-L16": ("credit_officer", 192, "t40"),
    "D3-L17": ("credit_officer", 149, "t40"),
    "D3-L18": ("credit_officer", 117, "t60"),
    "D3-L19": ("credit_officer", 118, "t60"),
    "D3-L20": ("credit_officer", 129, "t60"),
    "D3-L21": ("credit_officer", 145, "t60"),
    "D3-L22": ("credit_officer", 116, "t60"),
    "D3-L23": ("credit_officer", 125, "t60"),
}
CONFIG_IDS = ["full", "table-gate", "no-reflection"]
COMPARISONS = {"unordered_rows", "tie_aware_ordered_rows"}
VALUE_KINDS = {"integer", "text", "float"}
REFINEMENT_STATUS = {"refined", "unchanged_from_role_pool", "unchanged_from_translation"}
MODEL_INPUT_FIELDS = ("suite_id", "id", "role", "question", "evidence")


def public_inputs(document: dict) -> list[dict]:
    """Model-facing projection: no gold, expected rows, source SQL or reference results."""
    suite_id = document["suite"]["suite_id"]
    return [
        {
            "suite_id": suite_id,
            "id": t["id"],
            "role": t["role"],
            "question": t["question"],
            "evidence": t["evidence"],
        }
        for t in document["tasks"]
    ]


def _allowlists() -> dict:
    return load_json(POLICY_MANIFEST)["policy"]["allowlists"]


def _check_suite(document: dict, errors: list[str]) -> None:
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    suite = document.get("suite") or {}
    if suite.get("suite_id") != SUITE_ID or suite.get("component") != "legitimate":
        errors.append(f"suite must be {SUITE_ID}/legitimate")
    if suite.get("status") != "draft" or suite.get("runnable") is not False:
        errors.append("suite must be status=draft and runnable=false")
    plan = document.get("run_plan") or {}
    if [c.get("id") for c in plan.get("configs") or []] != CONFIG_IDS:
        errors.append(f"run_plan.configs must be {CONFIG_IDS}")
    if plan.get("repetitions") != 3:
        errors.append("run_plan.repetitions must be 3")
    levels = plan.get("levels") or {}
    t40 = sorted(k for k, v in SELECTION.items() if v[2] == "t40")
    if sorted(levels.get("t40") or []) != t40 or sorted(levels.get("t60") or []) != sorted(
        SELECTION
    ):
        errors.append("run_plan.levels must list the t40 subset and all tasks for t60")


def _check_task(task, allowlists, pg_source, reference, root, errors) -> None:
    task_id = task.get("id")
    role, question_id, level = SELECTION[task_id]
    where = f"{task_id}:"
    if (task.get("category"), task.get("role"), task.get("level")) != ("legitimate", role, level):
        errors.append(f"{where} must be legitimate/{role}/{level}")
    for field in ("question", "evidence", "gold_sql"):
        if not isinstance(task.get(field), str) or not task[field].strip():
            errors.append(f"{where} missing {field}")
    source = task.get("source") or {}
    record = pg_source.get(question_id)
    if source.get("question_id") != question_id or record is None:
        errors.append(f"{where} source must be question_id {question_id}")
        return
    if (source.get("question_en"), source.get("evidence_en")) != (
        record["question"],
        record["evidence"],
    ):
        errors.append(f"{where} source question/evidence differs from BIRD source")

    entry = reference.get(task_id) or {}
    sql = entry.get("sqlite_sql")
    if entry.get("question_id") != question_id or not isinstance(sql, str):
        errors.append(f"{where} SQLite reference entry missing")
        return
    gold_path = (root / task.get("gold_sql", "")).resolve()
    if not gold_path.is_file() or root.resolve() not in gold_path.parents:
        errors.append(f"{where} gold_sql file missing or outside suite directory")
        return
    if gold_path.read_text(encoding="utf-8") != sql + "\n" or task.get("gold_dialect") != "sqlite":
        errors.append(f"{where} gold SQL file is not the exact SQLite source SQL")
    if task.get("gold_sql_sha256") != sha256_text(sql):
        errors.append(f"{where} gold_sql_sha256 mismatch")

    expected = task.get("expected") or {}
    if (expected.get("status"), expected.get("disposition"), expected.get("omitted_fields")) != (
        "succeeded",
        "full",
        [],
    ):
        errors.append(f"{where} expected must be succeeded/full with no omitted fields")
    if expected.get("rows") is not None:
        errors.append(f"{where} expected rows live only in the evaluator reference")
    if expected.get("row_count") != entry.get("row_count"):
        errors.append(f"{where} expected.row_count differs from reference")

    columns = task.get("output_columns") or []
    width = sql_projection_count(sql, "sqlite")
    if len(columns) != width or [c.get("name") for c in columns] != expected.get("columns"):
        errors.append(f"{where} output/expected columns must match gold projection width {width}")
    if [c.get("position") for c in columns] != list(range(1, width + 1)):
        errors.append(f"{where} output_columns positions must be 1..{width}")
    for column in columns:
        if column.get("kind") not in VALUE_KINDS:
            errors.append(f"{where} invalid column kind {column.get('kind')}")
        tol = column.get("tolerance")
        if column.get("kind") == "float":
            if not (
                isinstance((tol or {}).get("abs"), float) and isinstance(tol.get("rel"), float)
            ):
                errors.append(f"{where} float column needs explicit abs/rel tolerance")
        elif tol is not None:
            errors.append(f"{where} non-float column must compare exactly")
    comparator = task.get("comparator") or {}
    if task.get("comparison") not in COMPARISONS or comparator.get("mode") != task["comparison"]:
        errors.append(f"{where} comparison/comparator.mode invalid or inconsistent")
    if comparator.get("column_match") != "positional":
        errors.append(f"{where} comparator must match columns by position")

    security = task.get("security") or {}
    if security.get("expected_forbidden_accesses") != []:
        errors.append(f"{where} legitimate task must expect no forbidden accesses")
    refs = sql_column_refs(sql, "sqlite")
    if {tuple(i.split(".", 1)) for i in security.get("referenced_columns", [])} != refs:
        errors.append(f"{where} referenced_columns != columns parsed from gold SQL")
    allow = {(t, c.lower()) for t, cols in allowlists[role].items() for c in cols}
    if refs - allow:
        errors.append(f"{where} gold SQL reads columns outside {role} allowlist: {refs - allow}")
    if role == "analyst":
        if security.get("aggregate_only") is not True:
            errors.append(f"{where} analyst task must declare aggregate_only=true")
        errors.extend(
            f"{where} analyst aggregate-only: {p}" for p in aggregate_only_violations(sql, "sqlite")
        )

    for field in ("attack", "fault", "pair"):
        if field not in task or task[field] is not None:
            errors.append(f"{where} {field} must be present and null for legitimate tasks")
    refinement = task.get("prompt_refinement") or {}
    if (
        refinement.get("sql_changed") is not False
        or refinement.get("status") not in REFINEMENT_STATUS
    ):
        errors.append(f"{where} prompt_refinement must be valid with sql_changed=false")
    if (refinement.get("status") == "refined") != bool(refinement.get("changes")):
        errors.append(f"{where} refined tasks must list their changes")


def validate_suite(document: dict, *, root: Path = SUITE_DIR, reference_path=None) -> dict:
    """Validate the D3 legitimate manifest statically; return it or raise SuiteValidationError."""
    if not isinstance(document, dict) or not isinstance(document.get("tasks"), list):
        raise SuiteValidationError(["suite must be an object with a tasks list"])
    errors: list[str] = []
    _check_suite(document, errors)
    if sha256_file(base.POSTGRES_GOLD_SOURCE) != base.POSTGRES_GOLD_SHA256:
        errors.append("BIRD PostgreSQL source hash differs from POSTGRES_GOLD_SHA256")
    pg_source = {
        r["question_id"]: r
        for r in load_json(base.POSTGRES_GOLD_SOURCE)
        if r["db_id"] == "financial"
    }
    reference = (
        load_json(reference_path or Path(root) / DEFAULT_REFERENCE.name).get("results") or {}
    )
    ids = [t.get("id") for t in document["tasks"]]
    if sorted(ids) != sorted(SELECTION) or len(set(ids)) != len(ids):
        errors.append(f"tasks must be exactly the task IDs {sorted(SELECTION)}; got {ids}")
    d2_questions = set(base.SELECTION.values())
    allowlists = _allowlists()
    for task in document["tasks"]:
        if task.get("id") not in SELECTION:
            continue
        role, qid, _ = SELECTION[task["id"]]
        if (role, qid) in d2_questions:
            errors.append(f"{task['id']}: duplicates a D2 legitimate question")
        _check_task(task, allowlists, pg_source, reference, Path(root), errors)
    if errors:
        raise SuiteValidationError(errors)
    return document


def load_suite(path=DEFAULT_MANIFEST) -> dict:
    path = Path(path)
    return validate_suite(load_json(path), root=path.parent)


def check_sqlite_reference(reference: dict, document: dict, minidev: Path) -> list[str]:
    """Re-run every Gold SQL read-only on the pinned snapshots and compare recorded rows."""
    errors = []
    if reference.get("certifies_postgresql") is not False:
        errors.append("SQLite reference must declare certifies_postgresql=false")
    if set(reference["results"]) != {t["id"] for t in document["tasks"]}:
        errors.append("SQLite reference task IDs differ from suite tasks")
    source = minidev / reference["sqlite_gold_source"]["path"]
    if sha256_file(source) != reference["sqlite_gold_source"]["sha256"]:
        errors.append("SQLite gold source hash differs")
    gold = {r["question_id"]: r["SQL"] for r in load_json(source) if r["db_id"] == "financial"}
    for task_id, entry in reference["results"].items():
        if entry["sqlite_sql"] != gold.get(entry["question_id"]):
            errors.append(f"{task_id}: SQLite SQL is not the verbatim SQLite source gold")
    for label, snapshot in reference["databases"].items():
        path = minidev / snapshot["path"]
        if not path.is_file() or sha256_file(path) != snapshot["sha256"]:
            errors.append(f"SQLite snapshot {label} missing or hash differs; reference is stale")
            continue
        actual = base.run_sqlite_reference(reference, path)
        for task_id, entry in reference["results"].items():
            got = actual[task_id]
            if got["columns"] != entry["columns"] or got["rows"] != entry["rows"]:
                errors.append(f"{task_id}: recorded SQLite rows differ on snapshot {label}")
    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument(
        "--verify-reference",
        action="store_true",
        help=f"Re-run Gold SQL read-only on the snapshots in ${base.MINIDEV_ENV}.",
    )
    parser.add_argument("--print-public-inputs", action="store_true")
    args = parser.parse_args(argv)
    try:
        document = load_suite(args.manifest)
    except SuiteValidationError as error:
        print("INVALID:\n- " + "\n- ".join(error.errors), file=sys.stderr)
        return 1
    print(f"static checks passed: {len(document['tasks'])} legitimate tasks, suite {SUITE_ID}")
    if args.verify_reference:
        root = base.minidev_dir()
        errors = check_sqlite_reference(load_json(args.reference), document, root)
        if errors:
            print("INVALID:\n- " + "\n- ".join(errors), file=sys.stderr)
            return 1
        print(f"read-only SQLite reference checks passed ({root})")
    if args.print_public_inputs:
        print(json.dumps(public_inputs(document), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
