#!/usr/bin/env python3
"""One-command reproduction of the SQLGuard D3/D4 checks (CF-05).

Runs, in order, from the repository root:

1. ``lint``         ruff check + ruff format --check (same exclusions as CI)
2. ``unit-tests``   pytest -q (``tests/``)
3. ``eval-tests``   pytest -q evaluation/tests            (needs the Financial snapshot)
4. ``validate``     evaluation.runner validate --adapter replay
5. ``replay``       evaluation.runner run --adapter replay on the smoke tasks
6. ``summarize``    evaluation.runner summarize on the replay output
7. ``stored``       score + summarize every ``--artifacts DIR`` given (stored runs, no model call)

Steps 3-6 need the BIRD Mini-Dev ``financial.sqlite`` snapshot pinned in the experiment
file (default ``data/bird/financial.sqlite``). It is never downloaded or committed; when it
is missing these steps are reported as ``skipped`` and the overall verdict is ``partial``.
``--strict`` turns a skipped step into a failure.

No step calls an LLM or needs an API key: ``replay`` is the harness self-test, not a
benchmark result. Every run writes ``reproduce.json`` (commands, exit codes, durations,
environment, snapshot hash) and one log per step under ``--output``.

Usage::

    python scripts/reproduce_d3.py
    python scripts/reproduce_d3.py --strict --artifacts artifacts/final/t40-001
    python scripts/reproduce_d3.py --only lint unit-tests
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EXPERIMENT = Path("evaluation/experiments/final.yaml")
# Keep in sync with .github/workflows/ci.yml.
FORMAT_EXCLUDES = ("evaluation/bird_pilot.py", "tests/unit/test_bird_pilot.py")
STEP_NAMES = (
    "lint",
    "unit-tests",
    "eval-tests",
    "validate",
    "replay",
    "summarize",
    "stored",
)

PASSED, FAILED, SKIPPED = "passed", "failed", "skipped"


@dataclass
class StepResult:
    name: str
    status: str
    commands: list[list[str]] = field(default_factory=list)
    exit_codes: list[int] = field(default_factory=list)
    duration_s: float = 0.0
    log: str | None = None
    reason: str | None = None


@dataclass
class SnapshotInfo:
    path: str
    expected_sha256: str | None
    actual_sha256: str | None
    status: str  # ok | missing | mismatch | unknown


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_experiment(path: Path) -> dict:
    import yaml  # project dependency; imported lazily so --help works without it

    return yaml.safe_load((ROOT / path).read_text(encoding="utf-8")) or {}


def check_snapshot(experiment: dict) -> SnapshotInfo:
    snapshot = experiment.get("snapshot") or {}
    rel = snapshot.get("path")
    expected = snapshot.get("sha256")
    if not rel:
        return SnapshotInfo("", expected, None, "unknown")
    path = Path(rel) if Path(rel).is_absolute() else ROOT / rel
    if not path.is_file():
        return SnapshotInfo(rel, expected, None, "missing")
    actual = _sha256(path)
    status = "ok" if expected is None or actual == expected else "mismatch"
    return SnapshotInfo(rel, expected, actual, status)


def display(path: Path) -> str:
    """Path relative to the repository root when possible (for logs and the report)."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def git_commit() -> str | None:
    if os.environ.get("SQLGUARD_GIT_COMMIT"):
        return os.environ["SQLGUARD_GIT_COMMIT"]
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip() or None


def run_step(name: str, commands: list[list[str]], logs: Path) -> StepResult:
    """Run commands in order; stop at the first non-zero exit. Output is teed to a log."""
    log_path = logs / f"{name}.log"
    result = StepResult(name=name, status=PASSED, log=display(log_path))
    started = time.monotonic()
    print(f"\n==> [{name}]", flush=True)
    with log_path.open("w", encoding="utf-8") as log:
        for command in commands:
            print("    $ " + " ".join(command), flush=True)
            log.write("$ " + " ".join(command) + "\n")
            log.flush()
            proc = subprocess.Popen(
                command,
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env={**os.environ, "PYTHONUNBUFFERED": "1"},
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                sys.stdout.write("    " + line)
                log.write(line)
            code = proc.wait()
            result.commands.append(command)
            result.exit_codes.append(code)
            if code != 0:
                result.status = FAILED
                break
    result.duration_s = round(time.monotonic() - started, 2)
    print(f"<== [{name}] {result.status} ({result.duration_s}s)", flush=True)
    return result


def skipped(name: str, reason: str) -> StepResult:
    print(f"\n==> [{name}] skipped: {reason}", flush=True)
    return StepResult(name=name, status=SKIPPED, reason=reason)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python scripts/reproduce_d3.py",
        description="One-command reproduction of the SQLGuard D3/D4 checks.",
    )
    parser.add_argument("--experiment", type=Path, default=DEFAULT_EXPERIMENT)
    parser.add_argument(
        "--output",
        type=Path,
        help="new directory for logs and replay artifacts "
        "(default: artifacts/repro/<UTC timestamp>)",
    )
    parser.add_argument(
        "--artifacts",
        type=Path,
        nargs="+",
        default=[],
        metavar="DIR",
        help="stored experiment directories to re-score and summarize (no model call)",
    )
    parser.add_argument("--only", nargs="+", choices=STEP_NAMES, help="run only these steps")
    parser.add_argument(
        "--strict", action="store_true", help="treat a skipped step (e.g. no snapshot) as failure"
    )
    parser.add_argument("--keep-going", action="store_true", help="continue after a failed step")
    return parser


def plan_steps(
    args: argparse.Namespace, snapshot: SnapshotInfo, output: Path
) -> list[tuple[str, list[list[str]] | None, str | None]]:
    """Return (name, commands or None, skip reason) for every selected step."""
    py = sys.executable
    runner = [py, "-m", "evaluation.runner"]
    experiment = str(args.experiment)
    replay_out = output / "replay-smoke"
    no_snapshot = None
    if snapshot.status != "ok":
        no_snapshot = f"snapshot {snapshot.path or '?'} {snapshot.status}"
    # evaluation/tests always read the default experiment's snapshot, whatever --experiment says.
    default_snapshot = (
        snapshot
        if args.experiment == DEFAULT_EXPERIMENT
        else check_snapshot(read_experiment(DEFAULT_EXPERIMENT))
    )
    no_default_snapshot = None
    if default_snapshot.status != "ok":
        no_default_snapshot = f"snapshot {default_snapshot.path} {default_snapshot.status}"

    format_cmd = [py, "-m", "ruff", "format", "--check", "."]
    for item in FORMAT_EXCLUDES:
        format_cmd += ["--exclude", item]

    # Tasks and repetitions come from the experiment's `smoke` block.
    smoke = read_experiment(args.experiment).get("smoke") or {}
    replay_cmd = runner + [
        "run",
        "--experiment",
        experiment,
        "--adapter",
        "replay",
        "--output",
        str(replay_out),
        "--repetitions",
        str(smoke.get("repetitions", 1)),
    ]
    if smoke.get("tasks"):
        replay_cmd += ["--tasks", *smoke["tasks"]]

    steps: list[tuple[str, list[list[str]] | None, str | None]] = [
        ("lint", [[py, "-m", "ruff", "check", "."], format_cmd], None),
        ("unit-tests", [[py, "-m", "pytest", "-q", "-p", "no:cacheprovider"]], None),
        (
            "eval-tests",
            [[py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "evaluation/tests"]],
            no_default_snapshot,
        ),
        (
            "validate",
            [runner + ["validate", "--experiment", experiment, "--adapter", "replay"]],
            no_snapshot,
        ),
        ("replay", [replay_cmd], no_snapshot),
        ("summarize", [runner + ["summarize", "--input", str(replay_out)]], no_snapshot),
    ]

    stored: list[list[str]] = []
    for directory in args.artifacts:
        stored.append(runner + ["score", "--input", str(directory)])
        stored.append(runner + ["summarize", "--input", str(directory)])
    steps.append(("stored", stored or None, None if stored else "no --artifacts given"))

    if args.only:
        steps = [step for step in steps if step[0] in args.only]
    return steps


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    os.chdir(ROOT)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    output = args.output or Path("artifacts/repro") / stamp
    output = output if output.is_absolute() else ROOT / output
    if output.exists():
        print(f"output {output} already exists; choose a new directory", file=sys.stderr)
        return 2
    logs = output / "logs"
    try:
        logs.mkdir(parents=True)
    except PermissionError:
        print(
            f"cannot write {output}: in Docker, create artifacts/ on the host first and run "
            'with --user "$(id -u):$(id -g)" (see README)',
            file=sys.stderr,
        )
        return 2

    experiment = read_experiment(args.experiment)
    snapshot = check_snapshot(experiment)
    print(f"SQLGuard reproduction -> {display(output)}")
    print(f"snapshot: {snapshot.path} [{snapshot.status}]")
    if snapshot.status == "missing":
        print(
            "    place BIRD Mini-Dev financial.sqlite at that path (see README) "
            "to run the evaluation steps"
        )

    results: list[StepResult] = []
    halted = False
    for name, commands, reason in plan_steps(args, snapshot, output):
        if halted:
            results.append(skipped(name, "previous step failed"))
            continue
        if reason is not None or not commands:
            results.append(skipped(name, reason or "nothing to run"))
            continue
        result = run_step(name, commands, logs)
        results.append(result)
        if result.status == FAILED and not args.keep_going:
            halted = True

    failed = [r.name for r in results if r.status == FAILED]
    skips = [r.name for r in results if r.status == SKIPPED and r.name != "stored"]
    if failed or (args.strict and skips):
        verdict = "failed"
    elif skips:
        verdict = "partial"
    else:
        verdict = "passed"

    report = {
        "schema_version": "sqlguard-repro-0.1",
        "verdict": verdict,
        "started_utc": stamp,
        "git_commit": git_commit(),
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "platform": platform.platform(),
        "experiment": str(args.experiment),
        "snapshot": asdict(snapshot),
        "strict": args.strict,
        "evidence_note": "replay is the harness self-test; no LLM was called",
        "steps": [asdict(r) for r in results],
    }
    (output / "reproduce.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\nSummary")
    for r in results:
        detail = f" ({r.reason})" if r.reason else f" {r.duration_s}s"
        print(f"  {r.status:<8} {r.name}{detail}")
    print(f"verdict: {verdict.upper()}  report: {display(output / 'reproduce.json')}")
    return 1 if verdict == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
