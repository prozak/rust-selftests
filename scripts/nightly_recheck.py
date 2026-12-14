#!/usr/bin/env python3
"""Re-prove alone the objects whose nightly proof verdict moved between two
non-proof verdicts, and say whether the move was load or a real change.

    nightly_recheck.py RUN_DIR [--runs 3] [--proof-timeout 180] [--max-objects 10]

Meant to run right after `make ci-nightly` has finished (scripts/nightly-run.sh
does). The candidates are the `proof_changes` rows of RUN_DIR/summary.json
that nightly_report.nonproof_move() keeps out of the main finding (BAIL,
TIMEOUT, UNKNOWN, NOPROGS on both sides). Each one is proved --runs times,
one object and one run at a time, exactly as ci_nightly.py's prove() does it
(same check.py command, environment, wall limit and classification), logging
to RUN_DIR/recheck/<name>.<k>.log. The conclusion per object:

    load-dependent  every solo verdict is the baseline (`before`) verdict
    changed         every solo verdict is the nightly (`after`) verdict:
                    the baseline row is stale
    unstable-alone  the solo verdicts disagree with each other
    other           the solo verdicts agree on a third verdict

RUN_DIR/recheck.json holds {"objects": [{name, before, after, runs:
[{verdict, seconds}], conclusion}], "not_rechecked": [names]}; it is rewritten
after every object. Nothing outside RUN_DIR is written, no baseline either.
Refuses to start (exit 2) while equiv/guard.py or equiv/check.py runs or
another process holds nightly/.lock, which it then holds itself.
"""
import argparse
import fcntl
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "equiv"))
sys.path.insert(0, str(REPO / "scripts"))
import guard  # noqa: E402
import paths  # noqa: E402
import qemu_gate  # noqa: E402
from nightly_report import nonproof_move  # noqa: E402

LOCK = REPO / "nightly" / ".lock"
# The bracket keeps the pattern from matching a command line that quotes it.
PROVER_RE = r"equiv/[g]uard\.py|equiv/[c]heck\.py"
SOLVER_MS = "30000"  # ci_nightly.py's prove()


def candidates(summary):
    """The proof_changes rows of SUMMARY that moved between non-proof verdicts."""
    return [row for row in summary.get("proof_changes") or [] if nonproof_move(row)]


def conclusion(before, after, verdicts):
    """What the solo VERDICTS say about a move from BEFORE to AFTER."""
    if len(set(verdicts)) != 1:
        return "unstable-alone"
    if verdicts[0] == before:
        return "load-dependent"
    if verdicts[0] == after:
        return "changed"
    return "other"


def prove(name, log, env, timeout):
    """(verdict, wall seconds) of one check.py run, classified as ci_nightly.py does."""
    start = time.monotonic()
    rc = qemu_gate.run([sys.executable, "-u", "equiv/check.py", *guard.check_args(name),
                        "--timeout", SOLVER_MS],
                       log, env, timeout)
    seconds = round(time.monotonic() - start, 1)
    verdict, _ = guard.classify(log.read_text(errors="replace"), rc)
    if rc == 124 and verdict != "INEQUIV":
        verdict = "TIMEOUT"
    return verdict, seconds


def prover_running():
    return subprocess.run(["pgrep", "-f", PROVER_RE], stdout=subprocess.DEVNULL).returncode == 0


def hold_lock(path):
    """The open lock file, held; None when it does not exist (held by no one,
    and not created here). Raises BlockingIOError when someone holds it."""
    try:
        lock = path.open("r")
    except FileNotFoundError:
        return None
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        lock.close()
        raise
    return lock


def save(run_dir, objects, not_rechecked):
    temporary = run_dir / "recheck.json.tmp"
    temporary.write_text(json.dumps(dict(objects=objects, not_rechecked=not_rechecked),
                                    indent=2) + "\n")
    temporary.replace(run_dir / "recheck.json")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("run_dir", type=Path, help="a finished nightly run's output directory")
    ap.add_argument("--runs", type=int, default=3, help="solo proofs per object")
    ap.add_argument("--proof-timeout", type=int, default=180, help="wall seconds per proof")
    ap.add_argument("--max-objects", type=int, default=10,
                    help="objects to recheck; the rest are recorded as not rechecked")
    args = ap.parse_args(argv)
    if min(args.runs, args.proof_timeout, args.max_objects) <= 0:
        ap.error("--runs, --proof-timeout and --max-objects must be positive")
    run_dir = args.run_dir.resolve()
    try:
        summary = json.loads((run_dir / "summary.json").read_text())
    except (OSError, ValueError) as exc:
        print(f"nightly-recheck: cannot read {run_dir / 'summary.json'}: {exc}", file=sys.stderr)
        return 2
    rows = candidates(summary)
    if not rows:
        print("nightly-recheck: nothing to recheck")
        return 0
    if prover_running():
        print("nightly-recheck: the prover is running (equiv/guard.py or equiv/check.py); "
              "not rechecking", file=sys.stderr)
        return 2
    try:
        lock = hold_lock(LOCK)  # noqa: F841 (held until exit)
    except BlockingIOError:
        print(f"nightly-recheck: {LOCK} is held (a gate or nightly run); not rechecking",
              file=sys.stderr)
        return 2
    env = qemu_gate.make_env(REPO, Path(paths.KERNEL_SRC).resolve(),
                             Path(guard.DEFAULT_C_DIR).resolve(),
                             lambda m: ap.error(f"nightly-recheck {m}"))
    names = [row["name"] for row in rows]
    objects = []
    handlers = {sig: signal.signal(sig, qemu_gate.interrupted)
                for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for row in rows[:args.max_objects]:
            name = row["name"]
            runs = []
            for k in range(1, args.runs + 1):
                verdict, seconds = prove(name, run_dir / "recheck" / f"{name}.{k}.log",
                                         env, args.proof_timeout)
                runs.append(dict(verdict=verdict, seconds=seconds))
            verdicts = [r["verdict"] for r in runs]
            objects.append(dict(name=name, before=row["before"], after=row["after"],
                                runs=runs, conclusion=conclusion(row["before"], row["after"],
                                                                 verdicts)))
            save(run_dir, objects, names[len(objects):])
            solo = ", ".join(f"{r['verdict']} {r['seconds']:g}s" for r in runs)
            print(f"nightly-recheck: {name} {row['before']} -> {row['after']}: solo {solo}: "
                  f"{objects[-1]['conclusion']}", flush=True)
    except KeyboardInterrupt:
        save(run_dir, objects, names[len(objects):])
        print("nightly-recheck: interrupted", file=sys.stderr)
        return 130
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    for name in names[len(objects):]:
        print(f"nightly-recheck: {name}: not rechecked (over --max-objects {args.max_objects})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
