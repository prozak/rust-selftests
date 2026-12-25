#!/usr/bin/env python3
"""Fresh whole-stack validation on the pinned QEMU stack; never reseeds baselines."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import time

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "equiv"))
sys.path.insert(0, str(REPO / "scripts"))
import guard  # noqa: E402
import paths  # noqa: E402
import qemu_gate  # noqa: E402
# The gate machinery lives in qemu_gate; these names stay here for the
# callers (and tests) that reach them through this module.
from qemu_gate import CANCELLED, CHILDREN, interrupted, run, runtime_result, stop_children  # noqa: E402,F401

C_DIR = Path(guard.DEFAULT_C_DIR).resolve()
KERNEL = Path(paths.KERNEL_SRC).resolve()
GOOD = {"EQUIV", "WAIVED-EQUIV"}
FAILING = {"INEQUIV", "ERROR"}


def read_baseline(text):
    rows = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, c, r, t, verdict, detail = line.split("\t", 5)
        if name in rows:
            raise ValueError(f"duplicate baseline row: {name}")
        rows[name] = dict(c=c, r=r, t=t, verdict=verdict, detail=detail)
    return rows


def flat(text):
    """TEXT as one field of a baseline file: no tab, no newline."""
    return (text or "").replace("\t", " ").replace("\n", " ")


def detail_changed(old, new):
    """Whether proof rows OLD and NEW, of one verdict, differ in their detail.
    The detail of a non-proof verdict (BAIL, TIMEOUT, UNKNOWN, NOPROGS) is
    not compared: how many programs a proof got through before it stopped
    moves with machine load as the verdict word does, and every move among
    those verdicts goes to the unstable-verdict issue (nightly_report.py)."""
    return (old.get("verdict") not in guard.NONPROOF
            and flat(old.get("detail")) != flat(new.get("detail")))


def proof_diff(before, after):
    """The objects whose proof verdict, or detail (detail_changed), differs."""
    changes = []
    for name in sorted(before.keys() | after.keys()):
        old_row, new_row = before.get(name), after.get(name)
        old = (old_row or {}).get("verdict")
        new = (new_row or {}).get("verdict")
        if old != new or (old_row and new_row and detail_changed(old_row, new_row)):
            changes.append(dict(
                name=name, before=old, after=new,
                regression=old in GOOD and new not in GOOD,
                before_detail=None if old_row is None else flat(old_row.get("detail")),
                after_detail=None if new_row is None else flat(new_row.get("detail"))))
    return changes


def subtests(summary):
    """A test_progs summary without its SKIPPED count, which the timer tests
    change from run to run (one subtest skipped on some nights, not on
    others), so the passed and failed counts are what is compared."""
    return re.sub(r",\s*\d+ SKIPPED", "", summary or "").strip()


def runtime_changed(old, new):
    """Whether gate row NEW differs from baseline row OLD (None: no row): in
    its verdict or, for a PASS, in the counts of its summary (subtests)."""
    old = old or {}
    if old.get("verdict") != new["verdict"]:
        return True
    return new["verdict"] == "PASS" and subtests(old.get("summary")) != subtests(new.get("summary"))


def runtime_diff(before, after):
    """The objects of AFTER whose gate row differs from BEFORE's (runtime_changed)."""
    return [dict(name=name, before=(before.get(name) or {}).get("verdict"), after=row["verdict"],
                 before_summary=(before.get(name) or {}).get("summary"),
                 after_summary=row.get("summary"))
            for name, row in after.items() if runtime_changed(before.get(name), row)]


def pristine(tree=None):
    qemu_gate.pristine(tree or C_DIR)


def counts(rows):
    return dict(sorted(Counter(row["verdict"] for row in rows.values()).items()))


def save_report(out, report):
    def write(name, text):
        temporary = out / (name + ".tmp")
        temporary.write_text(text)
        temporary.replace(out / name)

    write("summary.json", json.dumps(report, indent=2) + "\n")
    lines = ["# Nightly validation", "", f"Status: **{report['status']}**", "",
             f"Commit: `{report['commit']}`; kernel pin: `{report['kernel_pin']}`.",
             f"Expected objects: {len(report['names'])}.", "",
             "Verifier acceptance/rejection is checked by the QEMU consumers.",
             "PASS can include skipped assertions and sibling C programs; inspect the logs.",
             "Existing known-bad-tests exclusions are copied alongside this report.", "",
             "## Stages", "", "| Stage | Exit | Seconds |", "|---|---:|---:|"]
    for stage in report["stages"]:
        lines.append(f"| {stage['name']} | {stage['exit']} | {stage['seconds']} |")
    for title, key in [("Proof", "proof"), ("Runtime", "runtime")]:
        lines += ["", f"## {title}", "",
                  f"Completed: {len(report[key])}/{len(report['names'])} objects.",
                  "", str(counts(report[key]))]
    lines += ["", "## Runtime failures and missing oracles", "",
              "| Object | Rust | C | Summary |", "|---|---|---|---|"]
    for name, row in report["runtime"].items():
        if row["verdict"] != "PASS":
            note = row["summary"].replace("|", "\\|")
            lines.append(f"| {name} | {row['verdict']} | {row['c_verdict']} | {note} |")
    def cell(value):
        return str(value or "").replace("|", "\\|")

    lines += ["", "## Proof verdict and detail changes", "",
              "| Object | Before | After | Regression | Detail before | Detail after |",
              "|---|---|---|---|---|---|"]
    for row in report["proof_changes"]:
        lines.append(f"| {row['name']} | {row['before']} | {row['after']} | {row['regression']} "
                     f"| {cell(row.get('before_detail'))} | {cell(row.get('after_detail'))} |")
    lines += ["", "## Runtime verdict and summary changes", "",
              "| Object | Before | After | Summary before | Summary after |", "|---|---|---|---|---|"]
    for row in report.get("runtime_changes", []):
        lines.append(f"| {row['name']} | {row['before']} | {row['after']} "
                     f"| {cell(row.get('before_summary'))} | {cell(row.get('after_summary'))} |")
    if report.get("error"):
        lines += ["", "## Error", "", report["error"]]
    write("REPORT.md", "\n".join(lines) + "\n")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=REPO)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--jobs", type=int, choices=range(1, 9), default=8)
    ap.add_argument("--build-jobs", type=int, choices=range(1, 9), default=4)
    ap.add_argument("--proof-timeout", type=int, default=180)
    ap.add_argument("--runtime-timeout", type=int, default=1200)
    ap.add_argument("--gate-workers", type=int, choices=range(1, 9), default=1,
                    help="QEMU gate VMs at once; 1 runs serially in the "
                         "shared selftests output")
    ap.add_argument("--gate-mode", choices=("overlay", "copy"), default="overlay",
                    help="with --gate-workers > 1: each worker writes into a "
                         "private overlay over the shared output "
                         "(scripts/gate-overlay.sh, ~40 MB per object), or into "
                         "its own trimmed copy of it (scripts/gate-workers.sh, "
                         "~0.7 GB per worker; for hosts without unprivileged "
                         "user namespaces)")
    args = ap.parse_args(argv)
    if min(args.proof_timeout, args.runtime_timeout) <= 0:
        ap.error("timeouts must be positive")
    # The checker and codegen read modules from equiv/paths.py's directories.
    # Every stage gets those same values; reject an environment where the
    # kernel-derived paths point at a different tree than KERNEL_SRC.
    env = qemu_gate.make_env(REPO, KERNEL, C_DIR, lambda m: ap.error(f"nightly {m}"))
    nightly = REPO / "nightly"
    nightly.mkdir(exist_ok=True)
    locks = qemu_gate.take_locks([nightly / ".lock", C_DIR / ".ci-nightly.lock"], ap.error)  # noqa: F841
    out = (args.out or nightly / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")).resolve()
    out.mkdir(parents=True, exist_ok=False)
    names = qemu_gate.corpus_names(REPO)
    if not names:
        ap.error("empty translation corpus")
    report = dict(status="RUNNING", commit=git("rev-parse", "HEAD").decode().strip(),
                  kernel_pin=(REPO / "kernel-commit").read_text().strip(), names=names,
                  stages=[], proof={}, runtime={}, proof_changes=[],
                  configuration=dict(jobs=args.jobs, build_jobs=args.build_jobs,
                                     proof_timeout=args.proof_timeout, solver_ms=30000,
                                     runtime_timeout=args.runtime_timeout,
                                     gate_workers=args.gate_workers,
                                     gate_mode=args.gate_mode,
                                     qemu_cpus=env["QEMU_CPUS"]))
    print(f"nightly: {out} ({len(names)} objects)", flush=True)
    before_text = git("show", "HEAD:equiv/results/baseline.tsv").decode()
    before = read_baseline(before_text)
    (out / "baseline-before.tsv").write_text(before_text)
    (out / "source.diff").write_bytes(git("diff", "HEAD", "--binary"))
    (out / "source-status.txt").write_bytes(git("status", "--short"))
    # Include uncommitted/new source files too; a git diff alone omits them.
    with tarfile.open(out / "sources.tar.gz", "w:gz") as archive:
        for directory in ("progs", "scripts", "equiv", "codegen", "bpf-rs-core"):
            for path in sorted((REPO / directory).rglob("*")):
                if path.is_file() and (path.suffix in {".rs", ".py", ".sh", ".toml"}
                                       or path.name in {"waivers.tsv", "known-bad-tests", "qemu-test-progs"}):
                    archive.add(path, arcname=str(path.relative_to(REPO)))
        for name in ("Makefile", "kernel-commit"):
            if (REPO / name).is_file():
                archive.add(REPO / name, arcname=name)
    old_runtime = git("show", "HEAD:qemu/gate/baseline.tsv").decode()
    (out / "runtime-before.tsv").write_text(old_runtime)
    (out / "known-bad-tests").write_bytes((REPO / "scripts/known-bad-tests").read_bytes())
    old_rows = qemu_gate.parse_baseline(old_runtime)
    old_gate = {name: row["verdict"] for name, row in old_rows.items()}
    make = ["make", "--no-print-directory"]
    failed = False
    runtime_failed = False

    def stage(name, command, timeout=None, stage_env=None):
        print(f"nightly: {name}", flush=True)
        start = time.monotonic()
        rc = run(command, out / f"{name}.log", stage_env or env, timeout)
        report["stages"].append(dict(name=name, exit=rc, seconds=round(time.monotonic() - start, 1)))
        save_report(out, report)
        return rc

    def require(name, command):
        if stage(name, command):
            raise RuntimeError(f"{name} failed; see {name}.log")

    def record(name, row):
        # Called by the gate under its own lock.
        nonlocal runtime_failed
        report["runtime"][name] = row
        # A lost PASS, or a PASS whose passed/failed counts moved.
        runtime_failed |= row["verdict"] == "FAIL" or (
            old_gate.get(name) == "PASS" and runtime_changed(old_rows.get(name), row))
        print(f"runtime [{len(report['runtime'])}/{len(names)}] {name}: "
              f"{row['verdict']}; restore exit {row['c_exit']}", flush=True)
        save_report(out, report)

    gate = qemu_gate.Gate(run=run, env=env, log_dir=out / "runtime",
                          timeout=args.runtime_timeout, base=out, on_row=record,
                          spawn=qemu_gate.spawn, repo=REPO)
    handlers = {sig: signal.signal(sig, interrupted)
                for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        require("restore-before", make + ["restore-all"])
        pristine()
        require("kernel-pin", make + ["check-kernel-commit"])
        require("ci-fast", make + ["ci-fast"])
        require("rebuild", make + ["-B", f"-j{args.build_jobs}", "all"])
        require("translint", [sys.executable, "scripts/translint.py"])
        pristine()
        objects = {}     # name -> (C object, Rust object); a variant: idiomatic/<n>
        for n in names:
            _key, c_name, rust_obj = qemu_gate.split_name(n, REPO)
            objects[n] = (C_DIR / f"{c_name}.bpf.o", rust_obj)
        missing = [n for n in names if not objects[n][0].is_file()
                   or not objects[n][1].is_file()]
        if missing:
            raise RuntimeError("missing objects: " + ", ".join(missing))
        thash = guard.tool_hash()
        hashes = {n: dict(c=guard.md5(objects[n][0]), r=guard.md5(objects[n][1]), t=thash)
                  for n in names}
        (out / "object-hashes.json").write_text(json.dumps(hashes, indent=2) + "\n")
        # Preserve tool versions and kernel/module identities with the reports.
        require("toolchain", ["bash", "-ec", 'rustc --version; "$LLVM_PREFIX/bin/llc" --version; git -C "$KERNEL_SRC" rev-parse HEAD'])
        inputs = [KERNEL / "vmlinux", Path(env["QEMU_KERNEL"]),
                  REPO / "bld/vmlinux.btf", *C_DIR.glob("*.ko")]
        (out / "kernel-hashes.json").write_text(json.dumps(
            {str(p): guard.md5(p) for p in inputs if p.exists()}, indent=2) + "\n")
        ehash = qemu_gate.env_hash(REPO, KERNEL, C_DIR, env)

        def prove(name):
            log = out / "proof" / f"{name}.log"
            rc = run([sys.executable, "-u", "equiv/check.py",
                      *guard.check_args(name, str(C_DIR), str(REPO)), "--timeout", "30000"],
                     log, env, args.proof_timeout)
            verdict, detail = guard.classify(log.read_text(errors="replace"), rc)
            if rc == 124 and verdict != "INEQUIV":
                verdict, detail = "TIMEOUT", f"killed after {args.proof_timeout}s"
            return dict(**hashes[name], verdict=verdict, detail=detail, exit=rc)

        print("nightly: fresh proof sweep", flush=True)
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = {pool.submit(prove, n): n for n in names}
            for future in as_completed(futures):
                name = futures[future]
                row = report["proof"][name] = future.result()
                print(f"proof [{len(report['proof'])}/{len(names)}] {name}: {row['verdict']}", flush=True)
                save_report(out, report)
        report["proof_changes"] = proof_diff(before, report["proof"])
        # An INEQUIV or ERROR fails the night only when it differs from its
        # baseline row in verdict or detail: the known ones (#80) do not.
        failed |= any(r["after"] in FAILING for r in report["proof_changes"])
        failed |= any(r["regression"] for r in report["proof_changes"])
        report["stages"].append(dict(name="proof", exit=int(failed), seconds=round(time.monotonic() - start, 1)))
        with (out / "baseline-after.tsv").open("w") as f:
            f.write("# name\tc_md5\trust_md5\ttool_md5\tverdict\tdetail\n")
            for name, row in sorted(report["proof"].items()):
                detail = flat(row["detail"])
                f.write(f"{name}\t{row['c']}\t{row['r']}\t{row['t']}\t{row['verdict']}\t{detail}\n")
        (out / "proof-diff.json").write_text(json.dumps(report["proof_changes"], indent=2) + "\n")

        # Each object: swap the Rust object in and run its consumers, then
        # get back to the C object, running the tests again (the oracle) only
        # when the Rust run failed. Serially that means swapping the C object
        # back into the shared output and rebuilding. With --gate-workers N,
        # N objects run at once: in overlay mode each run writes into a fresh
        # private layer and the shared output is never touched, so going back
        # to C costs nothing; in copy mode each worker owns a trimmed copy.
        # Objects named in scripts/gate-serial run afterwards, alone and in
        # the shared tree.
        gate_root = Path(paths.BUILD_DIR).resolve() / "gate"
        if args.gate_workers > 1 and args.gate_mode == "overlay":
            workers = qemu_gate.overlay_envs(env, gate_root, args.gate_workers)
        elif args.gate_workers > 1:
            require("gate-workers", ["scripts/gate-workers.sh", str(args.gate_workers)])
            workers = [dict(env, SELFTESTS_OUTPUT=str(gate_root / f"w{k}" / C_DIR.name))
                       for k in range(1, args.gate_workers + 1)]
        else:
            workers = [env]
        serial = qemu_gate.read_serial(REPO / "scripts/gate-serial")
        print(f"nightly: QEMU verifier/runtime gate, {len(workers)} worker(s)", flush=True)
        start = time.monotonic()
        gate.run_all(names, workers, serial, qemu_gate.recorded_seconds(old_rows))
        failed |= runtime_failed
        report["stages"].append(dict(name="qemu-verifier-runtime", exit=int(runtime_failed), seconds=round(time.monotonic() - start, 1)))
        report["runtime_changes"] = runtime_diff(old_rows, report["runtime"])
        # This run's verdicts in the gate baseline's format: gate.py --reseed
        # takes them over once they are reviewed. The committed baseline is
        # never written here.
        qemu_gate.save_baseline(out / "runtime-after.tsv", {
            n: qemu_gate.baseline_row(hashes[n]["r"], hashes[n]["c"], ehash, r)
            for n, r in report["runtime"].items()})
        require("restore-before-codegen", make + ["restore-all"])
        pristine()
        if any(guard.md5(objects[n][0]) != h["c"]
               or guard.md5(objects[n][1]) != h["r"] for n, h in hashes.items()):
            raise RuntimeError("objects changed after proof; codegen evidence would be stale")
        failed |= bool(stage("codegen", [sys.executable, "codegen/compare.py",
                                       "--baseline", str(out / "baseline-after.tsv"),
                                       "--out", str(out / "codegen.md"), "--tsv", str(out / "codegen.tsv")]))
        report["status"] = "FAIL" if failed else "PASS"
    except (Exception, KeyboardInterrupt) as exc:
        report["status"] = "INTERRUPTED" if isinstance(exc, KeyboardInterrupt) else "ERROR"
        report["error"] = str(exc) or "interrupted"
        failed = True
    finally:
        # A second interrupt must not interrupt recovery of the shared C tree.
        for sig in handlers:
            signal.signal(sig, signal.SIG_IGN)
        stop_children()
        CANCELLED.clear()

        def cleanup_error(message):
            nonlocal failed
            report["error"] = "; ".join(filter(None, [report.get("error"), message]))
            report["status"] = "ERROR"
            failed = True

        def cleanup_stage(name, command, timeout=None, stage_env=None):
            # Failure to launch/rebuild one recovery command must not skip the
            # final object restoration (or leave a PASS report on disk).
            try:
                if stage(name, command, timeout, stage_env):
                    cleanup_error(f"{name} failed; see {name}.log")
            except Exception as exc:
                cleanup_error(f"{name}: {exc}")

        try:
            # Restore derived skeletons/test_progs for an interrupted swap.
            # Worker trees are private copies, refreshed by gate-workers.sh
            # on the next run; only the shared tree's object needs restoring.
            for name in gate.active_in_shared_tree():
                cleanup_stage("restore-active", ["scripts/swap-and-test.sh", name, "c"],
                              args.runtime_timeout, dict(env, SWAP_ONLY="1"))
            cleanup_stage("restore-final", make + ["restore-all"])
            try:
                pristine()
            except Exception as exc:
                cleanup_error(str(exc))
            save_report(out, report)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    print(f"nightly: {report['status']} — {out / 'REPORT.md'}", flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
