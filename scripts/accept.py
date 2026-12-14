#!/usr/bin/env python3
"""May this change be proposed as a pull request? Exit 0 = yes.

Usage: scripts/accept.sh [--base REF] [--check-only] [--allow-no-oracle] NAME...

BASE is the merge base of REF (default origin/main) and HEAD. The checks,
all collected (a protected-file failure skips 3 to 5):

  1. protected  no path matching scripts/protected-files (read from BASE)
                has other content in the working tree than at BASE;
  2. baseline   no row of a name outside NAME... changed, appeared or
                disappeared in either baseline, no NAME row disappeared;
  3. run        (not with --check-only) make ci-fast, the objects, translint
                with 0 errors, scripts/gate.py, then equiv/guard.py; a NAME
                row that differs from BASE is dropped first, so its verdict
                comes from this run and not from a row written by hand;
  4. freshness  both rows of a NAME describe the current bld/NAME.bpf.o,
                and that object is not the C object;
  5. verdicts   gate: PASS stays PASS, a new name is PASS (NO-ORACLE with
                --allow-no-oracle), never FAIL; prover: EQUIV stays EQUIV,
                nothing becomes INEQUIV or ERROR.

Prints a markdown report. Exit 1 = rejected, 2 = usage. Run logs go to
$BUILD_DIR/accept/.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "equiv"))
sys.path.insert(0, str(REPO / "scripts"))
import ci_nightly  # noqa: E402
import guard  # noqa: E402
import paths  # noqa: E402
import qemu_gate  # noqa: E402

GATE_BASELINE = "qemu/gate/baseline.tsv"
PROOF_BASELINE = "equiv/results/baseline.tsv"
PROTECTED = "scripts/protected-files"
# Protected whatever the list says; exempt only while BASE predates the tool.
SELF_FILES = (PROTECTED, "scripts/accept.py", "scripts/accept.sh")
LOCK_HELD = "another gate or nightly run holds"
BAD_PROOF = ("INEQUIV", "ERROR")


# ---- pure checks (equiv/tests/test_accept.py) ---------------------------

def read_patterns(text):
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def glob_regex(pattern):
    """`*` and `?` within one path component, `**` across components."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def is_protected(path, patterns):
    return any(glob_regex(p).fullmatch(path) for p in patterns)


def protected_changes(base, now, patterns, exempt=()):
    """Protected paths whose blob differs; base/now map path -> blob id
    (a path absent from one side was added or deleted)."""
    return sorted(p for p in base.keys() | now.keys()
                  if p not in exempt and is_protected(p, patterns)
                  and base.get(p) != now.get(p))


def discipline(label, before, after, names):
    """Rows outside `names` must be untouched; NAME rows must not vanish."""
    failures = []
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        if name in names:
            if old is not None and new is None:
                failures.append(f"{label}: the row of {name} disappeared")
        elif old is None:
            failures.append(f"{label}: a row for {name} (not named) appeared")
        elif new is None:
            failures.append(f"{label}: the row of {name} (not named) disappeared")
        elif old != new:
            fields = ", ".join(k for k in sorted(old.keys() | new.keys())
                               if old.get(k) != new.get(k))
            failures.append(f"{label}: the row of {name} (not named) changed ({fields})")
    return failures


def freshness(names, gate_rows, proof_rows, md5s):
    """md5s: name -> md5 of bld/NAME.bpf.o, None when it does not exist."""
    failures = []
    for name in names:
        md5 = md5s.get(name)
        if md5 is None:
            failures.append(f"freshness: bld/{name}.bpf.o does not exist")
            continue
        for label, rows in (("gate", gate_rows), ("prover", proof_rows)):
            row = rows.get(name)
            if row is None:
                failures.append(f"freshness: {name} has no {label} row")
                continue
            if row["r"] != md5:
                failures.append(f"freshness: the {label} row of {name} is for Rust md5 "
                                f"{row['r']}, bld/{name}.bpf.o is {md5}")
            if row["r"] == row["c"]:
                failures.append(f"freshness: the {label} row of {name} judges the C "
                                f"object against itself (Rust md5 == C md5)")
    return failures


def gate_verdicts(names, before, after, allow_no_oracle=False):
    failures = []
    for name in names:
        old = before.get(name, {}).get("verdict")
        new = after.get(name, {}).get("verdict")
        if new is None:
            failures.append(f"verdicts: {name} has no gate verdict")
        elif new == "FAIL":
            failures.append(f"verdicts: {name} gate FAIL ({after[name]['summary']})")
        elif old == "PASS" and new != "PASS":
            failures.append(f"verdicts: {name} gate PASS -> {new}")
        elif old is None and new != "PASS" and not (new == "NO-ORACLE" and allow_no_oracle):
            hint = " (pass --allow-no-oracle if no prog_test consumes it)" \
                if new == "NO-ORACLE" else ""
            failures.append(f"verdicts: {name} is new and gate {new}{hint}")
    return failures


def proof_verdicts(names, before, after):
    failures = []
    for name in names:
        old = before.get(name, {}).get("verdict")
        new = after.get(name, {}).get("verdict")
        detail = after.get(name, {}).get("detail", "")
        if new is None:
            failures.append(f"verdicts: {name} has no prover verdict")
        elif old in guard.GOOD and new not in guard.GOOD:
            failures.append(f"verdicts: {name} prover {old} -> {new} ({detail})")
        elif new in BAD_PROOF and new != old:
            was = f"{old} -> " if old else "new, "
            failures.append(f"verdicts: {name} prover {was}{new} ({detail})")
    return failures


def changed_rows(base, now, names):
    """NAMEs whose row differs from BASE's (or is new): their verdict must
    come from a fresh run, not from the row as found."""
    return [n for n in names if n in now and now[n] != base.get(n)]


def drop_rows(text, names):
    names = set(names)
    return "".join(line for line in text.splitlines(keepends=True)
                   if line.startswith("#") or line.split("\t", 1)[0] not in names)


def report(names, gate, proof, failures, header):
    """gate/proof: (before rows, after rows)."""
    def verdict(rows, name):
        return rows.get(name, {}).get("verdict", "-")

    lines = [f"# accept: {'REJECT' if failures else 'ACCEPT'}", "", *header, "",
             "| name | gate before | gate after | prover before | prover after |",
             "|---|---|---|---|---|"]
    for name in names:
        lines.append(f"| {name} | {verdict(gate[0], name)} | {verdict(gate[1], name)} | "
                     f"{verdict(proof[0], name)} | {verdict(proof[1], name)} |")
    if failures:
        lines += ["", "## Failed checks", ""] + [f"- {f}" for f in failures]
    return "\n".join(lines) + "\n"


# ---- the repository ------------------------------------------------------

def git(*args):
    return subprocess.run(["git", *args], cwd=REPO, check=True,
                          capture_output=True).stdout.decode()


def base_blobs(base):
    blobs = {}
    for entry in git("ls-tree", "-r", "-z", base).split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            blobs[path] = meta.split()[2]
    return blobs


def work_blobs(candidates):
    """Blob ids of the working-tree files among candidates, hashed from
    their content (an index flag such as assume-unchanged cannot hide an
    edit)."""
    present = sorted(p for p in candidates if (REPO / p).is_file())
    blobs = {}
    for i in range(0, len(present), 200):
        chunk = present[i:i + 200]
        blobs.update(zip(chunk, git("hash-object", "--", *chunk).split()))
    return blobs


def show(base, path):
    try:
        return git("show", f"{base}:{path}")
    except subprocess.CalledProcessError:
        return None


def baselines():
    return (qemu_gate.parse_baseline((REPO / GATE_BASELINE).read_text()),
            ci_nightly.read_baseline((REPO / PROOF_BASELINE).read_text()))


def run(argv, log):
    """Run with output to log; (exit status, output)."""
    log.parent.mkdir(parents=True, exist_ok=True)
    p = subprocess.run(argv, cwd=REPO, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode(errors="replace")
    log.write_text("$ " + " ".join(map(str, argv)) + "\n" + out)
    return p.returncode, out


def last_line(out):
    lines = [line for line in out.splitlines() if line.strip()]
    return lines[-1].strip() if lines else ""


def run_checks(names, gate_base, proof_base, logs):
    """Step 3: failures, in order; the judges run one after the other."""
    failures = []
    rc, out = run(["make", "--no-print-directory", "ci-fast"], logs / "ci-fast.log")
    if rc:
        failures.append(f"run: make ci-fast exited {rc} ({logs / 'ci-fast.log'})")
    built = True
    for name in names:
        log = logs / f"build-{name}.log"
        rc, out = run(["make", "--no-print-directory", str(REPO / "bld" / f"{name}.bpf.o")], log)
        if rc:
            built = False
            failures.append(f"run: building {name} exited {rc} ({log})")
    rc, out = run(["python3", "scripts/translint.py", *names], logs / "translint.log")
    counted = re.search(r"^(\d+) error\(s\)", out, re.M)
    if rc or not counted or counted.group(1) != "0":
        errors = [line.strip() for line in out.splitlines() if line.lstrip().startswith("ERROR")]
        failures.append(f"run: translint exited {rc}, "
                        f"{counted.group(1) if counted else 'unknown'} error(s) "
                        f"({logs / 'translint.log'})" + "".join(f"; {e}" for e in errors[:5]))
    if not built:
        failures.append("run: gate and prover skipped: an object did not build")
        return failures

    # Rows that differ from BASE are dropped so that the judges re-run those
    # names instead of trusting the row. A refusal (exit 2) writes nothing,
    # so the files are put back as they were.
    gate_now, proof_now = baselines()
    gate_text = (REPO / GATE_BASELINE).read_text()
    proof_text = (REPO / PROOF_BASELINE).read_text()
    redo_gate = changed_rows(gate_base, gate_now, names)
    redo_proof = changed_rows(proof_base, proof_now, names)
    if redo_gate:
        (REPO / GATE_BASELINE).write_text(drop_rows(gate_text, redo_gate))
    rc, out = run([sys.executable, "scripts/gate.py", "--workers", "8", *names], logs / "gate.log")
    if rc == 2:
        (REPO / GATE_BASELINE).write_text(gate_text)
    if rc == 2 and LOCK_HELD in out:
        failures.append(f"run: gate.py did not start: {last_line(out)}")
        failures.append("run: prover skipped: a gate or nightly run holds the lock")
        return failures
    if rc:
        failures.append(f"run: gate.py exited {rc}: {last_line(out)} ({logs / 'gate.log'})")

    if redo_proof:
        (REPO / PROOF_BASELINE).write_text(drop_rows(proof_text, redo_proof))
    rc, out = run([sys.executable, "equiv/guard.py", "--jobs", "8", *names], logs / "guard.log")
    # Exit 1 is an INEQUIV, which the verdict check judges against BASE.
    if rc == 2:
        (REPO / PROOF_BASELINE).write_text(proof_text)
    if rc not in (0, 1):
        failures.append(f"run: guard.py exited {rc}: {last_line(out)} ({logs / 'guard.log'})")
    return failures


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("names", nargs="+", metavar="NAME")
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--check-only", action="store_true",
                    help="judge the baselines as they are; run nothing")
    ap.add_argument("--allow-no-oracle", action="store_true",
                    help="a new translation may be gate NO-ORACLE")
    args = ap.parse_args(argv)
    names = list(dict.fromkeys(args.names))
    unknown = [n for n in names if not (REPO / "progs" / f"{n}.rs").is_file()]
    if unknown:
        ap.error("no such translation: " + ", ".join(unknown))
    try:
        base = git("merge-base", args.base, "HEAD").strip()
    except subprocess.CalledProcessError as exc:
        ap.error(f"no merge base of {args.base} and HEAD: {exc.stderr.decode().strip()}")
    texts = {p: show(base, p) for p in (GATE_BASELINE, PROOF_BASELINE)}
    if None in texts.values():
        ap.error(f"{base[:12]} has no {GATE_BASELINE} or {PROOF_BASELINE}")
    gate_base = qemu_gate.parse_baseline(texts[GATE_BASELINE])
    proof_base = ci_nightly.read_baseline(texts[PROOF_BASELINE])
    header = [f"Base: `{args.base}` (merge base `{base[:12]}`); "
              f"{'check only, nothing re-run' if args.check_only else 'full run'}."]
    failures = []

    # 1. protected files
    listed = show(base, PROTECTED)
    exempt = ()
    if listed is None:
        listed = (REPO / PROTECTED).read_text()
        exempt = SELF_FILES
        header.append(f"Base has no `{PROTECTED}`: the working tree's list applies "
                      f"and the tool's own files are exempt.")
    patterns = read_patterns(listed) + list(SELF_FILES)
    old = base_blobs(base)
    tracked = [p for p in git("ls-files", "-z", "--cached", "--others",
                              "--exclude-standard").split("\0") if p]
    candidates = {p for p in old.keys() | set(tracked) if is_protected(p, patterns)}
    changed = protected_changes({p: old[p] for p in candidates if p in old},
                                work_blobs(candidates), patterns, exempt)
    failures += [f"protected: {p} differs from the base" for p in changed]

    # 3. the judges, unless 1 failed; 2 is then judged on what they left
    ran = []
    if not args.check_only and not changed:
        ran = run_checks(names, gate_base, proof_base, Path(paths.BUILD_DIR) / "accept")

    # 2. baseline discipline
    gate_now, proof_now = baselines()
    failures += discipline(f"gate baseline ({GATE_BASELINE})", gate_base, gate_now, set(names))
    failures += discipline(f"prover baseline ({PROOF_BASELINE})", proof_base, proof_now, set(names))
    failures += ran

    if changed:
        header.append("Protected files changed: the judges did not run; "
                      "freshness and verdicts not judged.")
    else:
        # 4. freshness
        md5s = {n: guard.md5(REPO / "bld" / f"{n}.bpf.o")
                if (REPO / "bld" / f"{n}.bpf.o").is_file() else None for n in names}
        failures += freshness(names, gate_now, proof_now, md5s)
        # 5. verdicts
        failures += gate_verdicts(names, gate_base, gate_now, args.allow_no_oracle)
        failures += proof_verdicts(names, proof_base, proof_now)

    sys.stdout.write(report(names, (gate_base, gate_now), (proof_base, proof_now),
                            failures, header))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
