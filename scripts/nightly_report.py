#!/usr/bin/env python3
"""File or update the one GitHub issue labelled `nightly` when a nightly run
differs from the committed baselines; a quiet night writes nothing.

    nightly_report.py RUN_DIR          a finished scheduled run (resets nightly/skips)
    nightly_report.py --summary FILE   any summary.json (leaves nightly/skips alone)
    nightly_report.py --skipped REASON a night the run did not start

The finding is the list of proof verdict changes, runtime verdict changes, an
unfinished status and the failed stages other than `proof` and
`qemu-verifier-runtime` (those two fail every night on the known INEQUIV and
are covered by the change lists). A proof row whose verdict moves between
two non-proof verdicts (BAIL, TIMEOUT, UNKNOWN, NOPROGS) is left out: proofs
that end near the per-object time limit get BAIL or TIMEOUT by machine load.
The issue body counts such rows in one line, outside the fingerprint. The
fingerprint sits in the issue body as a hidden marker, so the same finding
night after night writes nothing.
Every gh call goes through gh(), which the tests replace.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
LABEL = "nightly"
TITLE = "Nightly: results differ from the baselines"
MARKER = "<!-- nightly-fingerprint: {} -->"
MARKER_RE = re.compile(r"<!-- nightly-fingerprint: (\S+) -->")
QUIET = "none"
# These two stages exit 1 whenever the run holds a known INEQUIV or a
# runtime FAIL; their content is in proof_changes / runtime_changes.
COVERED_STAGES = {"proof", "qemu-verifier-runtime"}
UNFINISHED = {"ERROR", "INTERRUPTED", "RUNNING"}
# Mirrors guard.NONPROOF in equiv/guard.py (not imported: this script stays
# stdlib-only). Neither side of a move inside this set is a proof or a
# disproof, and which one an object near the time limit gets depends on load.
NONPROOF = {"BAIL", "TIMEOUT", "UNKNOWN", "NOPROGS"}
SKIP_EVERY = 3
MAX_ROWS = 100


def gh(args, input=None):
    """Run gh with ARGS (a list) in this checkout and return its stdout; raise on failure."""
    proc = subprocess.run(["gh", *args], input=input, capture_output=True, text=True,
                          cwd=REPO)
    if proc.returncode:
        raise RuntimeError(f"gh {' '.join(args)}: exit {proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout


def text(value):
    if isinstance(value, bool):
        return "yes" if value else "no"
    return "(none)" if value is None else str(value)


def nonproof_move(row):
    return row.get("before") in NONPROOF and row.get("after") in NONPROOF


def finding_of(summary):
    """The sorted list of everything in SUMMARY that differs from the baselines."""
    items = []
    for row in summary.get("proof_changes") or []:
        if nonproof_move(row):
            continue
        items.append(["proof", row.get("name"), row.get("before"), row.get("after"),
                      bool(row.get("regression"))])
    for row in summary.get("runtime_changes") or []:
        items.append(["runtime", row.get("name"), row.get("before"), row.get("after")])
    status = summary.get("status")
    if status in UNFINISHED:
        items.append(["status", status, summary.get("error") or ""])
    for stage in summary.get("stages") or []:
        if stage.get("exit") and stage.get("name") not in COVERED_STAGES:
            items.append(["stage", stage.get("name"), stage.get("exit")])
    return sorted(items, key=lambda item: json.dumps(item))


def fingerprint(items):
    if not items:
        return QUIET
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()[:16]


def table(header, rows):
    if not rows:
        return ["None."]
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(text(c) for c in row) + " |" for row in rows[:MAX_ROWS]]
    if len(rows) > MAX_ROWS:
        lines.append(f"… and {len(rows) - MAX_ROWS} more")
    return lines


def describe(items, summary, run_dir):
    """The finding as Markdown, without the marker (used for the comment too)."""
    lines = [f"- commit: `{text(summary.get('commit'))}`",
             f"- kernel pin: `{text(summary.get('kernel_pin'))}`",
             f"- run directory: `{run_dir}`",
             f"- status: {text(summary.get('status'))}"]
    proof = [i[1:] for i in items if i[0] == "proof"]
    runtime = [i[1:] for i in items if i[0] == "runtime"]
    stages = [i[1:] for i in items if i[0] == "stage"]
    lines += ["", "### Proof verdict changes", ""]
    lines += table(["object", "before", "after", "regression"], proof)
    moves = sum(1 for row in summary.get("proof_changes") or [] if nonproof_move(row))
    if moves:
        rows, are = ("row", "is") if moves == 1 else ("rows", "are")
        lines += ["", f"{moves} proof {rows} moved between non-proof verdicts "
                  f"(BAIL/TIMEOUT/UNKNOWN/NOPROGS) and {are} not listed; "
                  "see REPORT.md in the run directory."]
    lines += ["", "### Runtime verdict changes", ""]
    lines += table(["object", "before", "after"], runtime)
    lines += ["", "### Failed stages", ""]
    lines += table(["stage", "exit"], stages)
    if summary.get("error"):
        lines += ["", "### Error", "", "```", str(summary["error"]), "```"]
    return "\n".join(lines) + "\n"


def describe_skips(count, reasons):
    lines = [f"No nightly run for {count} scheduled nights. The skips, oldest first:", ""]
    lines += [f"- {r}" for r in reasons]
    lines += ["", "A run starts only on a clean `main`, with the gate locks free and no "
              "prover running (docs/ci-nightly.md, \"Scheduled run\")."]
    return "\n".join(lines) + "\n"


def open_issue():
    """(number, body) of the open `nightly` issue with the lowest number, or None.

    The REST issue list reads the database; `gh issue list --label` goes
    through the search index, which lags by seconds, so a run that has just
    created the issue would not see it. The list also holds pull requests.
    """
    out = gh(["api", f"repos/{{owner}}/{{repo}}/issues?labels={LABEL}&state=open&per_page=30"])
    issues = [i for i in json.loads(out or "[]") if "pull_request" not in i]
    if not issues:
        return None
    issue = min(issues, key=lambda i: i["number"])
    return issue["number"], issue.get("body") or ""


def marker_of(body):
    match = MARKER_RE.search(body)
    return match.group(1) if match else None


def post(args, body, dry_run):
    """gh ARGS --body-file <BODY>; returns gh's stdout ("" on a dry run)."""
    if dry_run:
        print("would run: " + shlex.join(["gh", *args, "--body-file", "<body>"]))
        print("".join("    " + line + "\n" for line in body.splitlines()), end="")
        return ""
    fd, path = tempfile.mkstemp(prefix="nightly-report-", suffix=".md")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(body)
        return gh([*args, "--body-file", path])
    finally:
        os.unlink(path)


def report_finding(title, fp, details, dry_run):
    """Create, leave or update the issue for a non-empty finding."""
    body = f"{details}\n{MARKER.format(fp)}\n"
    issue = open_issue()
    if issue is None:
        out = post(["issue", "create", "--label", LABEL, "--title", title], body, dry_run)
        if dry_run:
            return "would create an issue"
        return f"created issue #{out.strip().rstrip('/').rsplit('/', 1)[-1]}"
    number, old = issue
    if marker_of(old) == fp:
        return f"unchanged (#{number})"
    post(["issue", "edit", str(number), "--title", title], body, dry_run)
    post(["issue", "comment", str(number)], details, dry_run)
    return f"{'would update' if dry_run else 'updated'} #{number}"


def report_quiet(summary, run_dir, dry_run):
    issue = open_issue()
    if issue is None:
        return "quiet, nothing filed"
    number, old = issue
    if marker_of(old) == QUIET:
        return f"quiet, nothing filed (#{number} already back to baseline)"
    note = f"Back to the baselines at {text(summary.get('commit'))} (run {run_dir})"
    post(["issue", "comment", str(number)], note + "\n", dry_run)
    if MARKER_RE.search(old):
        body = MARKER_RE.sub(MARKER.format(QUIET), old, count=1)
    else:
        body = old.rstrip("\n") + "\n\n" + MARKER.format(QUIET) + "\n"
    body = body.rstrip("\n") + f"\n\n{note}.\n"
    post(["issue", "edit", str(number)], body, dry_run)
    if dry_run:
        return f"would mark #{number} back to baseline"
    return f"back to baseline (#{number})"


def shown(path, repo_dir):
    path = Path(path).resolve()
    try:
        return str(path.relative_to(repo_dir.resolve()))
    except ValueError:
        return str(path)


def run_summary(summary, run_dir, dry_run):
    items = finding_of(summary)
    fp = fingerprint(items)
    if fp == QUIET:
        return report_quiet(summary, run_dir, dry_run)
    return report_finding(TITLE, fp, describe(items, summary, run_dir), dry_run)


def skipped(reason, skips, dry_run):
    lines = skips.read_text().splitlines() if skips.exists() else []
    lines = [line for line in lines if line.strip()]
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines.append(f"{stamp}\t{' '.join(reason.split())}")
    if not dry_run:
        skips.parent.mkdir(parents=True, exist_ok=True)
        with skips.open("a") as f:
            f.write(lines[-1] + "\n")
    count = len(lines)
    done = f"skip {count} recorded"
    if count % SKIP_EVERY:
        return done
    reasons = [line.replace("\t", " ") for line in lines]
    items = ["skipped", count, *reasons]
    title = f"Nightly: no nightly run for {count} scheduled nights"
    return done + ", " + report_finding(title, fingerprint([items]),
                                        describe_skips(count, reasons), dry_run)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("run_dir", nargs="?", help="a scheduled run's output directory")
    mode.add_argument("--summary", help="a summary.json (does not touch nightly/skips)")
    mode.add_argument("--skipped", metavar="REASON", help="record a night without a run")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the gh writes instead of running them; write no state")
    ap.add_argument("--repo-dir", type=Path, default=REPO,
                    help="the checkout whose nightly/skips is used (default: this one)")
    args = ap.parse_args(argv)
    skips = args.repo_dir / "nightly" / "skips"
    prefix = "nightly-report: " + ("dry run: " if args.dry_run else "")
    if args.skipped is not None:
        print(prefix + skipped(args.skipped, skips, args.dry_run))
        return 0
    path = Path(args.summary) if args.summary else Path(args.run_dir) / "summary.json"
    try:
        summary = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        print(f"nightly-report: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    if args.run_dir and not args.dry_run:
        # A real run happened: the next skip starts a new count.
        skips.parent.mkdir(parents=True, exist_ok=True)
        skips.write_text("")
    result = run_summary(summary, shown(path.parent, args.repo_dir), args.dry_run)
    print(prefix + result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
