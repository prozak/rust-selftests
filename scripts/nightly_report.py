#!/usr/bin/env python3
"""File or update the one GitHub issue labelled `nightly` when a nightly run
differs from the committed baselines; a quiet night writes nothing.

    nightly_report.py RUN_DIR          a finished scheduled run (resets nightly/skips)
    nightly_report.py --summary FILE   any summary.json (leaves nightly/skips alone)
    nightly_report.py --skipped REASON a night the run did not start
    --recheck FILE                     the solo recheck (default: recheck.json
                                       next to the summary)

The finding is the list of proof changes (verdict, or the detail of any
verdict but a non-proof one: ci_nightly.proof_diff), runtime changes
(verdict, or a PASS's passed/failed counts: ci_nightly.runtime_diff), an
unfinished status, the failed stages other than `proof` and
`qemu-verifier-runtime` (their content is in the change lists), and the
steps scripts/nightly-run.sh ran after the make (the solo recheck,
agent_seed.py) that exited non-zero, from post-steps.tsv next to the
summary. A proof row whose verdict moves between two non-proof verdicts
(BAIL, TIMEOUT, UNKNOWN, NOPROGS) is left out: proofs
that end near the per-object time limit get BAIL or TIMEOUT by machine load.
The issue body counts such rows in one line, outside the fingerprint. The
fingerprint sits in the issue body as a hidden marker, so the same finding
night after night writes nothing.

Those rows go to a second, independent issue labelled `nightly-unstable`
(and `auto-ok`), joined with what scripts/nightly_recheck.py found when it
proved each of them alone (recheck.json); it has its own fingerprint marker
over (name, before, after, conclusion) and follows the same rules.

Both label-filtered lookups (`gh issue list --label` and the REST issue
list) lag by seconds, so the number of every issue this script creates is
kept per label in nightly/issues.json and fetched directly first; the list
is the fallback. Every gh call goes through gh(), which the tests replace.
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
UNSTABLE_LABEL = "nightly-unstable"
UNSTABLE_LABELS = [UNSTABLE_LABEL, "auto-ok"]
UNSTABLE_TITLE = "Nightly: unstable proof verdicts"
NOT_RECHECKED = "not rechecked"
QUIET = "none"
# These two stages exit 1 on a changed INEQUIV or ERROR row, a lost proof,
# a runtime FAIL or a changed PASS; their content is in proof_changes /
# runtime_changes.
COVERED_STAGES = {"proof", "qemu-verifier-runtime"}
# scripts/nightly-run.sh's record of the steps after the make: one
# `name<TAB>exit` line each, in the run directory.
STEPS = "post-steps.tsv"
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


def finding_of(summary, steps=()):
    """The sorted list of everything in SUMMARY that differs from the
    baselines, and the failed STEPS ((name, exit) pairs, read_steps)."""
    items = []
    for row in summary.get("proof_changes") or []:
        if nonproof_move(row):
            continue
        items.append(["proof", row.get("name"), row.get("before"), row.get("after"),
                      bool(row.get("regression")), row.get("before_detail"),
                      row.get("after_detail")])
    for row in summary.get("runtime_changes") or []:
        items.append(["runtime", row.get("name"), row.get("before"), row.get("after"),
                      row.get("before_summary"), row.get("after_summary")])
    status = summary.get("status")
    if status in UNFINISHED:
        items.append(["status", status, summary.get("error") or ""])
    for stage in summary.get("stages") or []:
        if stage.get("exit") and stage.get("name") not in COVERED_STAGES:
            items.append(["stage", stage.get("name"), stage.get("exit")])
    for name, code in steps:
        if code:
            items.append(["stage", name, code])
    return sorted(items, key=lambda item: json.dumps(item))


def read_steps(path):
    """The (name, exit) pairs of PATH (post-steps.tsv); none when it is
    absent. A line that is not `name<TAB>number` is reported on stderr and
    counts as a failed step of exit -1."""
    try:
        lines = Path(path).read_text().splitlines()
    except FileNotFoundError:
        return []
    except OSError as exc:
        print(f"nightly-report: cannot read {path}: {exc}", file=sys.stderr)
        return [(STEPS, -1)]
    steps = []
    for line in lines:
        if not line.strip():
            continue
        name, _, code = line.partition("\t")
        try:
            steps.append((name, int(code)))
        except ValueError:
            print(f"nightly-report: bad line in {path}: {line!r}", file=sys.stderr)
            steps.append((name or STEPS, -1))
    return steps


def marker(fp, label=LABEL):
    """The hidden fingerprint marker of the issue labelled LABEL."""
    return f"<!-- {label}-fingerprint: {fp} -->"


def marker_re(label=LABEL):
    return re.compile(rf"<!-- {re.escape(label)}-fingerprint: (\S+) -->")


def fingerprint(items):
    if not items:
        return QUIET
    return hashlib.sha256(json.dumps(items).encode()).hexdigest()[:16]


def table(header, rows):
    if not rows:
        return ["None."]
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(text(c).replace("|", "\\|") for c in row) + " |"
              for row in rows[:MAX_ROWS]]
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
    lines += ["", "### Proof verdict and detail changes", ""]
    lines += table(["object", "before", "after", "regression", "detail before",
                    "detail after"], proof)
    moves = sum(1 for row in summary.get("proof_changes") or [] if nonproof_move(row))
    if moves:
        rows, are = ("row", "is") if moves == 1 else ("rows", "are")
        lines += ["", f"{moves} proof {rows} moved between non-proof verdicts "
                  f"(BAIL/TIMEOUT/UNKNOWN/NOPROGS) and {are} not listed here; "
                  f"see the open `{UNSTABLE_LABEL}` issue."]
    lines += ["", "### Runtime verdict and summary changes", ""]
    lines += table(["object", "before", "after", "summary before", "summary after"], runtime)
    lines += ["", "### Failed stages", ""]
    lines += table(["stage", "exit"], stages)
    if summary.get("error"):
        lines += ["", "### Error", "", "```", str(summary["error"]), "```"]
    return "\n".join(lines) + "\n"


def unstable_of(summary, recheck):
    """The non-proof moves of SUMMARY as sorted [name, before, after, conclusion,
    runs], joined by name with RECHECK (recheck.json's content, or None)."""
    found = {o.get("name"): o for o in (recheck or {}).get("objects") or []}
    rows = []
    for row in summary.get("proof_changes") or []:
        if not nonproof_move(row):
            continue
        name, before, after = row.get("name"), row.get("before"), row.get("after")
        solo = found.get(name)
        if solo and (solo.get("before"), solo.get("after")) == (before, after):
            rows.append([name, before, after, solo.get("conclusion") or NOT_RECHECKED,
                         solo.get("runs") or []])
        else:
            rows.append([name, before, after, NOT_RECHECKED, []])
    return sorted(rows, key=lambda row: json.dumps(row[:4]))


def unstable_fingerprint(rows):
    """Over (name, before, after, conclusion): the solo timings do not count."""
    return fingerprint([row[:4] for row in rows])


def solo_runs(runs):
    """`BAIL 171s, BAIL 169s`; `-` without runs."""
    def one(run):
        seconds = run.get("seconds")
        took = f" {seconds:.0f}s" if isinstance(seconds, (int, float)) else ""
        return text(run.get("verdict")) + took
    return ", ".join(one(r) for r in runs) or "-"


DONE_WHEN = ("For each object: the cause of the flip is named (which programs or solver "
             "queries sit at the limit, with timings from `equiv/check.py <name>`), and a "
             "remedy is PROPOSED in a comment. Changing a timeout, a baseline row or a "
             "waiver is a judge change and needs the maintainer's approval; do not make it.")


def describe_unstable(rows, summary, run_dir):
    """The unstable set as Markdown, without the marker (used for the comment too)."""
    jobs = (summary.get("configuration") or {}).get("jobs")
    at_once = f" ({jobs} objects proved at once)" if jobs else ""
    lines = [f"- commit: `{text(summary.get('commit'))}`",
             f"- kernel pin: `{text(summary.get('kernel_pin'))}`",
             f"- run directory: `{run_dir}`", "",
             "Proof verdicts that moved between two non-proof verdicts "
             f"(BAIL/TIMEOUT/UNKNOWN/NOPROGS) in the nightly sweep{at_once}, and what "
             "`scripts/nightly_recheck.py` got proving each object alone afterwards with "
             "the same limits (logs in `recheck/` in the run directory).", ""]
    lines += table(["object", "baseline", "nightly", "solo runs", "conclusion"],
                   [[name, before, after, solo_runs(runs), conclusion]
                    for name, before, after, conclusion, runs in rows])
    lines += ["", "Conclusions:", "",
              "- load-dependent: every solo run gives the baseline verdict; the nightly "
              "verdict came from machine load.",
              "- changed: every solo run gives the nightly verdict; the baseline row is stale.",
              "- unstable-alone: the solo runs disagree with each other.",
              "- other: the solo runs agree on a verdict that is neither of the two.",
              f"- {NOT_RECHECKED}: no solo run (the recheck failed, did not run, or the "
              "object was over its --max-objects limit).",
              "", "## Done when", "", DONE_WHEN]
    return "\n".join(lines) + "\n"


def describe_skips(count, reasons):
    lines = [f"No nightly run for {count} scheduled nights. The skips, oldest first:", ""]
    lines += [f"- {r}" for r in reasons]
    lines += ["", "A run starts only on a clean `main`, with the gate locks free and no "
              "prover running (docs/ci-nightly.md, \"Scheduled run\")."]
    return "\n".join(lines) + "\n"


class Remembered:
    """The numbers of the issues this script created or found, per label, in
    PATH (nightly/issues.json); a dry run changes only the copy in memory."""

    def __init__(self, path, dry_run):
        self.path, self.dry_run = path, dry_run
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        self.numbers = {label: number for label, number in data.items()
                        if isinstance(number, int) and not isinstance(number, bool)}

    def get(self, label):
        return self.numbers.get(label)

    def set(self, label, number):
        if self.numbers.get(label) != number:
            self.numbers[label] = number
            self.save()

    def forget(self, label):
        if self.numbers.pop(label, None) is not None:
            self.save()

    def save(self):
        if self.dry_run:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".issues-", suffix=".json", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(self.numbers, indent=1, sort_keys=True) + "\n")
            os.replace(tmp, self.path)
        except BaseException:
            os.unlink(tmp)
            raise


def labels_of(issue):
    return {label.get("name") if isinstance(label, dict) else label
            for label in issue.get("labels") or []}


def remembered_issue(label, issues):
    """(number, body) of the issue ISSUES remembers for LABEL when it is still an
    open issue with that label; a closed or relabelled one is forgotten, a
    failed fetch (deleted, network) leaves the entry for the list to replace."""
    number = issues.get(label)
    if number is None:
        return None
    try:
        issue = json.loads(gh(["api", f"repos/{{owner}}/{{repo}}/issues/{number}"]) or "{}")
    except (RuntimeError, ValueError):
        return None
    if not isinstance(issue, dict):
        return None
    if (issue.get("state") == "open" and "pull_request" not in issue
            and label in labels_of(issue)):
        return issue.get("number", number), issue.get("body") or ""
    issues.forget(label)
    return None


def open_issue(label=LABEL, issues=None):
    """(number, body) of the open issue labelled LABEL, or None: the one ISSUES
    remembers, else the listed one with the lowest number (then remembered).

    `gh issue list --label` goes through the search index and the REST list
    with `labels=` lags too: seconds after a create, both can miss the new
    issue, while a fetch by number sees it at once. The list also holds pull
    requests.
    """
    if issues is not None:
        found = remembered_issue(label, issues)
        if found is not None:
            return found
    out = gh(["api", f"repos/{{owner}}/{{repo}}/issues?labels={label}&state=open&per_page=30"])
    listed = [i for i in json.loads(out or "[]") if "pull_request" not in i]
    if not listed:
        return None
    issue = min(listed, key=lambda i: i["number"])
    if issues is not None:
        issues.set(label, issue["number"])
    return issue["number"], issue.get("body") or ""


def marker_of(body, label=LABEL):
    match = marker_re(label).search(body)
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


def report_finding(title, fp, details, dry_run, label=LABEL, labels=None, issues=None):
    """Create, leave or update the issue labelled LABEL for a non-empty finding;
    a created issue gets LABELS (default: just LABEL) and ISSUES remembers it."""
    body = f"{details}\n{marker(fp, label)}\n"
    issue = open_issue(label, issues)
    if issue is None:
        flags = [arg for name in labels or [label] for arg in ("--label", name)]
        out = post(["issue", "create", *flags, "--title", title], body, dry_run)
        if dry_run:
            return "would create an issue"
        number = out.strip().rstrip("/").rsplit("/", 1)[-1]
        if issues is not None and number.isdigit():
            issues.set(label, int(number))
        return f"created issue #{number}"
    number, old = issue
    if marker_of(old, label) == fp:
        return f"unchanged (#{number})"
    post(["issue", "edit", str(number), "--title", title], body, dry_run)
    post(["issue", "comment", str(number)], details, dry_run)
    return f"{'would update' if dry_run else 'updated'} #{number}"


def mark_quiet(label, note, dry_run, issues=None):
    """Comment NOTE on the open issue labelled LABEL and set its marker to none.
    Returns None without an open issue, else (number, whether it wrote)."""
    issue = open_issue(label, issues)
    if issue is None:
        return None
    number, old = issue
    if marker_of(old, label) == QUIET:
        return number, False
    post(["issue", "comment", str(number)], note + "\n", dry_run)
    pattern = marker_re(label)
    if pattern.search(old):
        body = pattern.sub(lambda _: marker(QUIET, label), old, count=1)
    else:
        body = old.rstrip("\n") + "\n\n" + marker(QUIET, label) + "\n"
    body = body.rstrip("\n") + f"\n\n{note}.\n"
    post(["issue", "edit", str(number)], body, dry_run)
    return number, True


def report_quiet(summary, run_dir, dry_run, issues=None):
    note = f"Back to the baselines at {text(summary.get('commit'))} (run {run_dir})"
    marked = mark_quiet(LABEL, note, dry_run, issues)
    if marked is None:
        return "quiet, nothing filed"
    number, wrote = marked
    if not wrote:
        return f"quiet, nothing filed (#{number} already back to baseline)"
    if dry_run:
        return f"would mark #{number} back to baseline"
    return f"back to baseline (#{number})"


def report_unstable(summary, recheck, run_dir, dry_run, issues=None):
    """The `nightly-unstable` issue: the non-proof moves and their solo recheck."""
    rows = unstable_of(summary, recheck)
    if not rows:
        note = (f"No unstable proof verdicts at {text(summary.get('commit'))} "
                f"(run {run_dir})")
        marked = mark_quiet(UNSTABLE_LABEL, note, dry_run, issues)
        if marked is None or not marked[1]:
            return "none"
        return f"none, {'would mark' if dry_run else 'marked'} #{marked[0]}"
    return report_finding(UNSTABLE_TITLE, unstable_fingerprint(rows),
                          describe_unstable(rows, summary, run_dir), dry_run,
                          label=UNSTABLE_LABEL, labels=UNSTABLE_LABELS, issues=issues)


def shown(path, repo_dir):
    path = Path(path).resolve()
    try:
        return str(path.relative_to(repo_dir.resolve()))
    except ValueError:
        return str(path)


def run_summary(summary, run_dir, dry_run, recheck=None, issues=None, steps=()):
    items = finding_of(summary, steps)
    fp = fingerprint(items)
    if fp == QUIET:
        done = report_quiet(summary, run_dir, dry_run, issues)
    else:
        done = report_finding(TITLE, fp, describe(items, summary, run_dir), dry_run,
                              issues=issues)
    unstable = report_unstable(summary, recheck, run_dir, dry_run, issues)
    return f"{done}; unstable: {unstable}"


def read_recheck(path, explicit):
    """recheck.json's content; None when it is absent (an explicit --recheck
    that is absent, and an unreadable file, are reported on stderr)."""
    try:
        data = json.loads(Path(path).read_text())
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        return data
    except FileNotFoundError:
        if explicit:
            print(f"nightly-report: no recheck file {path}", file=sys.stderr)
        return None
    except (OSError, ValueError) as exc:
        print(f"nightly-report: cannot read {path}: {exc}", file=sys.stderr)
        return None


def skipped(reason, skips, dry_run, issues=None):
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
                                        describe_skips(count, reasons), dry_run,
                                        issues=issues)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("run_dir", nargs="?", help="a scheduled run's output directory")
    mode.add_argument("--summary", help="a summary.json (does not touch nightly/skips)")
    mode.add_argument("--skipped", metavar="REASON", help="record a night without a run")
    ap.add_argument("--recheck", help="the solo recheck's recheck.json "
                    "(default: the one next to the summary, when it exists)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the gh writes instead of running them; write no state")
    ap.add_argument("--repo-dir", type=Path, default=REPO,
                    help="the checkout whose nightly/skips and nightly/issues.json "
                    "are used (default: this one)")
    args = ap.parse_args(argv)
    skips = args.repo_dir / "nightly" / "skips"
    issues = Remembered(args.repo_dir / "nightly" / "issues.json", args.dry_run)
    prefix = "nightly-report: " + ("dry run: " if args.dry_run else "")
    if args.skipped is not None:
        print(prefix + skipped(args.skipped, skips, args.dry_run, issues))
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
    recheck = read_recheck(args.recheck or path.parent / "recheck.json", bool(args.recheck))
    result = run_summary(summary, shown(path.parent, args.repo_dir), args.dry_run, recheck,
                         issues, read_steps(path.parent / STEPS))
    print(prefix + result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
