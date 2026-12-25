#!/usr/bin/env python3
"""Print the issues an unattended agent run may take, on one line.

    agent_queue.py [--verbose] [--exclude "N M ..." | --only N]
    agent_queue.py --open-pr-files
    agent_queue.py --open-prs
    agent_queue.py --pr-comments N
    agent_queue.py --review-level N
    agent_queue.py --review-level-pull P
    agent_queue.py --fingerprint [--exclude "N M ..." | --only N]

The queue is every open issue labelled `auto-ok` that is not in --exclude
(the issues already tried in this window) and, unless it is also labelled
`checklist`, has no open pull request from a branch `auto/N-...`; in
ascending order, separated by spaces; an empty queue prints an empty line.
A checklist issue lists independent items, so one open pull request does not
pass it over. `--only N` offers issue N alone when the queue (without
--exclude) would offer it and it is labelled `checklist`, else nothing: the
runner's way to give a class issue another item in the same window.
`--verbose` names each issue passed over on stderr.

`--open-pr-files` prints instead, sorted, one `<path>\t#<pull>` line per file
changed by an open pull request from a branch `auto/...`, so that a run can
pass over an item whose change would conflict with one. For the two
baselines (one row per object, the name in the first column) it prints one
`<path>[<row name>]\t#<pull>` line per row the pull request adds or removes
instead, read from the files listing's `patch`; without a patch (GitHub
leaves it out of large diffs) the plain line stands for the whole file.
`--open-prs` prints one `#<pull>\t<branch>\t<state>\t<title>` line per open
`auto/` pull request, by number; state is `conflict` (GitHub cannot merge it
cleanly), `ok` or `unknown` (not computed yet).
`--pr-comments N` prints the number of inline review comments on pull
request N (the runner's count of a review's findings).
`--review-level N` prints the review level issue N asks for in a marker
`<!-- agent-seed ... review=low|medium|high ... -->` of its body, or an
empty line.
`--review-level-pull P` prints the review level of the issue pull request P
was made for (its branch `auto/N-...`), or an empty line when the branch is
not of that form.
`--fingerprint` prints a sha256 of the candidates the same --exclude or
--only would offer (each with its `updated_at`; with --only also that issue
number), the `--open-pr-files` lines and origin/main's commit: when it is
the one an item that found nothing to do saw, a later item may skip.
Exit 1 when gh or git fails.

The lists come from the REST API (`gh api --paginate`), not from
`gh issue list`, whose search index lags by seconds; the REST issue list also
holds pull requests, which are dropped. Every gh call goes through
nightly_report.gh(), which the tests replace.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys

import nightly_report as nr

LABEL = "auto-ok"
CHECKLIST = "checklist"
ISSUES = f"repos/{{owner}}/{{repo}}/issues?labels={LABEL}&state=open&per_page=100"
PULLS = "repos/{owner}/{repo}/pulls?state=open&per_page=100"
AUTO = "auto/"
BRANCH = re.compile(r"^auto/(\d+)-")
BASELINES = ("qemu/gate/baseline.tsv", "equiv/results/baseline.tsv")
SEED = re.compile(r"<!--\s*agent-seed\b(.*?)-->", re.S)
REVIEW = re.compile(r"\breview=(low|medium|high)\b")


def pages(out):
    """The items of the JSON arrays `gh api --paginate` printed one after the
    other (gh before 2.48 has no --slurp), as one list."""
    decoder = json.JSONDecoder()
    items, pos = [], 0
    while True:
        while pos < len(out) and out[pos].isspace():
            pos += 1
        if pos == len(out):
            return items
        page, pos = decoder.raw_decode(out, pos)
        if not isinstance(page, list):
            raise ValueError(f"expected a JSON array, got {type(page).__name__}")
        items += page


def listed(path):
    return pages(nr.gh(["api", "--paginate", path]))


def got(path):
    """The JSON object at PATH (one GET)."""
    item = json.loads(nr.gh(["api", path]))
    if not isinstance(item, dict):
        raise ValueError(f"expected a JSON object, got {type(item).__name__}")
    return item


def open_pulls():
    """[(pull number, head branch, title)] of the open pull requests."""
    pulls = []
    for pull in listed(PULLS):
        if isinstance(pull, dict):
            pulls.append((pull.get("number"), (pull.get("head") or {}).get("ref") or "",
                          pull.get("title") or ""))
    return pulls


def labels_of(issue):
    return {label.get("name") if isinstance(label, dict) else label
            for label in issue.get("labels") or []}


def candidates(exclude=()):
    """(the issues to offer, ascending, [(issue number, why)] passed over)."""
    issues = sorted((i for i in listed(ISSUES) if isinstance(i, dict) and "pull_request" not in i),
                    key=lambda i: i["number"])
    checklist = {i["number"] for i in issues if CHECKLIST in labels_of(i)}
    why = {}
    for pull, branch, _ in open_pulls():
        match = BRANCH.match(branch)
        if match and int(match.group(1)) not in checklist:
            why.setdefault(int(match.group(1)), f"open pull request #{pull} ({branch})")
    for n in exclude:
        why.setdefault(n, "already tried in this window")
    offered = [i for i in issues if i["number"] not in why]
    passed = [(i["number"], why[i["number"]]) for i in issues if i["number"] in why]
    return offered, passed


def queue(exclude=()):
    """(the numbers to offer, [(issue, why)] passed over)."""
    offered, passed = candidates(exclude)
    return [i["number"] for i in offered], passed


def only(number):
    """(issue NUMBER alone, as candidates() gives it, when the queue would
    offer it and it is labelled `checklist`, else nothing; [(issue, why)]
    passed over)."""
    offered, passed = candidates()
    for i in offered:
        if i["number"] == number:
            if CHECKLIST in labels_of(i):
                return [i], []
            return [], [(number, "not labelled checklist")]
    return [], [p for p in passed if p[0] == number] or [(number, "not an open auto-ok issue")]


def changed_rows(patch):
    """The names (first column) of the rows a unified-diff PATCH adds or removes."""
    rows = set()
    for line in patch.splitlines():
        if line[:1] not in ("+", "-") or line[:3] in ("+++", "---"):
            continue
        name = line[1:].split("\t", 1)[0].strip()
        if name and not name.startswith("#"):
            rows.add(name)
    return rows


def open_pr_files():
    """Sorted [(key, pull number)] of the files open `auto/` pull requests
    change; the key of a baseline row is `<path>[<name>]`."""
    files = []
    for pull, branch, _ in open_pulls():
        if not branch.startswith(AUTO):
            continue
        for f in listed(f"repos/{{owner}}/{{repo}}/pulls/{pull}/files?per_page=100"):
            path = f["filename"]
            rows = changed_rows(f["patch"]) if path in BASELINES and f.get("patch") else set()
            # No patch, or none of its lines a row: the whole file.
            files += [(f"{path}[{row}]", pull) for row in rows] or [(path, pull)]
    return sorted(set(files))


def open_prs():
    """Sorted [(pull number, branch, state, title)] of the open `auto/` pull requests."""
    prs = []
    for pull, branch, title in open_pulls():
        if not branch.startswith(AUTO):
            continue
        detail = got(f"repos/{{owner}}/{{repo}}/pulls/{pull}")
        mergeable = detail.get("mergeable")
        if mergeable is False or detail.get("mergeable_state") == "dirty":
            state = "conflict"
        elif mergeable is True:
            state = "ok"
        else:
            state = "unknown"
        prs.append((pull, branch, state, " ".join(title.split())))
    return sorted(prs)


def pr_comments(number):
    """The number of inline review comments on pull request NUMBER."""
    return len(listed(f"repos/{{owner}}/{{repo}}/pulls/{number}/comments?per_page=100"))


def review_level(number):
    """The review level issue NUMBER's agent-seed marker asks for, or ""."""
    body = got(f"repos/{{owner}}/{{repo}}/issues/{number}").get("body") or ""
    for seed in SEED.finditer(body):
        match = REVIEW.search(seed.group(1))
        if match:
            return match.group(1)
    return ""


def review_level_of_pull(number):
    """The review level of the issue pull request NUMBER's branch `auto/N-...`
    names, or "" for any other branch."""
    branch = (got(f"repos/{{owner}}/{{repo}}/pulls/{number}").get("head") or {}).get("ref") or ""
    match = BRANCH.match(branch)
    return review_level(int(match.group(1))) if match else ""


def main_commit():
    """The commit origin/main is at in this checkout."""
    proc = subprocess.run(["git", "rev-parse", "origin/main"], capture_output=True, text=True,
                          cwd=nr.REPO)
    if proc.returncode:
        raise RuntimeError(f"git rev-parse origin/main: exit {proc.returncode}: "
                           f"{proc.stderr.strip()}")
    return proc.stdout.strip()


def fingerprint(exclude=(), number=None):
    """sha256 of the candidates offered with EXCLUDE (or only issue NUMBER),
    each with its updated_at, the open pull requests' files and origin/main's
    commit. Without either it is the hash of the whole queue."""
    offered, _ = candidates(exclude) if number is None else only(number)
    state = {"queue": [[i["number"], i.get("updated_at")] for i in offered],
             "files": [f"{path}\t#{pull}" for path, pull in open_pr_files()],
             "main": main_commit()}
    if number is not None:
        state["only"] = number
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def numbers_of(text):
    """The issue numbers in TEXT, separated by spaces or commas (`#` allowed)."""
    try:
        return [int(word.lstrip("#")) for word in text.replace(",", " ").split()]
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a list of issue numbers: {text!r}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--verbose", action="store_true",
                    help="name each issue passed over on stderr")
    which = ap.add_mutually_exclusive_group()
    which.add_argument("--exclude", type=numbers_of, default=[], metavar='"N M ..."',
                       help="issue numbers not to offer (already tried in this window)")
    which.add_argument("--only", type=int, metavar="N",
                       help="offer issue N alone, when it is an offered checklist issue")
    ap.add_argument("--pr-comments", type=int, metavar="N",
                    help="print the number of inline review comments on pull request N")
    ap.add_argument("--review-level", type=int, metavar="N",
                    help="print the review level issue N's agent-seed marker asks for")
    ap.add_argument("--review-level-pull", type=int, metavar="P",
                    help="print the review level of the issue pull request P's branch names")
    ap.add_argument("--open-pr-files", action="store_true",
                    help="print the files open auto/ pull requests change, not the queue")
    ap.add_argument("--open-prs", action="store_true",
                    help="print the open auto/ pull requests and whether they merge cleanly")
    ap.add_argument("--fingerprint", action="store_true",
                    help="print a hash of the candidates, the open pull requests' files "
                    "and main")
    args = ap.parse_args(argv)
    try:
        if args.pr_comments is not None:
            print(pr_comments(args.pr_comments))
            return 0
        if args.review_level is not None:
            print(review_level(args.review_level))
            return 0
        if args.review_level_pull is not None:
            print(review_level_of_pull(args.review_level_pull))
            return 0
        if args.open_pr_files:
            for path, pull in open_pr_files():
                print(f"{path}\t#{pull}")
            return 0
        if args.open_prs:
            for pull, branch, state, title in open_prs():
                print(f"#{pull}\t{branch}\t{state}\t{title}")
            return 0
        if args.fingerprint:
            print(fingerprint(args.exclude, args.only))
            return 0
        if args.only is not None:
            issues, passed = only(args.only)
            offered = [i["number"] for i in issues]
        else:
            offered, passed = queue(args.exclude)
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        print(f"agent-queue: {exc}", file=sys.stderr)
        return 1
    if args.verbose:
        for number, why in passed:
            print(f"#{number}: {why}", file=sys.stderr)
    print(" ".join(str(n) for n in offered))
    return 0


if __name__ == "__main__":
    sys.exit(main())
