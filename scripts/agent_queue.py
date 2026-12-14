#!/usr/bin/env python3
"""Print the issues an unattended agent run may take, on one line.

    agent_queue.py [--verbose] [--exclude "N M ..."]
    agent_queue.py --open-pr-files
    agent_queue.py --pr-comments N

The queue is every open issue labelled `auto-ok` whose number N has no open
pull request from a branch `auto/N-...` and is not in --exclude (the issues
already tried in this window), in ascending order, separated by spaces; an
empty queue prints an empty line. `--verbose` names each issue passed over on
stderr. `--open-pr-files` prints instead, sorted, one `<path>\t#<pull>` line
per file changed by an open pull request from a branch `auto/...`, so that a
run can pass over an item whose change would conflict with one.
`--pr-comments N` prints the number of inline review comments on pull
request N (the runner's count of a review's findings). Exit 1 when gh
fails.

Both lists come from the REST API (`gh api --paginate`), not from
`gh issue list`, whose search index lags by seconds; the REST issue list also
holds pull requests, which are dropped. Every gh call goes through
nightly_report.gh(), which the tests replace.
"""
import argparse
import json
import re
import sys

import nightly_report as nr

LABEL = "auto-ok"
ISSUES = f"repos/{{owner}}/{{repo}}/issues?labels={LABEL}&state=open&per_page=100"
PULLS = "repos/{owner}/{repo}/pulls?state=open&per_page=100"
AUTO = "auto/"
BRANCH = re.compile(r"^auto/(\d+)-")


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


def open_pulls():
    """[(pull number, head branch)] of the open pull requests."""
    pulls = []
    for pull in listed(PULLS):
        if isinstance(pull, dict):
            pulls.append((pull.get("number"), (pull.get("head") or {}).get("ref") or ""))
    return pulls


def queue(exclude=()):
    """(the numbers to offer, [(issue, why)] passed over)."""
    numbers = sorted(i["number"] for i in listed(ISSUES)
                     if isinstance(i, dict) and "pull_request" not in i)
    why = {}
    for pull, branch in open_pulls():
        match = BRANCH.match(branch)
        if match:
            why.setdefault(int(match.group(1)), f"open pull request #{pull} ({branch})")
    for n in exclude:
        why.setdefault(n, "already tried in this window")
    offered = [n for n in numbers if n not in why]
    passed = [(n, why[n]) for n in numbers if n in why]
    return offered, passed


def open_pr_files():
    """Sorted [(path, pull number)] of the files open `auto/` pull requests change."""
    files = []
    for pull, branch in open_pulls():
        if branch.startswith(AUTO):
            path = f"repos/{{owner}}/{{repo}}/pulls/{pull}/files?per_page=100"
            files += [(f["filename"], pull) for f in listed(path)]
    return sorted(set(files))


def pr_comments(number):
    """The number of inline review comments on pull request NUMBER."""
    return len(listed(f"repos/{{owner}}/{{repo}}/pulls/{number}/comments?per_page=100"))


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
    ap.add_argument("--exclude", type=numbers_of, default=[], metavar='"N M ..."',
                    help="issue numbers not to offer (already tried in this window)")
    ap.add_argument("--pr-comments", type=int, metavar="N",
                    help="print the number of inline review comments on pull request N")
    ap.add_argument("--open-pr-files", action="store_true",
                    help="print the files open auto/ pull requests change, not the queue")
    args = ap.parse_args(argv)
    try:
        if args.pr_comments is not None:
            print(pr_comments(args.pr_comments))
            return 0
        if args.open_pr_files:
            for path, pull in open_pr_files():
                print(f"{path}\t#{pull}")
            return 0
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
