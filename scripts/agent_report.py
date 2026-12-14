#!/usr/bin/env python3
"""Record one window of unattended agent runs and report it on the roadmap issue.

    agent_report.py WINDOW_DIR [--stop REASON]    report a finished window
    agent_report.py --item STREAM [--step item|review|fix] [--exit N] [--cleanup TEXT]
                                                  one item or step, for the runner's loop
    agent_report.py --skipped REASON              a window that did not start
    --dry-run      print the rows and the gh writes instead of making them

WINDOW_DIR (agent/<UTC stamp>) holds one item per `claude -p` the runner
started: <n>.jsonl, its stream-json output, and <n>.meta, `key=value` lines
from the runner (`exit=`, `candidates=`, `cleanup=`, `minutes=` (wall clock,
preferred over the result's duration_ms); a value runs to the end of the
line, unknown keys are ignored). An item that opened a pull request may have
two steps beside it: <n>.review.jsonl|.meta (a `/code-review` of the pull
request; meta `pr=`, `findings=`) and <n>.fix.jsonl|.meta (one fix round,
docs/agent-fix-prompt.md; its last message starts `OUTCOME: fixed A of B|
nothing to fix|gave up`). The report appends one row per item and per step
to agent/runs.tsv and posts one comment on the roadmap issue #31: a table row
per item (outcome, the first line of its last message `OUTCOME: pr <url>|
parked #N|commented #N|nothing`; the review and its fix; time and spend
including the steps, refused actions, how it ended), the totals, why the
window stopped, and each item's summary lines with its fix step's.

An item is in trouble on a non-zero or unknown exit (no meta file), no
stream, no result, an error result, a refused action, a missing agent type,
no OUTCOME line, or when the runner had to clean up after it. A review step
expects no OUTCOME line, and its refused actions and agent types do not
count; a fix step is judged as an item, with its own OUTCOME lines (`gave
up` is not trouble). Each item or step in trouble gets its own comment on
the one open issue labelled `agent-run` (created when there is none) before
the #31 comment, which links it.

`--item` reads one stream (and the meta beside it, unless --exit or
--cleanup are given), writes and posts nothing, and prints one line for the
runner: `cost=<usd> minutes=<m> trouble=<0|1> outcome=<kind> issue=<N|->
pr=<N|->` (kind: pr|parked|commented|nothing|none for an item, review for a
review step, fixed|nothing|gaveup|none for a fix step; pr from `OUTCOME: pr
<url>` for an item, from the meta's `pr=` for a step).

The `agent-run` issue's number is kept in agent/issues.json and fetched
directly first, as nightly_report.py does with nightly/issues.json, because
the label-filtered lists lag. Every gh call goes through nightly_report.gh(),
which the tests replace.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

import nightly_report as nr

REPO = nr.REPO
ROADMAP = 31
LABEL = "agent-run"
LABELS = [LABEL, "needs-user"]
TITLE = "Agent run: needs a look"
AGENTS = ["translator", "toolsmith", "investigator"]
OUTCOME = re.compile(r"^OUTCOME: (pr \S+|parked #\d+|commented #\d+|nothing)\s*$")
FIX_OUTCOME = re.compile(r"^OUTCOME: (fixed \d+ of \d+|nothing to fix|gave up)\s*$")
FIX_KINDS = {"fixed": "fixed", "nothing": "nothing", "gave": "gaveup"}
PULL = re.compile(r"/pull/(\d+)")
STEPS = ("item", "review", "fix")
REVIEW = "review"
MAX_FIX_LINES = 4
NO_OUTCOME = "none"
TIMED_OUT = {124, 137}
MAX_LINES = 6
MAX_DENIALS = 10
CUT = 200
STAMP = "%Y%m%dT%H%M%SZ"
ITEM = re.compile(r"^(\d+)\.(jsonl|meta)$")
STEP = re.compile(r"^(\d+)\.(review|fix)\.(jsonl|meta)$")
HEADER = ["stamp", "outcome", "exit", "subtype", "minutes", "cost_usd", "input_tokens",
          "output_tokens", "turns", "denials", "session_id"]
ISSUE_BODY = ("Unattended agent runs (`scripts/agent-run.sh`) that need a look: one comment "
              "per item in trouble, with the reasons, the stream file and the session to "
              "resume. Close this issue when every comment is dealt with; the next item in "
              "trouble opens a new one.\n")


def read_stream(path):
    """(init, result): the first `system`/`init` object and the last `result`
    object of the stream-json file PATH; lines that are not JSON objects are
    skipped. Raises OSError when the file cannot be read."""
    init = result = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("type") == "system" and event.get("subtype") == "init":
                if init is None:
                    init = event
            elif event.get("type") == "result":
                result = event
    return init, result


def read_meta(path):
    """The `key=value` lines of PATH as a dict (the first `=` splits, the value
    runs to the end of the line); None when the file is absent or unreadable."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    meta = {}
    for line in lines:
        key, sep, value = line.partition("=")
        if sep and key.strip():
            meta.setdefault(key.strip(), value)
    return meta


def number(value):
    """VALUE when it is an int or float (not a bool), else None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    return None


def exit_of(text):
    try:
        return int(str(text).strip())
    except ValueError:
        return None


def outcome_of(result, pattern=OUTCOME):
    """(outcome, the lines of the last message after the OUTCOME line); without
    an OUTCOME line (PATTERN) the outcome is `none` and the lines are the whole
    message."""
    message = (result or {}).get("result")
    if not isinstance(message, str):
        return NO_OUTCOME, []
    lines = message.strip("\n").splitlines()
    match = pattern.match(lines[0]) if lines else None
    if not match:
        return NO_OUTCOME, lines
    rest = lines[1:]
    while rest and not rest[0].strip():
        rest = rest[1:]
    return match.group(1), rest


def tokens_of(result):
    """{model: (input, output)}; input counts cache reads and cache writes.
    Without modelUsage, the run's `usage` under the name `(all models)`."""
    def count(usage, *keys):
        return sum(number(usage.get(k)) or 0 for k in keys)
    per_model = {}
    usage = (result or {}).get("modelUsage")
    if isinstance(usage, dict):
        for model, u in usage.items():
            if isinstance(u, dict):
                per_model[model] = (
                    count(u, "inputTokens", "cacheReadInputTokens", "cacheCreationInputTokens"),
                    count(u, "outputTokens"))
    if not per_model and isinstance((result or {}).get("usage"), dict):
        u = result["usage"]
        per_model["(all models)"] = (
            count(u, "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"),
            count(u, "output_tokens"))
    return per_model


def agents_of(init):
    """The agent names the init event offers, or None when it lists none."""
    agents = (init or {}).get("agents")
    if not isinstance(agents, list):
        return None
    return [a.get("name") if isinstance(a, dict) else a for a in agents]


def cut(value):
    flat = " ".join(str(value).split())
    return flat if len(flat) <= CUT else flat[:CUT] + "…"


def when_of(name):
    try:
        return datetime.strptime(name, STAMP).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return name


def spend_of(tokens):
    return "; ".join(f"{model} {i:,} in / {o:,} out" for model, (i, o) in tokens.items()) \
        or "no token counts"


def unknown(value):
    return "?" if value is None else value


def minutes_of(text):
    """The meta's `minutes=` as a float rounded to one decimal, else None."""
    try:
        value = float(str(text).strip())
    except ValueError:
        return None
    return round(value, 1) if value >= 0 else None


class Item:
    """One `claude -p` of a window: its stream, its meta file and what they say.
    EXIT and CLEANUP, when given, replace what the meta file says. STEP is
    `item`, or `review`/`fix` for the steps after an item's pull request
    (<n>.review.jsonl, <n>.fix.jsonl); an item's own steps, when the window
    has them, are in .review and .fix."""

    def __init__(self, stream, exit_code=None, cleanup=None, step="item"):
        self.stream = Path(stream)
        self.step = step
        self.name = self.stream.stem
        self.n = self.name.split(".")[0]
        self.review = self.fix = None
        self.meta = read_meta(self.stream.with_suffix(".meta"))
        meta = self.meta or {}
        self.exit = exit_code if exit_code is not None else exit_of(meta.get("exit", ""))
        self.cleanup = cleanup if cleanup is not None else (meta.get("cleanup") or "").strip()
        self.candidates = (meta.get("candidates") or "").strip()
        self.findings = (meta.get("findings") or "").strip()
        self.stream_error = None
        self.init = self.result = None
        try:
            self.init, self.result = read_stream(self.stream)
        except FileNotFoundError:
            self.stream_error = "no stream"
        except OSError as exc:
            self.stream_error = f"cannot read the stream: {exc}"
        result = self.result or {}
        if step == REVIEW:
            self.outcome, self.lines = REVIEW, []
        elif step == "fix":
            self.outcome, self.lines = outcome_of(result, FIX_OUTCOME)
        else:
            self.outcome, self.lines = outcome_of(result)
        if step == "item":
            match = PULL.search(self.outcome) if self.outcome.startswith("pr ") else None
            self.pr = match.group(1) if match else None
        else:
            pr = (meta.get("pr") or "").strip().lstrip("#")
            self.pr = pr if pr.isdigit() else None
        self.subtype = result.get("subtype") if self.result else None
        duration = number(result.get("duration_ms"))
        self.minutes = minutes_of(meta.get("minutes", ""))
        if self.minutes is None and duration is not None:
            self.minutes = round(duration / 60000, 1)
        self.cost = number(result.get("total_cost_usd"))
        self.turns = number(result.get("num_turns"))
        self.tokens = tokens_of(result)
        denials = result.get("permission_denials")
        self.denials = [d for d in denials if isinstance(d, dict)] \
            if isinstance(denials, list) else []
        self.session = result.get("session_id") or (self.init or {}).get("session_id")
        self.agents = agents_of(self.init)

    def kind(self):
        """(pr|parked|commented|nothing|none for an item, review for a review
        step, fixed|nothing|gaveup|none for a fix step; the issue number or -)."""
        kind = self.outcome.split()[0]
        if self.step == "fix":
            return FIX_KINDS.get(kind, NO_OUTCOME), "-"
        issue = self.outcome.split("#", 1)[1] if kind in ("parked", "commented") else "-"
        return kind, issue

    def label(self):
        """`item N`, or `item N (review)` / `item N (fix)` for a step."""
        return f"item {self.n}" + ("" if self.step == "item" else f" ({self.step})")

    def parts(self):
        """The item and its steps that ran."""
        return [p for p in (self, self.review, self.fix) if p is not None]

    def review_cell(self):
        """The #31 table's review column (see the module docstring)."""
        review = self.review
        if review is None:
            return "-"
        if review.trouble():
            return "failed"
        k = review.findings or "?"
        if k == "0":
            return "clean"
        cell = f"{k} finding{'' if k == '1' else 's'}"
        fix = self.fix
        if fix is None:
            return cell + ", not fixed"
        kind, _ = fix.kind()
        return cell + {"fixed": f", {fix.outcome}", "nothing": ", nothing to fix",
                       "gaveup": ", gave up"}.get(kind, ", fix failed")

    def end(self):
        if self.exit in TIMED_OUT:
            return "timed out"
        if self.stream_error:
            return "no stream"
        if self.result is None:
            return "no result"
        if self.subtype != "success":
            return nr.text(self.subtype)
        if self.exit:
            return f"exit {self.exit}"
        return "success"

    def row(self, window):
        def cell(value):
            return "" if value is None else " ".join(str(value).split())
        tokens = list(self.tokens.values())
        total_in = sum(t[0] for t in tokens) if tokens else None
        total_out = sum(t[1] for t in tokens) if tokens else None
        cost = None if self.cost is None else f"{self.cost:.4f}"
        denials = len(self.denials) if self.result else None
        outcome = self.outcome
        if self.step == REVIEW and self.findings:
            outcome = f"review, {self.findings} findings"
        return [cell(v) for v in [f"{window}/{self.name}", outcome, self.exit, self.subtype,
                                  self.minutes, cost, total_in, total_out, self.turns,
                                  denials, self.session]]

    def notes(self):
        if self.stream_error or self.step == REVIEW:
            return []
        if self.init is None:
            return ["no init line in the stream"]
        if self.agents is None:
            return ["init does not list agents"]
        return []

    def trouble(self):
        """The reasons this item needs a look, as Markdown bullet bodies. A
        review step's refused actions, missing OUTCOME line and agent types do
        not count."""
        reasons = []
        review = self.step == REVIEW
        if self.stream_error:
            reasons.append(self.stream_error)
        if self.exit is None:
            reasons.append("no meta, exit unknown" if self.meta is None
                           else "exit unknown (the meta file has no `exit=` number)")
        elif self.exit:
            timed = ", timed out" if self.exit in TIMED_OUT else ""
            reasons.append(f"exit {self.exit}{timed}")
        if self.result is None and not self.stream_error:
            reasons.append("no result line in the stream (the run was killed or crashed)")
        elif self.result is not None:
            if self.subtype != "success" or self.result.get("is_error"):
                errors = self.result.get("errors")
                said = ""
                if isinstance(errors, list) and errors:
                    said = ": " + "; ".join(cut(e) for e in errors[:3])
                reasons.append(f"result `{nr.text(self.subtype)}`, is_error "
                               f"{nr.text(bool(self.result.get('is_error')))}{said}")
            if self.denials and not review:
                reasons.append(self.denial_lines())
            if self.outcome == NO_OUTCOME:
                reasons.append("no OUTCOME line in the last message")
        if self.agents is not None and not review:
            missing = [a for a in AGENTS if a not in self.agents]
            if missing:
                reasons.append("init does not offer the agent type(s) " + ", ".join(missing))
        if self.cleanup:
            reasons.append(f"the runner had to clean up: {self.cleanup}")
        return reasons

    def denial_lines(self):
        lines = [f"{len(self.denials)} refused action(s):"]
        for d in self.denials[:MAX_DENIALS]:
            lines.append(f"  - `{nr.text(d.get('tool_name'))}`: "
                         f"`{cut(json.dumps(d.get('tool_input'), sort_keys=True))}`")
        if len(self.denials) > MAX_DENIALS:
            lines.append(f"  - … and {len(self.denials) - MAX_DENIALS} more")
        return "\n".join(lines)

    def item_line(self):
        """The one line --item prints for the runner."""
        kind, issue = self.kind()
        return (f"cost={self.cost or 0:.4f} minutes={self.minutes or 0:.1f} "
                f"trouble={1 if self.trouble() else 0} outcome={kind} issue={issue} "
                f"pr={self.pr or '-'}")

    def trouble_comment(self, when, reasons, shown_stream):
        lines = [f"**Agent window {when}, {self.label()}** needs a look", ""]
        lines += [f"- {reason}" for reason in reasons]
        lines += ["", f"- stream: `{shown_stream}`"]
        if self.session:
            lines.append(f"- session: `{self.session}`; read the transcript with "
                         f"`claude --resume {self.session}` from the repository root")
        else:
            lines.append("- session: none in the stream")
        lines.append(f"- outcome: {self.outcome}")
        if self.step == "item":
            lines.append(f"- candidates offered: {self.candidates or '(not given)'}")
        else:
            lines.append(f"- pull request: {'#' + self.pr if self.pr else '(not given)'}")
        return "\n".join(lines) + "\n"


def items_of(window_dir):
    """The window's items in numeric order: every <n>.jsonl, and every <n>.meta
    without a stream, each with its review and fix steps when there are
    <n>.review.* or <n>.fix.* files. Raises OSError when the directory cannot
    be read."""
    numbers, steps = set(), set()
    for path in Path(window_dir).iterdir():
        match = ITEM.match(path.name)
        if match:
            numbers.add(int(match.group(1)))
        match = STEP.match(path.name)
        if match:
            steps.add((int(match.group(1)), match.group(2)))
    items = []
    for n in sorted(numbers):
        item = Item(Path(window_dir) / f"{n}.jsonl")
        for step in ("review", "fix"):
            if (n, step) in steps:
                setattr(item, step, Item(Path(window_dir) / f"{n}.{step}.jsonl", step=step))
        items.append(item)
    return items


def total(values):
    """The sum of the known VALUES, None when none is known."""
    known = [v for v in values if v is not None]
    return sum(known) if known else None


def roadmap_comment(when, items, stop, trouble_ref=None):
    parts = [p for i in items for p in i.parts()]
    minutes = sum(p.minutes or 0 for p in parts)
    cost = sum(p.cost or 0 for p in parts)
    count = f"{len(items)} item{'' if len(items) == 1 else 's'}"
    lines = [f"**Agent window {when}** (unattended): {count}, {minutes:.1f} min, ${cost:.2f}",
             "", "| # | outcome | review | min | turns | spend | refused | end |",
             "|---|---|---|---|---|---|---|---|"]
    for i in items:
        spent = total(p.cost for p in i.parts())
        spend = "?" if spent is None else f"${spent:.2f}"
        cells = [i.n, i.outcome, i.review_cell(), unknown(total(p.minutes for p in i.parts())),
                 unknown(i.turns), spend, sum(len(p.denials) for p in i.parts()), i.end()]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |")
    tokens = {}
    for p in parts:
        for model, (a, b) in p.tokens.items():
            old = tokens.get(model, (0, 0))
            tokens[model] = (old[0] + a, old[1] + b)
    lines += ["", f"- stopped because: {stop or 'not stated'}",
              f"- tokens: {spend_of(tokens)}",
              f"- candidates offered to item {items[0].n}: "
              f"{items[0].candidates or '(not given)'}"]
    notes = {}
    for p in parts:
        for note in p.notes():
            notes.setdefault(note, []).append(p.n if p.step == "item" else f"{p.n} {p.step}")
    lines += [f"- note: {note} (item {', '.join(ns)})" for note, ns in notes.items()]
    for i in items:
        shown = i.lines[:MAX_LINES]
        if len(i.lines) > MAX_LINES:
            shown.append(f"… and {len(i.lines) - MAX_LINES} more lines")
        if i.fix is not None:
            shown += [f"fix: {line}" for line in i.fix.lines[:MAX_FIX_LINES]]
        if shown:
            lines += ["", f"**{i.n}.** " + "\n".join(shown)]
    if trouble_ref:
        lines += ["", f"Needs a look: {trouble_ref}"]
    return "\n".join(lines) + "\n"


def append_rows(runs, rows, dry_run):
    lines = ["\t".join(row) for row in rows]
    if dry_run:
        for line in lines:
            print(f"would append to {runs}: {line}")
        return
    runs.parent.mkdir(parents=True, exist_ok=True)
    new = not runs.exists() or runs.stat().st_size == 0
    with runs.open("a") as f:
        if new:
            f.write("\t".join(HEADER) + "\n")
        f.write("".join(line + "\n" for line in lines))


def trouble_issue(issues, dry_run):
    """The number of the open `agent-run` issue, created when there is none
    (None on a dry run that would create it)."""
    found = nr.open_issue(LABEL, issues)
    if found is not None:
        return found[0]
    flags = [arg for name in LABELS for arg in ("--label", name)]
    out = nr.post(["issue", "create", *flags, "--title", TITLE], ISSUE_BODY, dry_run)
    if dry_run:
        return None
    created = out.strip().rstrip("/").rsplit("/", 1)[-1]
    if not created.isdigit():
        raise RuntimeError(f"gh issue create printed no issue URL: {out.strip()!r}")
    issues.set(LABEL, int(created))
    return int(created)


def report(window_dir, items, stop, repo_dir, runs, issues, dry_run):
    name = Path(window_dir).name
    when = when_of(name)
    parts = [p for i in items for p in i.parts()]
    append_rows(runs, [p.row(name) for p in parts], dry_run)
    troubled = [(p, p.trouble()) for p in parts]
    troubled = [(p, reasons) for p, reasons in troubled if reasons]
    ref = None
    if troubled:
        n = trouble_issue(issues, dry_run)
        ref = f"#{n}" if n is not None else "#<new agent-run issue>"
        for item, reasons in troubled:
            nr.post(["issue", "comment", str(n) if n is not None else "<new>"],
                    item.trouble_comment(when, reasons, nr.shown(item.stream, repo_dir)),
                    dry_run)
    nr.post(["issue", "comment", str(ROADMAP)], roadmap_comment(when, items, stop, ref),
            dry_run)
    count = f"{len(items)} item{'' if len(items) == 1 else 's'}"
    done = f"window {name}: {count}; {'would post' if dry_run else 'posted'} on #{ROADMAP}"
    if troubled:
        names = ", ".join(p.label().removeprefix("item ") for p, _ in troubled)
        done += f"; trouble (item {names}) on {ref}"
    return done


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("window_dir", nargs="?", help="a window's directory, agent/<UTC stamp>")
    mode.add_argument("--item", metavar="STREAM", help="print one item's line for the runner")
    mode.add_argument("--skipped", metavar="REASON", help="record a window that did not start")
    ap.add_argument("--exit", type=int, dest="exit_code",
                    help="with --item: the exit status (default: from <n>.meta)")
    ap.add_argument("--cleanup", help="with --item: what the runner had to clean up "
                    "(default: from <n>.meta)")
    ap.add_argument("--step", choices=STEPS,
                    help="with --item: an item (default) or its review or fix step")
    ap.add_argument("--stop", help="why the window stopped")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the rows and the gh writes instead of making them")
    ap.add_argument("--repo-dir", type=Path, default=REPO,
                    help="the checkout whose agent/runs.tsv and agent/issues.json are "
                    "used (default: this one)")
    args = ap.parse_args(argv)
    if args.item is None and (args.exit_code is not None or args.cleanup is not None
                              or args.step is not None):
        ap.error("--exit, --cleanup and --step go with --item")
    if args.window_dir is None and args.stop is not None:
        ap.error("--stop goes with WINDOW_DIR")
    if args.item is not None:
        print(Item(args.item, args.exit_code, args.cleanup, args.step or "item").item_line())
        return 0
    runs = args.repo_dir / "agent" / "runs.tsv"
    prefix = "agent-report: " + ("dry run: " if args.dry_run else "")
    if args.skipped is not None:
        stamp = datetime.now(timezone.utc).strftime(STAMP)
        row = [stamp, "skipped: " + " ".join(args.skipped.split())] + [""] * (len(HEADER) - 2)
        append_rows(runs, [row], args.dry_run)
        print(prefix + "skip recorded")
        return 0
    try:
        items = items_of(args.window_dir)
    except OSError as exc:
        print(f"agent-report: cannot read {args.window_dir}: {exc}", file=sys.stderr)
        return 1
    if not items:
        print(f"agent-report: no items (<n>.jsonl or <n>.meta) in {args.window_dir}",
              file=sys.stderr)
        return 1
    issues = nr.Remembered(args.repo_dir / "agent" / "issues.json", args.dry_run)
    try:
        done = report(args.window_dir, items, args.stop, args.repo_dir, runs, issues,
                      args.dry_run)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"agent-report: {exc}", file=sys.stderr)
        return 1
    print(prefix + done)
    return 0


if __name__ == "__main__":
    sys.exit(main())
