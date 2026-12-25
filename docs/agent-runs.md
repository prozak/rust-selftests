# Unattended agent windows

A systemd user timer starts an agent window on this machine at 05:00,
09:00, 13:00, 17:00 and 21:00 local time. A window runs
`claude -p` once per item of the `auto-ok` queue, one item after another,
each in a fresh session that follows `docs/agent-run-prompt.md`: take one
item, work it by the `auto-ok` rule of CLAUDE.md, end with a pull request,
a parked note or a finding on the issue. Nothing is merged and nothing is
pushed to `main`. The units are in `systemd/`;
`scripts/agent-install.sh` links them into the user manager, reloads it and
enables the timer. The service runs `scripts/agent-run.sh` at `Nice=10`
with a limit of 4 hours 10 minutes.

## When a window does not start

`agent-run.sh` checks, in this order, and skips the window when:

- `agent/.lock` is held: another window is running;
- the checkout is not on `main`, or tracked files are modified;
- the checkout has untracked files that are not ignored, so that the WIP
  sweep after an item commits only what the window made;
- `nightly/.lock` or `$SELFTESTS_OUTPUT/.ci-nightly.lock` is held (the
  nightly or a gate), or `equiv/guard.py` or `equiv/check.py` of this
  checkout runs (its working directory is in the repository, or it was
  started by a path into it; another project's script of that name does
  not count);
- `rust-selftests-nightly.service` is active;
- an attended Claude session is open in the project: a `claude` process
  whose working directory is the directory above the repository or
  anything below it. The runner's own ancestors do not count, so a window
  started by hand from inside an attended session runs, and the file
  `agent/observer-ok` turns this check off (see "Observing from an open
  session").

It then takes `agent/.lock` for the whole window, runs
`git fetch --prune origin` and `git merge --ff-only origin/main` (a failure
of either is a skip), skips when `main` is then not exactly `origin/main`
(an item's branch is cut from the local `main`, so unpushed commits would
end up in its pull request; push first). It then skips when
`scripts/agent_queue.py --fingerprint` (a hash of the queue with each
issue's `updated_at`, the `--open-pr-files` lines and `origin/main`'s
commit) is stored in `agent/nothing-fingerprint`, less than 24 hours old,
by an item that found nothing to do among the same candidates: "nothing
changed since window <stamp> found nothing to do" (or "since item <n> of
window <stamp>" when that was not an item 1). When the fingerprint cannot
be computed the window goes on. Last it asks `scripts/agent_queue.py` for
the queue: the
open `auto-ok` issues that have no open pull request from an `auto/<N>-*`
branch; an issue also labelled `checklist` lists independent items and
stays in the queue beside its open pull requests. An empty queue, or a
failed lookup, is a skip too. A skip prints `agent: skipped: <reason>` in
the journal and appends a row to `agent/runs.tsv`; nothing is posted and
nothing is spent.

`scripts/agent-run.sh --dry-run` makes the same checks and the queue
lookup, prints each check's result, `would skip: <reason>` for every check
that would skip (the fingerprint's too, or "fingerprint differs from the
last empty window"), the candidates and the exact `claude` command for the
first item. It fetches nothing, takes no lock, creates no file and reports
nothing.

## Observing from an open session

To let windows run while a Claude session stays open in the project only
to watch them, create the marker with `touch agent/observer-ok` (`agent/`
is git-ignored, and retention never deletes the marker). A window then
prints `agent: an attended Claude session is open (pid N, cwd X);
agent/observer-ok is present, going on` instead of skipping; all the other
checks still apply. The observing session must only read: a window needs
a clean tree, and its clean-up commits any leftover edit to an
`auto/wip-*` branch. Delete the marker to go back to skipping.

## The loop and its limits

Each item gets what is left of the window: `timeout --signal=INT` with the
minutes left (the run gets SIGINT, which ends its turn cleanly, and is
killed two minutes later) and `--max-budget-usd` with the money left. The
candidates exclude the issues already tried in this window: the issue an
item reported, and every issue for which it created a local `auto/<N>-*`
branch, except after an item that opened a pull request: its issue is left
to the queue, which passes it over while the pull request is open unless
it is a checklist issue, whose next item a later run of the window may
take. The prompt also names a file listing the paths changed by open
`auto/*` pull requests (`<path>\t#<pull>`; for `qemu/gate/baseline.tsv`
and `equiv/results/baseline.tsv` one `<path>[<row name>]\t#<pull>` line
per changed row, the plain line when GitHub gives no patch), so that an
item whose change would conflict with one is passed over.
Before every later item the fingerprint of the candidates it would be
offered (`--fingerprint --exclude "<tried>"`) is looked up the same way;
a stored one means no `claude` run for them (see the class phase below).
`scripts/agent_queue.py --open-prs` lists those pull requests,
`#<pull>\t<branch>\t<state>\t<title>` with state `conflict`, `ok` or
`unknown`.

The window stops before the next item when fewer than 45 minutes or $8
are left, when the item limit is reached, or when the nightly service
became active or one of the two locks above is held. It stops after an
item that is in trouble (see below) or that ended without an OUTCOME
line. An item that found nothing to do (`OUTCOME: nothing`) and was not in
trouble adds the fingerprint of the candidates it was offered to
`agent/nothing-fingerprint`; no other outcome changes that file (a stored
fingerprint stops matching once the queue, the open pull requests or
`main` change, and is ignored after 24 hours, so a wrong "nothing" costs
at most one item a day). A cleanly parked item does not stop the window.
After an item that opened a pull request, its review and fix round
(below) runs before the next item.

When the queue less the issues tried is empty, when its fingerprint is
stored, or after an item that found nothing to do, the window enters the
class phase instead of stopping: it offers one issue at a time, alone
(`scripts/agent_queue.py --only <N>`), for another item: an issue tried
in this window, labelled `checklist`, whose items of this window all
ended in a comment or a park, while it has had fewer than
`AGENT_CLASS_ITEMS` items in this window (the first one counted), in the
order the issues were tried. Such an item's prompt says that earlier
items of this window took instances of the issue and that an instance
already noted as parked or done in its comments is not to be taken again.
An issue `--only` no longer offers, whose `--only` fingerprint is stored,
or whose item ends in anything but a comment or a park (`nothing`
included) is not offered again; the window stops when no issue is left,
with the reason that sent it to the class phase ("queue empty", "nothing
changed since item <n> of window <stamp> found nothing to do (candidates
...)", or "item <n> did nothing" for the last item that found nothing). A
candidate set passed over this way starts no `claude` run and leaves no
row in `agent/runs.tsv`; the reason appears on #31 as "stopped because:".
The time and money limits above apply before each item of the class phase
too, and the class phase never goes back to the queue.

The limits come from the environment of the service or of a hand start:

| variable | default | meaning |
|---|---|---|
| `AGENT_BUDGET_USD` | 40 | the window's budget |
| `AGENT_WINDOW_MIN` | 230 | the window's minutes, counted from the start of the script |
| `AGENT_MIN_LEFT_MIN` | 45 | no new item with fewer minutes left |
| `AGENT_MIN_LEFT_USD` | 8 | no new item with less money left |
| `AGENT_MAX_ITEMS` | 0 | at most this many items (0: no limit) |
| `AGENT_CLASS_ITEMS` | 3 | at most this many items of one checklist issue a window through the class phase (1: no class phase) |
| `AGENT_KEEP` | 30 | window directories kept |
| `AGENT_MODEL` | fable | the `--model` of every item |

230 minutes leave ten before the next firing.

## Review and fix round

After an item that ends with `OUTCOME: pr <url>`, is not in trouble and left
a clean `main`, the runner reviews that pull request and gives it one fix
round, each in its own fresh `claude -p` with the same flags as an item:

1. **Review**: `claude -p "/code-review <level> <pr> --comment"`, at the
   level the issue's `<!-- agent-seed ... review=low|medium|high -->` marker
   asks for, the issue read from the pull request's branch `auto/<issue>-...`
   (`scripts/agent_queue.py --review-level-pull <pr>`; `--review-level
   <issue>` when the item's line names the issue), else
   `AGENT_REVIEW_LEVEL`; it posts
   its findings as inline review comments on the pull request (each starts
   with its class: "Pre-existing (not from this change ...)", "Nit
   (optional)", or a finding about the change). Afterwards the runner counts
   the inline comments on the pull request
   (`scripts/agent_queue.py --pr-comments <pr>`; `?` when that fails).
   Refused actions of a review are counted and shown but are not trouble.
2. **Fix**, only when the count is a number above 0 and the review was not
   in trouble: `claude -p "Read docs/agent-fix-prompt.md and follow it. Pull
   request: <pr>."`. The fix round sorts the comments, has an agent fix those
   about the change (and one-line nits), runs `scripts/accept.sh`, pushes to
   the pull request's branch, replies to each comment and files the
   pre-existing findings in one `review-finding` issue. Its last message
   starts with `OUTCOME: fixed A of B`, `OUTCOME: nothing to fix` or
   `OUTCOME: gave up`; giving up is reported, not trouble.

Each step gets the smaller of what is left of the window and its own cap;
both are skipped, without ending the window, when fewer than 5 minutes or
$1 are left. After each step the checkout is put back on a clean `main` as
after an item (a WIP branch is named `auto/wip-<stamp>-<n>-review` or
`-fix`). A step in trouble, or a checkout not back on a clean `main`, ends
the window ("trouble in item n (review)" / "(fix)"); its cost counts toward
the window's budget either way.

| variable | default | meaning |
|---|---|---|
| `AGENT_REVIEW` | 1 | 0 turns the review and fix round off |
| `AGENT_REVIEW_LEVEL` | medium | the `/code-review` level when the issue's marker names none: low, medium or high |
| `AGENT_REVIEW_USD` | 6 | a review's budget at most |
| `AGENT_REVIEW_MIN` | 30 | a review's minutes at most |
| `AGENT_FIX_USD` | 10 | a fix round's budget at most |
| `AGENT_FIX_MIN` | 60 | a fix round's minutes at most |

To turn the round off for the timer's windows, add
`Environment=AGENT_REVIEW=0` to the `[Service]` section of
`systemd/rust-selftests-agent.service` and run
`systemctl --user daemon-reload`; for a hand start, set `AGENT_REVIEW=0` in
the environment.

## What a run may do

The prompt is `docs/agent-run-prompt.md`; read it for the exact rules. A
run starts with `--permission-mode auto --permission-prompts none`: an
action that would ask for approval is refused and recorded, never
approved. It works from the repository root, so the versioned settings and
the guard hook in `.claude/` apply; it may not edit anything in
`scripts/protected-files`, merge, push to `main`, run `rm`, `mv`, `curl`,
`wget`, `sudo`, `git stash` or install a swap. `ANTHROPIC_API_KEY` is
removed from its environment, so it always uses the subscription login.

After each item the runner puts the checkout back on a clean `main`. When
the tree is dirty it commits everything, untracked files included, as
`WIP: interrupted unattended run <stamp>/<n>` on the branch the item ended
on, or on a new `auto/wip-<stamp>-<n>` when that was `main`; it never
pushes that commit. A gate or prover of this checkout still running (the
same test as before the window, `scripts/gate.py` included) is noted, not
stopped.
Any of this is written to the item's `cleanup=` line and makes the item
trouble.

## Where things land

- `agent/<stamp>/<n>.jsonl`: item n's stream-json output; `<n>.stderr`
  its standard error; `<n>.meta` the runner's `exit=`, `candidates=`,
  `minutes=` (wall clock, measured by the runner; the result's own
  duration leaves out time between turns) and, when something had to be
  cleaned up, `cleanup=`; `<n>.open-pr-files` the file list the item was
  given.
- `agent/<stamp>/<n>.review.jsonl|.stderr|.meta` and
  `<n>.fix.jsonl|.stderr|.meta`: the review and fix steps of item n's pull
  request; their meta has `exit=`, `pr=`, `minutes=`, `cleanup=` when
  needed, and for the review `findings=` (the inline comment count or `?`).
- `agent/nothing-fingerprint`: one `<fingerprint> <stamp>/<n>` line per
  item that found nothing to do, the newest 20: the fingerprint of the
  candidates item n of window `<stamp>` was offered (`--fingerprint
  --exclude ...` or `--only N`). A line `<fingerprint> <stamp>`, the format
  of runners that recorded only item 1, is read as item 1's; lines older
  than 24 hours are ignored.
- `agent/runs.tsv`: one row per item, per step (stamp column
  `<stamp>/<n>.review`, `<stamp>/<n>.fix`) and per skipped window.
- Issue #31: one dated comment per window, a line per item (outcome; the
  review column: `-`, `clean`, `<k> findings` with `fixed A of B`,
  `nothing to fix`, `gave up` or `not fixed`, or `failed`; time and spend
  including the steps; refused actions) and the totals.
- The one open issue labelled `agent-run`: one comment per item or step in
  trouble (a non-zero exit or timeout, an error result, a refused action
  outside a review, a missing agent type, no OUTCOME line, a cleanup).
- `journalctl --user -u rust-selftests-agent`: the runner's own lines, each
  starting with `agent: `.

The newest 30 stamped window directories are kept; `runs.tsv`,
`issues.json`, `.lock`, `nothing-fingerprint` and directories under
`agent/` with any other name are never deleted.

To read an item's whole transcript, take its session id from the `result`
line of the stream, the trouble comment or `runs.tsv` and run
`claude --resume <session id>` from the repository root.

## By hand, and how to stop it

Start one item by hand, from a clean `main`:

    AGENT_MAX_ITEMS=1 scripts/agent-run.sh

Stop everything: `scripts/agent-install.sh --uninstall` (disables the timer
and removes both links), or only the timer with
`systemctl --user disable --now rust-selftests-agent.timer`. A window
that is running is stopped with
`systemctl --user stop rust-selftests-agent.service`. A window stopped
that way is killed without the back-to-main step and without a report;
afterwards check `git status -sb` in the checkout and `git checkout main`
if needed. The next window skips until the checkout is a clean `main`.

## Apart from the nightly

The nightly fires at 03:00, outside the windows' hours. Each side skips
while the other runs: a window skips, and stops before its next item, when
the nightly service is active or the nightly's locks are held, and
`scripts/nightly-run.sh` skips while `agent/.lock` is held. Every item
ends on a clean `main`, which the nightly needs to run.

Limits: a timer fires only while WSL and the user manager are up, and a
missed window is not caught up (`Persistent=false`).
