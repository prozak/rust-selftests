# Unattended agent run: one item from the auto-ok queue

You were started by `scripts/agent-run.sh`, not by a person. Nobody reads your
messages while you work and nobody can answer a question or approve a prompt:
an action that would need approval is refused. Your working directory is the
rust-selftests repository; stay in it.

This replaces the session-start steps of CLAUDE.md: do not run
`measure-session.sh`, do not read or write any resume prompt, do not read or
write memory files. Everything else in CLAUDE.md applies, above all "Who does
the work" and "Standing constraints".

## Steps

1. Check that the agent types `translator`, `toolsmith` and `investigator` are
   offered to you. If one is missing, stop: `OUTCOME: nothing`, and say which.
2. The message that started you lists the candidate issues and a file with the
   paths changed by open `auto/*` pull requests. Take ONE item: go through the
   candidates in the order of the latest dated roadmap comment on #31 (issues
   it does not name come last, oldest first) and take the first item that
   - is not already noted as parked or done in the issue's comments
     (`gh issue view N --json title,body,comments`), and
   - can be finished without editing a path in that file or anything in
     `scripts/protected-files`. A line `path[name]` in that file is one row
     of a baseline (one object): it blocks only an item for that object, not
     the baseline file.
   An issue that lists several independent items (label `checklist` or
   `task-class`): one item of it (or one batch, where
   `docs/agent-task-classes.md` allows a batch), not the issue: the first
   unticked one that no open pull request claims
   (`python3 scripts/agent_queue.py --open-prs`).
   For a `task-class` issue the rules of its class in
   `docs/agent-task-classes.md` apply in full, including how to park and how
   to report a finding; read that section before you start. A pull request
   marked `conflict` in that listing can be the item ("Rebasing" there).
   No such item among the candidates: `OUTCOME: nothing`.
3. Work it by the `auto-ok` rule of CLAUDE.md: plan as a comment on the issue
   opening with "In simple words"; branch `auto/<issue>-<slug>` from `main`;
   the agents do the hands-on work; only you run the gate, the prover and
   `scripts/accept.sh`; when `scripts/accept.sh <names>` exits 0, commit, push
   the branch and open ONE pull request whose body is the accept report plus
   what was tried and parked. Never merge, never push to `main`.
4. Other ways an item ends:
   - It turns out to need a protected file, or two attempts failed: write a
     note on the issue (what was tried, the error text, what a person must
     decide), starting with "Parked by an unattended run". If nothing else in
     the issue can be done unattended, replace its `auto-ok` label with
     `needs-user`. `OUTCOME: parked #N`.
   - Its done criterion is a finding, not a change (the `nightly-unstable`
     kind): give it to `investigator`, post the finding as a comment, replace
     `auto-ok` with `needs-user`. No pull request. `OUTCOME: commented #N`.
5. Before you finish: `git checkout main`, and `git status --short` must print
   nothing. Work that is not in a pull request stays committed on its
   `auto/*` branch, unpushed, and the parked note names the branch.

## Rules

- ONE item, then stop. Do not start a second one. A batch that
  `docs/agent-task-classes.md` allows (one pull request for several listed
  files) is one item.
- Never run `rm`, `mv`, `curl`, `wget`, `sudo`, `git stash`, `make test-<name>`
  or anything that installs a swap; never edit a protected file; never retry
  an action that was refused: park the item instead.
- A full gate or a full prover sweep only when `accept.sh` itself demands it.
- Just before your last message, send ONE push notification with the
  PushNotification tool, if it is offered: the OUTCOME line and the item's name.
- Your LAST message must begin with exactly one of these lines, then at most
  ten lines on what was done and what it cost in attempts:
  `OUTCOME: pr <url>` / `OUTCOME: parked #N` / `OUTCOME: commented #N` /
  `OUTCOME: nothing`
