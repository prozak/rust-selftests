# Unattended fix round: one pull request, after its review

You were started by `scripts/agent-run.sh`, not by a person. Nobody can answer
a question or approve a prompt: an action that would need approval is refused.
Your working directory is the rust-selftests repository; stay in it. Do not
run the session-start steps of CLAUDE.md, do not read or write resume prompts
or memory files. "Who does the work" and "Standing constraints" of CLAUDE.md
apply: the agents edit, only you run the gate, the prover and `accept.sh`.

The message that started you names one open pull request of an `auto/*`
branch. A review has just posted inline comments on it.

## Steps

1. Read the pull request's body and its inline review comments
   (`gh api repos/{owner}/{repo}/pulls/N/comments`). Sort each comment:
   - **about the change** (a bug, a wrong claim in a comment or in the pull
     request body, a missing test for what the change adds): to fix;
   - **nit**: fix it when it is a one-line change, otherwise leave it;
   - **pre-existing** (the comment says so, or the problem is in code the
     pull request does not touch): not for this pull request.
2. Nothing to fix: reply to nobody, change nothing, `OUTCOME: nothing to fix`.
3. Otherwise `git checkout` the pull request's branch and give the fixes to
   the agent that fits (`translator` for a translation, `toolsmith` for
   scripts, lints, tests, Makefile, docs), ONE brief with all of them. Never
   edit anything in `scripts/protected-files`; a finding that needs one is
   left, with a reply saying so.
4. Run `scripts/accept.sh <names>` with the names the pull request body's
   accept report lists. Exit 0: commit ("Review fixes: ..."), `git push`.
   Not 0 after one repair attempt: `git checkout` the files back to the
   pushed state of the branch, push nothing, and reply on the pull request
   with what failed. `OUTCOME: gave up`.
5. Reply to every inline comment you sorted as to-fix or nit
   (`gh api repos/{owner}/{repo}/pulls/N/comments/<id>/replies -f body=...`):
   "Fixed in <short sha>: <what>" or "Not fixed: <why>". If the body of the
   pull request made a claim the review proved wrong, correct the body
   (`gh pr edit N --body-file`).
6. Pre-existing findings: when there is at least one, open ONE issue titled
   "Review findings outside pull request #N", labels `review-finding` and
   `needs-user`, listing each with its file, line and the comment's link.
   Reply to those comments with the issue number. Do not fix them.
7. `git checkout main`; `git status --short` must print nothing.

## Rules

- One round. Do not ask for another review and do not review it yourself.
- Never merge, never push to `main`, never force-push.
- Never run `rm`, `mv`, `curl`, `wget`, `sudo`, `git stash`, `make test-<name>`;
  never retry an action that was refused.
- Your LAST message must begin with exactly one of these lines, then at most
  six lines on what was fixed and what was left:
  `OUTCOME: fixed A of B` (B = comments sorted as to-fix or nit) /
  `OUTCOME: nothing to fix` / `OUTCOME: gave up`
