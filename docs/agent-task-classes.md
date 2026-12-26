# Task classes for unattended runs

A task class is a KIND of task the user approved once. Each class has one parent issue
(labels `auto-ok` + `task-class`) whose body is a checklist of instances, kept up to date by
`scripts/agent_seed.py` (run by the nightly; `--dry-run` shows what it would change). An
unattended run (docs/agent-run-prompt.md) takes ONE instance: the first unticked line that
no open pull request claims (`python3 scripts/agent_queue.py --open-prs` lists them; a
claim is the instance's name in a branch name or title, or its file among the changed files).
A window offers a class issue with the queue once; when nothing else is left it may offer a
`checklist` class issue again, alone, up to `AGENT_CLASS_ITEMS` (default 3) items of it a
window, as long as its items ended in a comment or a park (docs/agent-runs.md, "The loop and
its limits"). Each of those runs is told that an instance commented or parked earlier in the
window (still unticked until the nightly's seed run) is not to be taken again.

Rules for every class:

- Branch `auto/<parent issue>-<instance name>`; the pull request title starts with the
  instance's name. The plan comment ("In simple words") goes on the parent issue, one short
  paragraph, naming the instance.
- Never edit anything in `scripts/protected-files`. No waiver, no known-bad entry, no
  baseline reseed, no pin bump, nothing sent upstream. A prover or gate defect found on the
  way is a finding (class F form), not a fix.
- Never tick or edit the checklist: the seed script does it. A run reports through the pull
  request or through one of the two comment forms below, which the script reads.
- Parking (two failed attempts, or a protected file is needed): a comment on the parent
  issue that contains ``Parked by an unattended run: `<name>` `` followed by what was
  tried, the error text and what a person must decide. The label of the parent issue stays.
  `OUTCOME: parked #<parent>`.
- A class issue labelled `checklist` may have several open pull requests at once, one per
  instance. One without it has one open pull request at a time. Live classes: B, D, F, G
  (E is hand-written lists); A is retired, C not approved.

## A. Clean-up that leaves the built object unchanged (#83): RETIRED (2026-12-25, #126)

The done check was the md5 of the whole `bld/<name>.bpf.o`, and any real clean-up moves the
debug sections (line numbers, source text) even when no instruction changes; the
measurements are in the parked note on #126. The bit-for-bit rule is not loosened for
unattended runs. Shared type definitions, one home per family of tests, become a separate
attended design task. `agent_seed.py` no longer creates or refreshes this class's issue (its
ranking code is kept, unused).

## B. Idiomatic variant (#110)

A second version of a translated test, written with natural Rust data structures. The pilot
#122 passed (three variants).

- **Instance:** one object from the candidate table of `docs/idiomatic-survey.md` (#112)
  that has no `progs/idiomatic/<n>.rs` yet and whose first version is PASS in
  `qemu/gate/baseline.tsv`; small ones whose consumer checks behaviour come first. The line
  names the structures the survey saw. Generated objects (`progs/<n>.rs` written by
  `scripts/naked_gen.py`) are left out, and arena collections until prozak/libarena-rs#3.
- **Work:** one `translator` writes `progs/idiomatic/<n>.rs` by TRANSLATING.md "Idiomatic
  variants". `progs/<n>.rs` is not edited; same programs, sections, maps, globals and test
  tags. The header comment says what replaced what, what stayed C-shaped and why, and what
  the original tested that the variant no longer does.
- **Pull request:** one variant each, branch `auto/<parent>-<n>`. It reports the `unsafe`
  count and the instruction count per program for C, first version and variant.
- **Done check:** `scripts/accept.sh idiomatic/<n>` exits 0. The pull request adds the
  `idiomatic/<n>` baseline rows and changes no other row. A prover verdict other than EQUIV
  is described with the reason, not hidden.
- **Finding:** a variant that will not build, load or pass after two attempts is a result: a
  comment on the parent issue that contains ``Finding: `<n>` ``, then the smallest
  reproducer and where the bug is (rustc, LLVM BPF backend, our build passes, the
  verifier). The name in the mark is the bare object name, as listed (`idiomatic/<n>` is
  accepted too, also when parking). No pull request. `OUTCOME: commented #<parent>`.
- **Never:** bend the variant until it passes; use an allocator or `alloc` collections.

## C. Verus copy (#111): NOT APPROVED YET

Waits for the pilot #123. Done check `make verus-<n>`, one deliberately broken bound
rejected, a row in the notes.

## D. Lint warnings

- **Instance:** one object with at least one `WARN` from `python3 scripts/translint.py <name>`.
- **Work:** make the translation match the C so the warning goes; or, when the warning is
  wrong for this object, a `// translint: allow(<class>)` line with the reason (TRANSLATING.md).
  Check the C source and the C object before deciding which.
- **Done check:** the listed warnings no longer print, `scripts/accept.sh <name>` exits 0.
- **Never:** edit `translint.py` to silence a warning (a wrong lint is a finding).

## E. Translation repairs

- **Instances:** the lists in the existing issues #89 (twins that differ from their C), #69
  (generated files that drift from `naked_gen.py`) and #86; they are hand-written
  checklists labelled `checklist`, not generated. One listed item per run for #89 and
  #86; one batch per run for #69 (below).
- **Done check:** `scripts/accept.sh <name>` exits 0; the pull request says what differed
  from the C and what the object has now.
- **Parking** goes on that issue, in the form above.
- **Batch (#69 only):** one pull request holds up to 10 of the listed files, taken in name
  order, skipping files an open pull request already has (the open pull request file list
  the run was given, `python3 scripts/agent_queue.py --open-pr-files`). Branch
  `auto/69-batch-<first name>`; the title lists the names (or the first name and the count
  when that is too long). `scripts/accept.sh <all names>` must exit 0. A file that fails
  leaves the batch (take its change back) and is parked in the usual form; the rest goes
  ahead. The review level stays the default, because the objects' BTF changes.

## F. Findings, no change

- **Instance:** an open `review-finding` issue (`#<n>`), or an object whose prover verdict
  is BAIL, ERROR, UNKNOWN or TIMEOUT.
- **Work:** `investigator` only. No branch, no pull request, no file changed.
- **Done check:** a comment on the parent issue that contains ``Finding: `<name>` ``, then
  the finding: file and line, what is wrong or why the prover stops, what a fix would
  touch, and whether an existing issue covers it (#71, #28, #13 for prover bails: add the
  object's name there too when it is the same cause). For an instance that is an issue,
  post the finding there as well and replace that issue's `review-finding` label with
  `needs-user`. `OUTCOME: commented #<parent>`.
- **Never:** change the label of the parent issue.

## G. New translation

The list is the untranslated pool of `scripts/survey.sh`, smallest first, less the objects
in `scripts/translate-blocked.tsv` (tab-separated: name, issue, reason; `#` comments): the
objects with a known blocker. Deleting a line there unblocks the object at the next seed
run (a name already ticked on the class issue, for example parked, stays ticked).

- **Instance:** one object from the list (a C program with no `progs/<name>.rs`). `btf__*`
  type fixtures with no program: up to 10 to a pull request, branch
  `auto/<parent>-batch-<first name>`.
- **Work:** one `translator` per object, by TRANSLATING.md; `test_tags!` copied from the C;
  for a fixture, follow the existing `progs/btf__core_reloc_misc.rs`.
- **Done check:** `scripts/accept.sh <names>` exits 0; the object's new row in
  `qemu/gate/baseline.tsv` says PASS (NO-ORACLE or FAIL is not done: park) and its prover
  row, if it has one, is not INEQUIV. The pull request adds the object's baseline rows and
  changes no other row.
- **Allowed besides the translation:** additive bindings in `bpf-rs-core` that leave the
  md5 of every existing `bld/*.bpf.o` as recorded in the gate baseline.
- **Park instead:** a new build pass or marker, a Makefile change, a generator change, an
  entry in non-targets, known-bad or waivers, or two failed attempts. The park note names
  the blocker, so a person can add the object to `scripts/translate-blocked.tsv`.
- **Never:** edit `scripts/translate-blocked.tsv`.

## Rebasing a stale `auto/*` pull request

Not a class with a list: `agent_queue.py --open-prs` marks a pull request `conflict` when
it no longer merges (`unknown` means GitHub has not computed it yet: ask again after a few
seconds). A run may take that as its item when no candidate instance is ahead
of it in roadmap order: check the branch out, `git rebase origin/main`; for a conflict in a
baseline file take main's side and let `scripts/accept.sh <names>` rewrite that pull
request's own rows; any other conflict that is not obvious: park with a comment on the pull
request. When accept exits 0: `git push --force-with-lease` to that branch only, and a
comment on the pull request saying what was rebased. A refused push is a parked item.
`OUTCOME: pr <url>`.
