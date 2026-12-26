# rust-selftests: what every session needs to know

Rust translations of the kernel's BPF selftest programs (`progs/<name>.rs` for
`tools/testing/selftests/bpf/progs/<name>.c`), each checked two ways: the QEMU
gate runs the upstream prog_tests consumer against the Rust object in place of
the C one, and the Z3 prover compares the two objects program by program.
README.md "Start here" / "Status", TRANSLATING.md (idioms, markers, lints) and
docs/ (gate-runtime, ci-nightly, maintainer) are the long form; this file is
the part that was being re-derived at the start of every session.

## Session protocol (user's standing rules)

1. Read the memory index and the resume prompt,
   `~/sources/heimdall_experiment/next-session-prompt.md`; `git status -sb`,
   push first if "ahead".
2. Before any other tool call print the task in simple words (what, why, what
   done looks like; no paths, no jargon). Then, by the kind of work:
   - **`auto-ok` issue** (the queue: `gh issue list --label auto-ok`, oldest
     dated roadmap order on #31 decides ties): post the plan as a comment on
     the issue, opening with "In simple words", and start. No approval. Work
     on a branch `auto/<issue>-<slug>`; when `scripts/accept.sh <names>` exits
     0, open ONE pull request whose body is the accept report plus what was
     tried and parked. Never merge it, never push to `main`.
   - **`needs-user` issue, any change to a judge** (anything in
     `scripts/protected-files`, a waiver, a known-bad entry, a baseline
     reseed), **a pin bump, or anything sent upstream**: `EnterPlanMode`; the
     plan file opens with an "## In simple words" section; implement only
     after approval.
3. Attended sessions: commit locally as work lands; ONE `git push` of all
   commits at session end (the permission prompt is the approval). Then update
   memory
   (`~/.claude/projects/-home-prozak-sources-heimdall-experiment/memory/`),
   overwrite the resume prompt with the Write tool (fixed name, so nothing
   is deleted: `rm` and `mv` prompt on this machine).
4. Report progress every ~5 minutes during long runs. Add follow-up tasks to
   the GitHub issues yourself; never say interactive work cost "$0".

## Who does the work (user's rule, 2026-12-13)

The main session runs on Fable and plans, briefs and judges; it does not write
translations or scripts. Hands-on work goes to the agents in `.claude/agents/`:
`translator` (one object: write/repair, build, translint), `toolsmith`
(scripts, lints, Makefile from a written plan), `investigator` (read-only
diagnosis), all on Opus; `planner` (Fable) only for a design too large to plan
inline or after an Opus agent failed twice on one item. Rules for the lead:

- Only the lead runs the gate, the prover and `scripts/accept.sh`, one heavy
  run at a time. An agent's report is a claim; the accept exit status is the
  result.
- Two failed attempts on one item: re-plan (`planner`) or park it with a note
  on the issue. The lead does not take over the editing.
- Agents share this checkout (a git worktree has no `.build/`, `bld/` or
  `config.mk`): one object per agent, never two agents on one file.
- A brief says: the goal in one sentence; the object or files; the C source
  path; the done criterion; which TRANSLATING.md sections apply; the files not
  to touch; what was already tried, with the error text; what to report.
- Agents start in the session's directory and their files use paths relative
  to this repository: `cd` here before spawning one, and open every brief with
  "Work in `~/sources/heimdall_experiment/rust-selftests`".

`.claude/hooks/guard.py` (PreToolUse, also inside agents) asks before an edit
to anything in `scripts/protected-files`, refuses edits to hash-relevant files
and a second gate or prover while one runs, and refuses `pkill -f` and
`git stash`. Sessions started one directory up load it through
`../.claude/settings.json`. The agents are offered in a session started in any
directory through links in `~/.claude/agents/` to the files here (a session
that was already running when the links were made does not see them).

## Where things are

| thing | path |
|---|---|
| C sources, prog_tests consumers | `.build/bpf-next/tools/testing/selftests/bpf/{progs,prog_tests}` |
| C objects + built selftests (the oracle's tree) | `.build/selftests-output-qemu/` (`SELFTESTS_OUTPUT`); kernel pin in `kernel-commit` |
| LLVM main, 24-dev (llc/opt for Rust, clang for the C objects), bpftool | `.build/llvm/bin/`, `.build/bpftool-output-qemu/bpftool` |
| rust-bpf at `rustbpf-commit` (add_ksyms.py, btf crate) | `../rust-bpf-master` on this machine (`RUSTBPF` in the untracked `config.mk`; `../rust-bpf` is the user's working branch, do not build from it) |
| helper / map / ctx / prog-type bindings (NOT in rust-bpf) | `bpf-rs-core/src/{helpers,maps,ctx,progs}.rs`; `command grep -n 'fn bpf_<name>' bpf-rs-core/src/helpers.rs` |
| built Rust objects | `bld/<name>.bpf.o` |
| idiomatic variants (TRANSLATING.md "Idiomatic variants") | `progs/idiomatic/<name>.rs` -> `bld/idiomatic/<name>.bpf.o`; name `idiomatic/<name>` for every tool and baseline row, C side = `<name>` |
| Verus copies (TRANSLATING.md "Verus copies", docs/verus-feasibility.md) | `verus/<name>.rs` + shared trusted `verus/specs.rs`; `make verus-<name>` (`VERUS` in `config.mk`): lint, Verus proof, `bld/verus/<name>.bpf.o` instructions = `bld/<name>.bpf.o`; not gated, no baseline |
| gate baseline / logs | `qemu/gate/baseline.tsv` (name, rust_md5, c_md5, env_md5, verdict PASS/FAIL/NO-ORACLE, seconds, test_progs summary), `qemu/gate/logs/<name>.log` (Rust) and `<name>.c.log` (C re-check) |
| prover baseline / waivers | `equiv/results/baseline.tsv`, `equiv/waivers.tsv` (in the toolchain hash: adding a waiver = full re-sweep) |
| gate denylist / extra consumers | `scripts/known-bad-tests`, `scripts/extra-consumers` |
| roadmap and pools | issue #31 (latest dated comment), #32 negatives, #45 CO-RE kinds, #73 bench oracle, #71/#28/#13 prover bails, #62 tool, #63 real-world |

## Per-object rhythm

```sh
make $PWD/bld/<name>.bpf.o                          # absolute target; prints each BTF post-pass
python3 scripts/translint.py <name>                 # mechanical lints; test-tags class = C object's BTF is ground truth
.venv/bin/python scripts/gate.py --workers 8 <names>   # QEMU gate, per name, ~12 s a batch; writes baseline rows
.venv/bin/python equiv/guard.py --jobs 8 <names>     # prover (positives only; negatives never load)
.venv/bin/python equiv/check.py <name>               # one object's bail reason / proof detail
scripts/accept.sh [--base REF] <names>               # THE acceptance check: protected files, baseline discipline, ci-fast, translint, gate, prover, freshness, verdicts; exit 0 = may open a PR
make ci-fast                                         # hermetic: pytest equiv/tests, compileall, SEMANTICS.md freshness
```

Survey of what is untranslated: `scripts/survey.sh [-f|-s|-m]` (C progs minus
`progs/*.rs` minus `scripts/non-targets.tsv`; one line per object: lines,
`__failure` count, `__success|__retval` count, SEC count, name, includes;
`-f` pure-failure only, `-s` no `__failure`, `-m` mixed).
`make test-<name>` swaps one object into the shared tree (always `make
restore-all`, then `make restore-<name>` to relink); `gate.py` uses private
per-worker overlays instead and needs no restore.

## Markers the build reads from the .rs (details in TRANSLATING.md)

`// BTF_KSYM: name` (mirror the C's kfunc/ksym proto), `// BTF_KCONFIG: NAME`,
`// BTF_EXTERN: name` (cross-object extern), `// BTF_C_MEMBERS: struct`,
`// BTF_ANON: Type`, `// BTF_C_VOID: c_void`, `// BTF_C_CHAR: u8`,
`// BTF_FWD: S` (incomplete type from an `extern type`), `// BTF_FN_PTR:
struct.member = fn`, `// BTF_TYPE_ID:`, `// BTF_TYPE_INFO:`, `// BTF_ENUM_VALUE:`, `// BPF_NAKED: fn`, `// BPF_PROGRAM_ORDER:`,
`// C_LAYOUT: .data .bss`, `// BTF_WEAK_KFUNC: name`, `// translint: allow(class)`
plus reason. Test-loader expectations: `test_tags! { prog: __failure, __msg("...") }`
copied from the C, relaxing only register/`fp-`/`off=`/insn tokens with `{{regex}}`.
Tags `scripts/btf_test_tags.py` accepts (same spelling as `bpf_misc.h`):
`__failure/__success[_unpriv]`, `__msg/__not_msg/__msg_next[_unpriv]`,
`__retval[_unpriv]`, `__flag`, `__log_level`, `__description`, `__xlated/__jited[_unpriv]`,
`__arch*`, `__auxiliary[_unpriv]`, `__caps_unpriv`, `__skip`, `__stdout/__stderr[_unpriv]`,
`__linear_size`, `__load_if_[no_]large_stack`, `__btf_path/__btf_func_path`,
`__prepare_priv`. Anything else: the C object's BTF decl_tags are the ground truth.

## Standing constraints

- QEMU is the only oracle (`FLAVOR=uml` only when asked). `.venv/bin/python`
  for gate and prover. Never touch `~/sources/bpf-uml-selftests`.
- Gate environment files (editing any = full re-gate, ~10 min, 8 guests):
  `scripts/swap-and-test.sh`, `affected_tests.py`, `qemu-test-progs`,
  `gate-overlay.sh`, `gate-record-filter`, `gate-guest-loop`, `known-bad-tests`,
  `gate-serial`, `extra-consumers`. Never edit them, `equiv/*.py` or
  `waivers.tsv` while a gate or guard runs; `equiv/bpfcore.py` is in the prover
  hash (never edit it for a non-prover reason).
- Never `guard.py --all` while a gate runs; the prover reads the C objects from
  `SELFTESTS_OUTPUT`, so never run it while a swap is installed (bench scripts
  install one). No CPU-heavy work during a timed (full) gate. Sweeps at `-P 8`;
  more fabricates TIMEOUTs.
- No bare `git stash`. Commit locally, one batch push at session end.
- `grep` in this shell is ugrep with `--ignore-files`/`-I`: it skips `.build/`,
  `qemu/gate/logs` and "binary" files silently; use `command grep`.
- `pkill -f <pattern>` kills the calling shell when the pattern is in its own
  command line. A vng guest run from a background shell needs `< /dev/null`,
  stdout piped (`| cat > log`, vng's relay writes from offset 0 over the console
  log), and a guest-side script file beyond ~1.5 KB of command (2048-byte
  kernel command line).

## Unattended agent windows (stage 3)

`rust-selftests-agent.timer` starts `scripts/agent-run.sh` at 05, 09, 13, 17
and 21 o'clock: one fresh `claude -p` per `auto-ok` item (prompt:
`docs/agent-run-prompt.md`), each pull request then reviewed and given one fix
round (`AGENT_REVIEW=0`: off), up to 230 min and $40 a window, never merging or
pushing `main` (docs/agent-runs.md). A window skips while this or any other
Claude session has its cwd in the project (a hand start from inside it
passes; `agent/observer-ok` allows windows beside a session that only reads),
the nightly or a gate runs, or the checkout is not a clean `main`.
Task classes (`docs/agent-task-classes.md`): class issues kept by
`scripts/agent_seed.py`, run by the nightly; B, D, F, G live, A retired, C
not approved; `scripts/translate-blocked.tsv` keeps known-blocked objects out of G.
Files: `agent/<stamp>/<n>.{jsonl,meta,stderr}`, `agent/runs.tsv`; report: one
comment on #31 per window, trouble on the open `agent-run` issue. Stop it all:
`scripts/agent-install.sh --uninstall`; a running window:
`systemctl --user stop rust-selftests-agent.service`.

## Machine

WSL2, 32 CPUs, 23 GB RAM, ~600 GB free on `/`. `gate.py --workers` caps at 8
(one KVM guest each); `guard.py --jobs 8`. Full gate ~10 min, full prover sweep
~35 min (`guard.py --jobs 8 --all`, only when the toolchain hash changes; its
output reaches a log in buffered blocks, and it exits 1 on the known INEQUIVs). Check-ins while runs go:
`tail` the run's own log, never the whole console.
