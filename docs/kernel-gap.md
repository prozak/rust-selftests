# Kernel gap reporting (Phase 4)

Run from `rust-selftests` with Python 3.12+ and Git:

```sh
scripts/kernel-gap.sh /path/to/bpf-next-tip > /tmp/kernel-gap.md
scripts/kernel-gap.sh /path/to/bpf-next-tip --format json > /tmp/kernel-gap.json
```

The base is the exact commit in `kernel-commit`, read from the local x86
kernel repository. The candidate is the supplied checkout's committed
`HEAD`. Uncommitted source edits, untracked files, and build outputs are
ignored. Prefer an unpatched upstream candidate: using a harness branch
will correctly report harness changes too.

The command does not fetch, build, alter refs, change either kernel
checkout, or swap test objects. It archives the relevant committed trees
into a temporary directory, computes the report, and checks the seven
x86 patches there in their original order. Each successful patch is
applied only to that temporary tree before checking the next one. A
failed patch blocks later checks; a successful reverse check is reported
as `already_applied`. Missing inputs are errors, not successful checks.

## Report contents

- Added, removed, and modified top-level `progs/*.c` objects, with local
  `progs/*.rs` overlap and the reasons in `scripts/non-targets.tsv`.
- Base/candidate coverage and translations absent from the candidate.
- Added/removed tag-bearing lines, recognizing macros and wrappers
  defined through `__test_tag` in either version of `bpf_misc.h`.
- Diffs for changed translations, all selftest headers, `test_loader`,
  and C test consumers. JSON also retains every changed object's diff.
- Translations whose C source includes, directly or transitively, a
  selftests file that changed (`header_drift`): a header or any other
  included file, such as another object's `.c`.
- Ordered x86 patch results and SHA-256 hashes of the checked patches.

Tag counts are textual review hints, not a substitute for preprocessing,
compiled BTF checks, or translint. They count changed lines containing a
recognized macro, not individual tags. Multiline argument-only edits and
annotations defined outside `bpf_misc.h` require reviewing the full diff.
Renames appear as removals and additions; no similarity threshold hides
the old translation name. Coverage includes explicitly listed non-targets
in the raw upstream denominator, consistently with the bump analysis.

The header list names every translated object whose `progs/<name>.c`
reaches a changed, added or removed file. Any included file counts, not
only headers: `test_cls_redirect_subprogs.c` includes
`test_cls_redirect.c`, so a change to the latter lists
`test_cls_redirect_subprogs` even though its own .c is unchanged. The
object's own .c never counts as its included file; its change is the
`Own .c` column (`source_changed`). Includes are followed textually
through the selftests tree in both snapshots. A quoted name resolves
against the including file's directory, then `progs/`, then the
selftests root; an angle-bracket name (`<bpf_sockopt_helpers.h>`, used by
the `sendmsg*_prog`/`recvmsg*_prog` objects) only against `progs/` and
the root, the `-I` directories. A conditional include therefore counts,
and names not found in the tree (vmlinux.h, libbpf, `<linux/bpf.h>`)
never do. At a bump this list, not only the modified-objects list, is
what gets reviewed: its `unchanged` rows are translations whose own .c
did not change, which used to be missed (the `strobemeta.h` twins of
issue #91). The JSON key is `header_drift`, and each row's `headers` may
name a `.c`; the key is additive, so the schema version stays 1 and a
version-1 report written without it still renders.

Exit status: **0** for a complete report with applicable/already-applied
patches, **1** for patch conflicts (the report is still written), **2**
for missing/invalid inputs or operational errors. Source drift itself is
informational and does not fail the command.

Override input locations or reproduce a historical comparison with:

```sh
scripts/kernel-gap.sh /path/to/candidate \
  --base-repo /path/to/repo-containing-the-pin \
  --base-ref 520d7d7942025a58a0c79a61b905a556cf3cb524 \
  --patch-dir /path/to/patches
```

The default patch directory is this repository's `patches/kernel/`; an
absent or empty directory is an empty patch stack.
Both resolved commit IDs appear in the report. JSON uses `schema_version: 1`.

## Weekly CI

`.github/workflows/kernel-gap.yml` runs Mondays at 07:23 UTC and supports
manual dispatch. It fetches a depth-1 upstream tip and the recorded pin,
then uploads JSON and Markdown reports, including reports with patch
conflicts. Patch files come from the reviewed harness commit
`7983e26bb213526c768b24170d5a6fb5bb1964a4`; update that workflow pin when
deliberately changing the x86 patch stack.

This is the weekly gap-reporting portion of the CI plan in issue #23.
The separate [local nightly pipeline](ci-nightly.md) runs the rebuild,
equivalence, runtime, and codegen stages; scheduling that pipeline remains
separate work. Kernel-gap reporting never advances the kernel
pin. Its only write is the tracking issue described below. A bump remains a
reviewed decision based on changed translations, shared contracts, and
patch status.

Tests run with `make ci-fast` and cover rename accounting, translation
overlap, newly defined tags, header/loader/consumer changes, ordered patch
dependencies, conflicts and blocked checks, already-applied patches,
missing inputs, CLI exit codes, and preservation of dirty source/index/HEAD.

## Pins versus upstream and the tracking issue

The same workflow also runs `scripts/pin_gap.py`, step 1 ("Detect") of
issue #82. It reads every pin in the repository, resolves the matching
upstream over the network and prints one row per dependency:

| row | pin read from | upstream | slow |
|---|---|---|---|
| bpf-next kernel | `kernel-commit` | bpf-next `master` (`git ls-remote`) | no |
| rust-bpf | `rustbpf-commit` | 4ast/rust-bpf `master` | yes |
| rustc | `channel` in `rust-toolchain.toml` | `channel-rust-stable.toml`, `[pkg.rust] version` | yes |
| LLVM | default of `LLVM_COMMIT` in `scripts/build-llvm.sh` | llvm-project `main` | no |
| pahole master | `pahole-commit` | acmel/dwarves `master` | no |
| pahole release | `pahole-commit` | newest `v*` tag of acmel/dwarves | yes |
| virtme-ng | the version after the virtme-ng link in `README.md` | PyPI | yes |
| z3-solver, pytest | `requirements.txt` | PyPI | yes |
| QEMU | distro package, not pinned | not tracked | no |

Each row says whether the upstream moved and how far: commits ahead from
the GitHub compare API for rust-bpf, LLVM and pahole, `pin -> upstream` for
versions, and nothing for the kernel, whose drift table follows in the same
issue. The pahole release row counts as moved when the newest tag has
commits the pinned commit lacks. An upstream that cannot be reached or
parsed is a row with an error, not a failure. A pin that cannot be read
makes the script exit 1 after printing every row, and the job then fails
at its last step.

```sh
scripts/pin_gap.py                       # Markdown table
scripts/pin_gap.py --format json > pins.json
scripts/pin_gap.py --from-json pins.json # render a saved report, no network
```

The workflow keeps one open issue labelled `upstream-gap`, titled
"Upstream gap: pins versus upstream", and creates it when none is open.
The workflow's list lookup can lag by seconds, which does not matter for
runs a week apart. Every run rewrites its body: the pin table, then the kernel drift report
(folded in a `<details>` block when longer than 200 lines, and truncated
with a pointer to the run's artifact when the body would exceed 60000
characters). Editing a body sends no notification. The body ends with a
hidden marker holding a fingerprint of the resolved upstream values of the
slow rows. When that fingerprint differs from the one in the previous body,
the run also adds a comment listing the slow rows that are now ahead of
their pin, which does notify. Movement of bpf-next master, LLVM main or
pahole master alone never adds a comment, since they move every week. A
slow row whose upstream was unreachable drops out of the fingerprint, so
the run after an outage can add one comment that repeats known movement.

The workflow never changes a pin, opens no pull request and builds
nothing. Trying a bump and proposing it with evidence are steps 2 and 3
of issue #82 and are not part of this job.

## Validation on 2026-09-06

The historical comparison from pristine `520d7d794202` to pristine
`3ccdb0781382` reproduces 35 added objects, one removed, 52 modified,
10 modified objects with current translations, and 63 changed C consumers.
All seven x86 patches apply in order. The old pristine tree contains 974
objects; the original plan's 975 counts the extra harness fixture. The
new pristine tree contains 1008 objects.

Comparing `3ccdb0781382` with itself reports no source drift and all seven
patches applicable. Comparing it with the local patched `0f783f853d0e`
tree reports one added fixture, five modified objects, and all seven
patches already applied. These runs left the harness and kernel checkout
clean.

`make ci-local` passes: 108 tests, zero lint errors (127 existing warnings),
and 596 current cached proof rows with zero missing objects. Workflow YAML
and its embedded shell blocks pass local syntax checks. The GitHub-hosted
scheduled job has not been run as part of this local validation.
