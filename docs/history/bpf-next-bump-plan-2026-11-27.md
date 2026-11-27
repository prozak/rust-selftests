# bpf-next bump 645f5fcf → 7bba28b3: gap analysis and plan (2026-11-27)

The third pin bump. Method as in
[bpf-next-bump-plan-2026-10-16.md](bpf-next-bump-plan-2026-10-16.md):
`scripts/kernel-gap.sh` over bpf-next master, Phase 1 rebuilds and
re-baselines the whole corpus on the new pin, Phase 2 repairs the
translations whose C source changed.

Base: `645f5fcf7a5582f5d6ed2322f41cb34076c63b2c` (2026-10-16).
Candidate: `7bba28b399b36f6d50f904a53cfe900e79f1e1e5` (bpf-next master as of
2026-11-27, "Merge branch 'bpf-fixes-for-calls-struct_ops-and-bpf_throw'").

rust-bpf stays at `d01782f` (`rustbpf-commit`, issue #76): its master needs
an LLVM that lowers `llvm.bpf.unwind.exit`.

## Drift

| | |
|---|---|
| `progs/*.c` objects | 1065 → 1157 |
| added | 103 (among them 11 `arena_*`, 28 `plain_c_*`) |
| removed | 11, all translated (below) |
| modified | 135, of which **131 translated** |
| C test consumers changed | 82 |
| shared headers changed | 22 (`xsk*.h`, `xskxceiver.h`, `prog_tests/test_xsk.h` removed) |

Removed upstream, so removed here with their baseline rows:
`data_in_arena`, `data_in_arena_decl`, `data_in_arena_extern`,
`data_in_arena_fail`, `data_in_arena_nomap`, `test_trampoline_count`,
`test_xdp_attach_fail`, `verifier_arena_scalar` (#65's ERROR object),
`verifier_scev`, `xdp_hw_metadata`, `xsk_xdp_progs`. 951 translations
remain.

The 131 by kind of change (the gap report's textual tag-line hint, not a
BTF comparison):

| kind | objects |
|---|---|
| test-tag lines only | 19 |
| code, `verifier_*` (mostly `naked_gen.py` output: regenerate) | 60 |
| code, other | 52 |

### Shared contracts

- `progs/bpf_misc.h`: `__skip_without_arena` (a `__skip`, nothing new for
  `scripts/btf_test_tags.py`), `CAN_USE_CALLX`.
- `test_loader.c`: `BPF_F_ARENA_SCALAR` is gone from `__flag`;
  `BPF_PROG_TYPE_RAW_TRACEPOINT` programs now run with a context like
  `SYSCALL` ones.
- `tools/testing/selftests/bpf/config` asks for `CONFIG_BPF_FMODRET_SCAN=y`
  (resolve_btfids reads the machine code and tags the functions that return
  errors; it needs a host `llvm-config` of LLVM 17 or later with the X86
  target and headers, which the system LLVM 18 satisfies),
  `CONFIG_EPOLL=y` and `CONFIG_MEMCG=y` (both already set).
  `kernel/config-x86_64` gains the first.
- `scripts/Makefile.btf` passes `--lang_exclude=rust` unconditionally.
  pahole stays at v1.32, still the latest release.

## Phase 1: the bump

1. Rollbacks: `.build/{bpf-next,selftests-output-qemu,bpftool-output-qemu}`
   moved to `*.pin-645f5fcf`; `bld/vmlinux.btf.pin-645f5fcf`.
2. `kernel-commit` = `7bba28b3…`; `scripts/build-qemu-kernel.sh`,
   `scripts/build-qemu-selftests.sh`.
3. Forced corpus rebuild, `make restore-all`, `scripts/translint.py`.
4. Harness check on three objects, then `scripts/gate.py --all`, then
   `equiv/guard.py --all` (not at the same time).

## Phase 2: repairs

Regenerate the `naked_gen.py` objects first (one commit), then the
tag-only objects, then the rest smallest first, one commit per object or
per shared cause.
