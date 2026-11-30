# rust-selftests

The Linux kernel's BPF selftest programs, translated from C to Rust and run
through the kernel's own test harness.

Each `progs/<name>.rs` here is a translation of
[`tools/testing/selftests/bpf/progs/<name>.c`](https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git/tree/tools/testing/selftests/bpf/progs?id=645f5fcf7a5582f5d6ed2322f41cb34076c63b2c)
in bpf-next. The Rust is compiled straight to a BPF object by rustc and
LLVM, using the [4ast/rust-bpf](https://github.com/4ast/rust-bpf) pipeline:
no aya, no bpf-linker, no libbpf-rs. The object is then dropped in place of
the one clang built from the C file, and the kernel's unmodified tests decide
whether it is good.

610 of the 1,008 programs in the kernel tree are translated. In the last
full run (2026-10-16), 602 of them pass the kernel's tests with the Rust
object in place; [Status](#status) has the rest.

## What "passes" means

The kernel tests each BPF program with a userspace test in
`prog_tests/*.c`, linked into one binary, `test_progs`. That test opens the
object through a generated skeleton, loads it (so the in-kernel verifier
must accept it), attaches it, triggers it and checks what it did.

For a translation, this repo:

1. builds `bld/<name>.bpf.o` from `progs/<name>.rs`;
2. installs it as `<name>.bpf.o` in a build of the kernel selftests, and
   lets the kernel's own Makefile regenerate the skeletons and relink
   `test_progs`;
3. boots a QEMU guest running bpf-next at the commit in
   [`kernel-commit`](kernel-commit) and runs every `prog_tests` test that
   uses the object.

**PASS** means those tests report zero failures with the Rust object in
place. The tests, the skeleton generator, libbpf and the kernel are
unmodified bpf-next: no patches are
applied ([`patches/kernel/`](patches/kernel) is empty). A passing test can still skip
subtests, and a test that exercises several objects runs the others from C.
**NO-ORACLE** means no `prog_tests` test uses the object, or the test that
does is not registered with test_progs (uretprobe_stack), so nothing ran.
An object only the `bench` driver uses is run through `bench` instead
([`scripts/bench-consumers`](scripts/bench-consumers)): PASS when every
listed benchmark exits cleanly and reports a rate.

The kernel is pinned, not tracking: `645f5fcf7a55` is bpf-next as of
2026-10-16.

## Start here

Read one translation next to its original. A short one with maps,
read-only globals and a `bpf_loop` callback:

- C: [`progs/test_map_lookup_percpu_elem.c`](https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git/tree/tools/testing/selftests/bpf/progs/test_map_lookup_percpu_elem.c?id=645f5fcf7a5582f5d6ed2322f41cb34076c63b2c)
- Rust: [`progs/test_map_lookup_percpu_elem.rs`](progs/test_map_lookup_percpu_elem.rs)
- the test that judges both: [`prog_tests/map_lookup_percpu_elem.c`](https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git/tree/tools/testing/selftests/bpf/prog_tests/map_lookup_percpu_elem.c?id=645f5fcf7a5582f5d6ed2322f41cb34076c63b2c)

A map definition in C,

```c
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} percpu_array_map SEC(".maps");
```

becomes

```rust
#[link_section = ".maps"]
#[no_mangle]
static percpu_array_map: BpfMap<u32, u64, { maps::PERCPU_ARRAY }, 1> = BpfMap::new();
```

and a program is an `extern "C" fn` placed in the section libbpf expects:

```rust
#[link_section = "tp/syscalls/sys_enter_getuid"]
#[no_mangle]
extern "C" fn sysenter_getuid(_ctx: *const c_void) -> i32 { ... }
```

[TRANSLATING.md](TRANSLATING.md) is the full set of rules: how each C
construct is written in Rust, and the mistakes that the tools below caught.

## How an object is built

`make` runs, for each `progs/<name>.rs`:

```
rustc --emit=llvm-bc  ->  llvm-link (+ libcore/liballoc)  ->  bpf-postproc
  ->  opt (internalize + O2)  ->  add_ksyms.py  ->  llc -mcpu=v4
```

The pipeline, the target description, the `#[btf]` macro and `bpf-postproc`
come from rust-bpf. This repo adds:

| | |
|---|---|
| [`bpf-rs-core/`](bpf-rs-core) | support crate the translations use: map types, helper and kfunc wrappers, context types, section macros |
| [`scripts/btf_*.py`](scripts) and friends | post-link fixes that make the object's BTF and symbols match what the C object exposes to the harness |
| [`equiv/`](equiv) | a checker that symbolically executes the C-built and Rust-built objects and asks Z3 whether anything observable can differ |
| [`codegen/`](codegen) | a comparison of what rustc and clang emit for the proved-equivalent pairs |
| [`collections/`](collections) | Rust `alloc` collections running in BPF on an arena allocator |
| [`scripts/translint.py`](scripts/translint.py) | a linter for known translation mistakes |
| [`scripts/naked_gen.py`](scripts/naked_gen.py) | generates the translation of a `verifier_*` selftest written as `__naked` BPF asm, verbatim |

The prover and the runtime gate catch different bugs, and neither replaces
the other. The prover compares program behaviour and has found integer
narrowing mistakes that every test passed over; it cannot see an object's
BTF, symbols or section order, which is where the runtime gate has found
its own.

## Status

From the runtime gate of 2026-11-29 and the proof sweep of the same
environment, on bpf-next `7a632bb2cc8f` (2026-11-28, no patches; pahole
`b964a4d6`, 27 commits past v1.32), rustc 1.100.1, rust-bpf `ed97cb3` and
LLVM main `4092f92b3ceb` (24.0.0git, no patches) for both sides: llc and opt
for the Rust objects, clang for the C objects. The per-object tables are
[`qemu/gate/baseline.tsv`](qemu/gate/baseline.tsv) and
[`equiv/results/baseline.tsv`](equiv/results/baseline.tsv).

**Runtime gate** (1033 objects, eight 4-CPU KVM guests at a time):

| | objects |
|---|---:|
| PASS | 1018 |
| FAIL | 0 |
| NO-ORACLE | 15 |

The NO-ORACLE objects have no `prog_tests` consumer, or only one listed in
[`scripts/known-bad-tests`](scripts/known-bad-tests): tests that fail with
the pristine C objects too, or that skip themselves in this guest
(`fs_kfuncs`, whose xattr subtests fail on this virtiofs root; `arena_memcg`,
which skips). Every entry was re-checked on 2026-11-28. The list also
reaches test_progs as its `-d` denylist.

**Proof sweep** (same 1033 objects, 180 s each, about half an hour at eight
jobs; the 69 objects added after the sweep were proved one by one with the
same checker):

| | objects |
|---|---:|
| EQUIV — every program proved equivalent to its C original | 617 |
| BAIL — some program met something the checker does not model | 301 |
| TIMEOUT | 76 |
| UNKNOWN | 20 |
| NOPROGS — the object has no programs | 16 |
| INEQUIV | 3 |
| ERROR | 0 |

Counted by program rather than by object, 4058 of the 5405 programs in the
EQUIV and BAIL rows are proved. `test_urandom_usdt` hits a recursion limit
in the checker on some runs (#61) and times out on others, as in this one.
The moves of 2026-11-27/28 (rustc 1.99.1 to 1.100.1, rust-bpf d01782f to
master, LLVM 23 to main on both sides) changed no verdict; 224 Rust objects
and 306 C objects changed in their instructions. Nor did the refresh of
2026-11-29 (virtme-ng 1.42, pahole master, the next kernel pin, the
known-bad list cut from seven entries to three).

**Unwinding** (#81; 2026-11-29). The kernel's own unwind and arena-stack
tests are translated: `verifier_unwind`, `unwind_attach`, `verifier_budget`,
`verifier_barrier`, `verifier_arena_stack`, the six `arena_stack*` objects,
`pro_epilogue_arena_stack` and `struct_ops_refcounted_fail__arena_stack`,
13 objects, all PASS. They are the only objects with an unwind instruction:
the C writes `unwind_exit` and `unwind_goto` as raw insns and the
translations carry the same bytes; no other translation reaches a panic.
The checker follows `unwind_exit` to the caller's pad since the same day
(`equiv/README.md`, 'Unwinding'); the sweep with that model changed none
of the 951 earlier verdicts. Of the 13, `unwind_attach` and
`arena_stack_fentry` are EQUIV, `verifier_unwind` proves 35 of its 44
programs (six of the other nine are programs the verifier rejects), the
r12 programs bail (#84), and `verifier_budget` and `verifier_barrier` time
out.

**New programs at this pin** (#31; 2026-11-29). 41 of the 189 C programs
that had no translation are translated, all PASS: 21 `verifier_*`-style
objects of naked asm (11 generated whole, 10 with 44 C bodies written by
hand) and 20 small objects (arena, struct_ops, freplace, fmod_ret, kernel
sockets, user memory), most of them scaffolded by `scripts/naked_gen.py
--with-c-bodies` from the C object. 20 are EQUIV, 10 BAIL, 10 TIMEOUT and
one has no programs. Not translated, with the reason: the
`struct_ops_nullable*` and `struct_ops_arena_member*` objects (14; their
tests skip themselves here, the guest's `bpf_testmod` BTF has no type tags,
#85); `patch_list`, `verifier_loop_need`, `compute_live_registers`,
`arena_data_ptrs`, `uptr_map_failure` and `many_progs` (the generator does
not handle them yet, #86); `test_log_fixup` (deliberately broken CO-RE
relocations). The large hand files (`verifier_passes`, `timed_may_goto`,
`exceptions`, ...) and the type-only `btf__*` objects are the rest of the
pool (`scripts/survey.sh`).

**Plain loops** (#31; 2026-11-29). `prog_tests/plain_c.c` runs, for 28
objects, the programs of `progs/X.c` that needed `bpf_for()`, `can_loop`,
`cond_break` or `barrier_var()` to pass the verifier, rewritten as plain C
loops in `progs/plain_c_X.c`. All 28 are translated and PASS. Each loop is
a counted `while` with the C's counter type, bound and step, with no
iterator, no `may_goto` and no barrier; the code comes from the twin
`progs/X.rs`. 22 are scaffolded by `scripts/naked_gen.py --with-c-bodies`,
six are single files, five of them because the generator does not handle
the object (#86).
Where the plain C keeps an unroll pragma (`plain_c_strobemeta_bpf_loop`,
20 copies of the map-entry body) the Rust stamps the body out the same
number of times. 4 are EQUIV, 16 BAIL and 8 TIMEOUT: a loop that is not
unrolled is "path too long" for the checker. The gate runs the whole file,
28 tests, for each of these objects (#88).

**The verifier sweep** (#25, #27; 2026-10-17) added 140 of
the 143 `verifier_*.c` files (numbers in this paragraph are that run's,
on the previous pin). The
naked asm programs, some 2200 functions, are generated verbatim from the C
source and the C object by `scripts/naked_gen.py`, and translint's
`naked-verbatim` class compares them with the C object instruction by
instruction; the 211 C bodies are translated by hand in `progs/hand/`.
All 140 objects PASS the gate. The checker proves 60 of them whole and
1675 of their 2101 programs; the 69 BAIL objects are partial proofs (the
rest of their programs use helpers, kfuncs, stack arguments or expected
rejections it does not model), 10 time out, and `verifier_arena_scalar` is
the ERROR: a Z3 type error in the checker's atomic model, a checker defect
still to fix. No verdict of the 638 earlier objects changed. Left out:
`verifier_aggregate_arg` and `verifier_aggregate_ret` (rustc's BPF C ABI
passes aggregates indirectly where clang flattens them into registers) and
`verifier_bitfield_write` (a CO-RE bitfield relocation needs bitfield
members in the object's own BTF, which Rust cannot define).
[docs/history/verifier-sweep-2026-10-17.md](docs/history/verifier-sweep-2026-10-17.md)
describes the generator and what the hand translations taught.

The run before it, `nightly/20261017-llvm23`, was the first on LLVM 23;
[docs/history/llvm23-move-2026-10-17.md](docs/history/llvm23-move-2026-10-17.md)
has what the move broke and how each piece was fixed.

Two of the INEQUIV are `cpumask_success` and `cpumask_failure` (#36), the
third is `dynptr_success` (`test_dynptr_memset_readonly`), which predates
this pin and is not explained yet. The cpumask kfuncs return `bool`, and on x86-64
only the low byte of that return is defined. clang masks the result to one
bit; rustc marks the return as already zero-extended, so the Rust object
tests the whole register. That is a defect in how the object is built, not
in the checker. Its runtime test passes: most of the kfuncs involved
return clean values on the test machine, and the two that were seen not to
are not called directly (the source says where). The kernel's
`bpf_list_empty()` does not return a clean value, so `refcounted_kptr.rs`
masks its three list predicates by hand (its header explains). Until the
build masks these returns, `make ci-local` fails on these objects.

## Reproducing it

You need an x86_64 Linux host with KVM (`/dev/kvm` readable and writable
by you; the test runner refuses to start otherwise), about
30 GB of disk and 16 GB of memory (the kernel link peaks at 7.4 GB). Everything below was measured on
a 32-thread machine running Ubuntu 24.04 with gcc 13.3.

Host tools: the usual kernel build dependencies (gcc, make, flex, bison,
bc, libelf, libssl, cmake for pahole), `qemu-system-x86_64`,
[virtme-ng](https://github.com/arighi/virtme-ng) 1.42, Rust 1.100.1 with the
`rust-src` component (`rust-toolchain.toml` pins it; rustup installs it on
first use), cmake 3.31 or newer and ninja for LLVM, Python 3.12.

```sh
git clone --recurse-submodules https://github.com/prozak/rust-selftests
git clone https://github.com/4ast/rust-bpf            # next to it
git -C rust-bpf checkout $(cat rust-selftests/rustbpf-commit)
cd rust-selftests

scripts/build-llvm.sh             # LLVM main at the pinned commit -> .build/llvm  (40 min on 32 CPUs, 3 GB + 9 GB to build)
scripts/build-qemu-kernel.sh      # bpf-next at kernel-commit -> .build/bpf-next   (300 MB fetch, 4 min, 9 GB)
scripts/build-qemu-selftests.sh   # kernel selftests -> .build/selftests-output-qemu  (1 min, 1.3 GB)
```

The LLVM is built from source because rust-bpf lowers a panic to an unwind
and the BPF backend knows `llvm.bpf.unwind.exit` only on main (24-dev); no
release has it yet (`scripts/fetch-llvm.sh` comes back when one does). The
same install provides the clang the C objects are built with. Ubuntu
24.04's cmake is too old for LLVM main: `python3 -m venv .build/cmake-venv
&& .build/cmake-venv/bin/pip install 'cmake>=3.31'`, and the script picks
it up.

Build what the objects take from rust-bpf (`bpf-postproc`, the `#[btf]`
macros, `core`/`alloc`/`btf` and `__multi3`) with the same LLVM and the same
rustc:

```sh
make rustbpf-deps
```

rust-bpf's own default goal builds its sched_ext ports and test corpus,
which need an LLVM feature that is not upstream yet (`+arena`); this target
leaves them out. The translations are built with rust-bpf at
[`rustbpf-commit`](rustbpf-commit), and differ from rust-bpf's own programs
in three ways, all in the `Makefile`:

- nounwind inference stays on (`NO_NOUNWIND` is empty): rust-bpf lets every
  function unwind, which here puts an unwind exit after a call made while
  the translation holds something it releases by hand;
- `scripts/arena_flat_undo.py` takes back the address-space wrappers
  rust-bpf puts around arena kfuncs, which are for programs whose whole
  memory is in arena;
- `scripts/agg_ret_fix.py` repairs the `ret` its `add_ksyms.py` writes for a
  function returning 16 bytes.

A checkout elsewhere than `../rust-bpf` is passed as
`make RUSTBPF=/path/to/rust-bpf`, or set once in an untracked `config.mk`
next to the `Makefile`.

Then:

```sh
make -j8                                  # all objects -> bld/      (about 1 min)
make test-test_map_lookup_percpu_elem     # one translation, in QEMU (about 20 s)
make restore-all                          # put the C objects back
make gate                                 # every translation whose inputs changed, in QEMU
```

`make test-<name>` leaves the Rust object installed; `make restore-all`
undoes every swap. `make gate` re-runs the translations whose Rust object,
C object or gate environment differ from the committed
[`qemu/gate/baseline.tsv`](qemu/gate/baseline.tsv), eight guests at a time
over private overlays of the selftests output, and restores the C objects
itself; with nothing changed it finishes in seconds. `make ci-local` runs
it after the proof guard. The whole corpus afresh, with the proof sweep,
is `make ci-nightly` (see [docs/ci-nightly.md](docs/ci-nightly.md)). A
swap runs only the `prog_tests` functions that load the swapped object
(`scripts/affected_tests.py`), and each guest is booted once per worker
and fed its objects in sequence (`scripts/gate-guest-loop`; anything but a
PASS is rerun alone in a fresh guest), the next object's layer being built
while the guest runs the current one: the full gate over 886 objects took
563-591 s on 2026-10-20, against 730 s the day before with the build in
sequence, 2069 s with one guest per object and 2662 s on 2026-10-17,
when every `verifier_*` swap ran all
145 tests of `prog_tests/verifier.c`; [docs/gate-runtime.md](docs/gate-runtime.md)
has the measured breakdown.
It needs `pip install -r requirements.txt`, into `.venv/` if you want
`make` to find it by itself.

All paths default to `.build/` inside the checkout and can be moved with
`BUILD_DIR`, or one by one (`KERNEL_SRC`, `SELFTESTS_OUTPUT`, `LLVM_PREFIX`,
`RUSTBPF`, `VNG`). [docs/maintainer.md](docs/maintainer.md) covers running
subsets, the parallel gate, reading results and recovering a drifted output
directory.

## Layout

| | |
|---|---|
| `progs/` | the translations, one per kernel `progs/*.c` |
| `kernel-commit`, `pahole-commit`, `rustbpf-commit` | the pinned bpf-next, pahole and rust-bpf revisions |
| `kernel/config-x86_64` | the guest kernel's configuration |
| `patches/kernel/` | patches applied to the pinned kernel before building: none are needed |
| `qemu/gate/baseline.tsv` | the recorded runtime verdict of every translation |
| `equiv/results/baseline.tsv` | the recorded proof verdict of every translation |
| `docs/` | the nightly and kernel-gap guides, the maintainer guide; dated reports under `docs/history/` |

## License

GPL-2.0-only, as the kernel selftests these programs are translated from;
see [LICENSE](LICENSE). Each `progs/*.rs` carries the SPDX identifier of its
C original, so the few dual-licensed originals stay dual-licensed.
`collections/vendor/libarena-rs` is a submodule under its own license.
