# Verus proofs over copies of the translations

Verus release 0.2026.12.13.c2ee748. A feasibility study (2026-12-14, four
programs) found that Verus can prove simple safety facts about the
translations; this page is its result as the repository uses it: an annotated
copy `verus/<name>.rs` per program, proved by `make verus-<name>`.

## In simple words

- **What this is:** Verus is a tool that mathematically proves facts about Rust
  code. We use it to prove simple safety facts about some BPF programs, such
  as "this array read never goes past the end of the array", for every input
  and every loop iteration at once.
- **What happened in the study:** It works. On four different small programs
  Verus proved the fact we picked, in under one second each. When we planted a
  bug in each program, Verus refused it and pointed at the line.
- **The catch:** Verus does not understand the low-level parts of a BPF program:
  raw pointers, globals, volatile loads, inline assembly, and the helper-call
  trick. Each such spot has to be moved into a tiny one-line wrapper function
  that Verus is told to trust. The proof covers the logic around these wrappers,
  not the wrappers themselves.
- **Why a copy:** the program a test runs is never changed for Verus. The
  annotated program is a copy in the `verus/` folder. Before the proof counts,
  the build checks that the copy turns into exactly the same BPF instructions
  as the program the test runs, so the proof is about that program's code.
- **Is it worth it?** The kernel verifier already enforces most of these same
  facts when the program loads, so the gain is modest. Verus adds proofs at the
  source level, before anything is built, and it can prove things the kernel
  does not check (for example, that a counter update is meant to wrap). A small
  opt-in set of programs is cheap. Converting all programs is not worth it.

## 1. Layout and the maintainer's rule

Verus annotations may go into `progs/<name>.rs` only if the test does not
change. The study showed that they cannot: the bodies must be restructured
(every BPF-specific construct moves into a wrapper, §4), and the longer file
changes the BTF line info and with it the object hash. So:

- `verus/<name>.rs` is an annotated copy of `progs/<name>.rs`. `progs/<name>.rs`
  is not edited. Repair a translation in `progs/` first, then carry the change
  over to the copy; `make verus-<name>` fails until the two have the same code.
- `verus/specs.rs` holds the shared trusted specifications (helper
  `assume_specification`s, raw-pointer `is_null`/`add`, `as_mut_ptr`, opaque
  context types, `global size_of usize == 8`). Each copy includes it with
  `#[cfg(verus_keep_ghost)] include!("specs.rs");`.
- Annotations sit behind `#[cfg(verus_keep_ghost)]` /
  `#[cfg_attr(verus_keep_ghost, ...)]`. Verus sets that cfg, plain rustc does
  not, so the normal BPF build of the copy sees none of them. No `verus!{}`
  macro outside `#[cfg(verus_keep_ghost)]` items and no proc-macro dependency
  in the normal build (the macro style would need Verus's
  `libverus_builtin_macros.so`, which ties the build to Verus's rustc).
- The copies are not part of `all`, `ci-fast`, the nightly or `accept.sh`; they
  are not gated and have no baseline rows.

## 2. `make verus-<name>`

`VERUS` names the verus binary: `VERUS := <path>/verus-x86-linux/verus` in the
untracked `config.mk`, or `VERUS=...` on the command line or in the
environment. Unset or not executable, any `make verus...` stops with one line
saying so. `make verus` runs every `verus/*.rs` except `specs.rs`.

`make verus-<name>` fails if any of these fails:

1. **Trust lint** (`scripts/verus_same_code.py --lint verus/<name>.rs`):
   `assume(`, `admit(` and `external_body` (as `#[verifier::external_body]` or
   inside `cfg_attr`) are allowed only in `verus/specs.rs` and inside a function
   with a `// VERUS_TRUSTED: <reason>` line directly above it (above its
   attributes). It prints the number of trusted wrappers.

   Three more ways out of the proof are findings:

   - Every `fn` outside a `verus! { ... }` block needs a bare `verus_verify`
     (plain or in `cfg_attr(verus_keep_ghost, ...)`) or a `VERUS_TRUSTED`
     line: Verus skips an unmarked function silently, still prints "0 errors",
     and the lower "N verified" count is the only other sign.
     `verus_verify(...)` with arguments, such as `verus_verify(external)`,
     does not count, and is itself a finding on anything, also in a trusted
     wrapper or a `verus!` block.
   - `verifier::external`, or `external` anywhere in a `verifier(...)` list, is
     not allowed on anything, not even in a trusted wrapper: it drops the item
     from Verus, contract included, where `external_body` keeps the contract.
   - `cfg!(...)`, and any `#[cfg(...)]` other than `#[cfg(verus_keep_ghost)]`,
     is not allowed anywhere: it can hide code from Verus (which runs for the
     host, so `target_arch = "bpf"` hides too) while a twin is proved in its
     place. The one exception is `#[cfg(not(verus_keep_ghost))]` on
     `bpf_object!`. A `cfg(...)` listed in a `cfg_attr(...)` is never allowed.
2. **Verus** on the copy, for the host target, `--num-threads 4`, against a
   host build of the bindings `bld/verus/libbpf_rs_core.rlib` (made by a rule:
   plain `rustc` on `bpf-rs-core/src/lib.rs`; the BPF `asm!` templates are only
   checked at codegen, and it is never linked into an object). Verus runs
   without `MAKEFLAGS`: under `make -j` its rustc cannot reach make's
   jobserver, and Verus reports that warning as an internal error.
3. **The BPF build of the copy** with the normal pipeline to
   `bld/verus/<name>.bpf.o` (stem `verus/<name>`, C side `<name>`: the keep
   list, BTF ground truth and post-passes are the C object's, as for
   `idiomatic/`), and of the gated `bld/<name>.bpf.o`.
4. **Same code** (`scripts/verus_same_code.py`): per section, the
   `llvm-objdump -d --no-show-raw-insn` text (instructions and labels) of the
   two objects must be identical; it prints the first difference and exits 1.
   Line info, BTF and the object hash may differ; instructions may not.

```
$ make verus-test_sysctl_loop1
python3 scripts/verus_same_code.py --lint verus/test_sysctl_loop1.rs
[verus] verus/test_sysctl_loop1.rs: 4 trusted wrapper(s)
env -u MAKEFLAGS -u MFLAGS .../verus --num-threads 4 --time verus/test_sysctl_loop1.rs ...
verification results:: 9 verified, 0 errors
...
[verus] same code: 1 section(s), 135 instruction(s) as in .../bld/test_sysctl_loop1.bpf.o
```

A copy that drifted shows as, for example:

```
[verus] .../bld/verus/test_sysctl_loop1.bpf.o and .../bld/test_sysctl_loop1.bpf.o differ: section cgroup/sysctl, line 141:
  copy:  132:	if r3 <= r2 goto +0x1 <L8>
  gated: 132:	if r3 < r2 goto +0x1 <L8>
```

## 3. Done criterion for a new copy (unattended runs too)

- `make verus-<name>` exits 0: the lint passes, Verus prints
  `verification results:: N verified, 0 errors` with N > 0, and the
  instructions are identical to `bld/<name>.bpf.o`.
- A deliberately broken bound (an index one past the end, a dropped mask, a
  missing null check) is rejected by `make verus-<name>` at the stated line.
  Tried by hand, not committed; the pull request says which break was tried
  and quotes Verus's error.
- A row in the table in §5: the property, what was proved, the trusted
  wrappers (count and one-line reasons, i.e. the `VERUS_TRUSTED` lines),
  Verus run time, minutes of work.
- `progs/<name>.rs` unchanged; no change to `verus/specs.rs` without a reason
  in the pull request (it is trusted by every copy). `verus --no-cheating` is
  not usable (wrappers need `external_body`); the trust lint replaces it.
- Good candidates: arithmetic over offsets and bounded loops
  (`test_sysctl_loop*`, `skb_pkt_end`, `test_xdp_*` parsers, `strncmp_*`,
  `loop*`). Not: `BPF_NAKED` asm programs (nothing to verify), arena programs
  (address spaces), negative tests (they are meant to be unsafe).

## 4. What Verus accepts (0.2026.12.13, attribute style)

The pattern:

```rust
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy, proc_macro_hygiene))]
#[cfg(verus_keep_ghost)] use vstd::prelude::*;
#[cfg(verus_keep_ghost)] include!("specs.rs");

// VERUS_TRUSTED: one volatile stack store
#[cfg_attr(verus_keep_ghost, verus_spec(requires 0 <= off < STACK_BUF_LEN))]
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[inline(always)]
fn stack_wr(buf: *mut u8, off: isize, v: u8) { unsafe { core::ptr::write_volatile(buf.offset(off), v) } }

#[cfg_attr(verus_keep_ghost, verus_verify, verifier::assume_unsupported_attributes)]
#[link_section = "tc"] #[no_mangle]
extern "C" fn prog(...) -> i32 {
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant i <= N, off <= 7 * i, decreases N - i))]
    while i < N { ... }
    #[cfg(verus_keep_ghost)]
    proof! { assert(forall|x: u64| #[trigger] (x & 0xf) < 16) by (bit_vector); }
}
#[cfg(not(verus_keep_ghost))]
bpf_object!("GPL");
```

- `#![no_std]` + `#![no_main]`: accepted. Each copy needs
  `use vstd::prelude::*` (without it: "the verus_builtin crate was not
  imported"), and vstd links `std`, so the program's `#[panic_handler]` must be
  hidden from Verus: `#[cfg(not(verus_keep_ghost))]` before `bpf_object!`.
- `feature(stmt_expr_attributes)` must not be listed (Verus adds it itself).

| construct | result | how handled |
|---|---|---|
| `extern "C" fn` + `#[no_mangle]` + `#[link_section]` | `Verus does not currently support the no_mangle attribute` | `verifier::assume_unsupported_attributes` on the fn |
| immutable `#[no_mangle] static` | works with `verus_verify, verifier::assume_unsupported_attributes` | verified reads, indexes checked |
| `static mut` read, `&STATIC` (map argument) | not supported | trusted wrapper |
| `addr_of!`, `vload!`/`vstore!`, `&x as *const T` | `Verus does not currently support raw borrows` | trusted wrapper (one volatile op each) |
| `*p` / `(*p).field` on a raw pointer | not supported (only the permissioned `raw_ptr` interface) | trusted wrapper with `requires p@.addr != 0` / `p@.addr + size <= data_end` |
| `p.is_null()`, `p.add(n)`, `<[T]>::as_mut_ptr` | not supported | `assume_specification` in `verus/specs.rs` |
| `usize as *const T` | not supported | trusted wrapper with `ensures r@.addr == data` |
| `core::ptr::read_volatile`, `asm!` (`sink`, `sink_val`) | not supported | inside wrappers, or `assume_specification` |
| helper thunks (`transmute` to `extern "C" fn`) | function pointer types not supported | each helper gets an `assume_specification` (no body, no `ensures`) |
| `core::ffi::c_void`, bpf-rs-core ctx structs | not supported | `external_type_specification` (opaque) in `verus/specs.rs` |
| program-local `#[repr(C)]` structs | need `verus_verify` | `global layout IpHdr is size == 20, align == 4;` (rustc-checked) |
| `const X = 14 + size_of::<A>() + ...` | `cannot call function core::mem::size_of with mode exec` | `verus_spec(ensures X == 54)` on the const: proved |
| `usize` width | Verus assumes 32 or 64 bit | `global size_of usize == 8;` (rustc-checked) |
| `x + 1` on u32 | `possible arithmetic underflow/overflow` | `wrapping_add` when the C wraps (same code) |
| `while` without annotation | `loop must have a decreases clause` | `verus_spec(invariant ..., decreases ...)` on the loop (needs `feature(proc_macro_hygiene)`) |
| bit masks (`& 0xf`) | not automatic | `proof!{ assert(...) by (bit_vector); }` inside the loop body (loops do not see facts from before the loop) |
| `for i in 0..4isize`, `i32::from(bool)`, `ptr::null()`, `wrapping_sub`, `>>`, int casts | work | — |

**Honest reading of "proved":** the proofs hold under the trusted wrappers and
`verus/specs.rs`. A wrapper's `requires` is the claim being checked at each
call; its body is not checked, and a too-weak `requires` proves nothing. The
helper specs promise nothing about results: sound for bounds properties, but
nothing functional is proved. Writes a helper makes through a pointer taken by
`as_mut_ptr()` are invisible to Verus (the buffer looks unchanged): fine for
bounds, wrong for any property about buffer contents.

## 5. Per-program results

Verus run: wall clock of the Verus step alone, 4 threads. Minutes: hands-on
time including discovering the patterns.

| program | property | proved | trusted wrappers | Verus run | minutes | broken variant rejected |
|---|---|---|---|---|---|---|
| `test_sysctl_loop1` (bounded loops over arrays) | `name[i]`, `tcp_mem_name[i]`, `tcp_mem[i]`, `tcp_mem[0..2]` in bounds; every `bpf_strtoul` reads `value[off..off+7]` inside the 196-byte `value` (`off <= 7*i`, 28 iterations), whatever the helpers return and whatever the volatile reloads of `ret` give | 9 items (2 loop invariants + decreases, 1 `requires`, 1 bit-vector lemma) | 4: ctx field load, volatile store, volatile load, `strtoul_at` (pointer arithmetic + helper call) | 0.9 s | ~15 (study) + wiring | `while i <= name.len()`: `precondition not met: index in bounds for this access` at line 105; mask `& 0xf` (study): `precondition not satisfied ... requires off + MAX_ULONG_STR_LEN <= MAX_VALUE_STR_LEN` |
| `test_stack_var_off` (variable stack offsets) | the write offset `len` and the read offset `last` (both `& 0xf`) are below 16, so the one-byte store and load stay inside the 16-byte `stack_buf`; the 4-byte copy loop reads `input[i]` with `i < 4` and writes `stack_buf[i]` with `i < 16`; whatever `test_pid`, `input` and `bpf_get_current_pid_tgid` give | Verus: 5 verified, 0 errors (its count of checked items, not of annotations). Annotations: 3 `requires`, on `input_rd`, `stack_wr`, `stack_rd`, checked at 5 call sites; 1 bit-vector lemma `forall x: u64. (x & 0xf) < 16`; no loop invariant: the `for` range gives `i < 4`; one constant `STACK_BUF_LEN` is both the length of `stack_buf` (and of the wrappers' `&mut [u8; STACK_BUF_LEN]` parameter) and the `requires` bound | 5: static mut load of `test_pid`, volatile load of `input[i]`, volatile store to `stack_buf[off]`, volatile load of `stack_buf[off]`, static mut store of `probe_res` | 0.9 s | ~10 (study) + ~4 (unattended run) | `last` masked `& 0x1f`: `precondition not satisfied ... requires 0 <= off < STACK_BUF_LEN as isize` at the `stack_rd` call (line 134), 4 verified, 1 errors; copy loop `0..5`: rejected the same way at the `input_rd` call (line 109), 4 verified, 1 errors; `STACK_BUF_LEN` = 15: rejected at the `stack_wr(.., len, 42)` call; `STACK_BUF_LEN` = 17 with `stack_buf: [u8; 16]`: rustc `mismatched types ... expected an array with a size of 17, found one with a size of 16` (all rerun 2026-12-25) |

Studied but not in the repository yet (each proved, same BPF instructions in
the study's rustc-only comparison): `skb_pkt_end` (`ip->protocol`,
`tcp->dest`, `tcp->urg_ptr` inside `[data, data_end)`, `data + 54` does not
overflow given the assumption `data <= usize::MAX - 54` stated on the trusted
`skb_data` wrapper; 7 wrappers, ~20 min), `test_btf_newkv` (lookup result
dereferenced only after the null check, counter wrap intended; 3 wrappers,
~10 min).

## 6. How this relates to the kernel verifier and the Z3 prover

- **Kernel verifier:** it already enforces packet bounds, null checks, stack
  bounds and helper memory arguments on the final bytecode, trusting nothing;
  the QEMU gate catches a program that breaks them. Verus proves the same kind
  of facts at the source level, under a trust base of rustc/LLVM codegen, the
  wrappers and `verus/specs.rs`. What it adds: proofs for all inputs and loop
  iterations at once in about a second (test_sysctl_loop1 is a verifier-*scale*
  test, Verus needs a 2-line invariant); errors at Rust source lines;
  properties the verifier does not check (overflow intent, relations between
  values, contracts between subprograms); and checks before anything boots.
- **Z3 equivalence prover (`equiv/`):** it proves "the Rust object behaves like
  the C object"; Verus proves "the Rust source has property P". They are
  orthogonal. Because the copy has the gated object's instructions, a property
  Verus proves plus EQUIV from the prover carries over to the C object.

## 7. Install and version coupling

```sh
mkdir -p ~/sources/heimdall_experiment/verus-tool && cd ~/sources/heimdall_experiment/verus-tool
gh release download release/0.2026.12.13.c2ee748 --repo verus-lang/verus \
   --pattern 'verus-0.2026.12.13.c2ee748-x86-linux.zip'
unzip -q verus-0.2026.12.13.c2ee748-x86-linux.zip      # -> verus-x86-linux/
verus-x86-linux/verus --version
```

- Verus wants **rustc 1.100.1**, the project's pin in `rust-toolchain.toml`.
  The host bindings rlib is built by the project's rustc and must match.
  When the project bumps rustc, Verus needs a release on the same rustc, or
  `make verus-*` breaks; the normal build is unaffected either way.
- Bundled: `z3` 4.16.0, `vstd`, `verus_builtin`, `verus_builtin_macros`,
  `rust_verify`. 40 MB download, 150 MB unpacked, about 360 MB RSS per run.
- The cfg-gated features `sized_hierarchy` (for the `is_null` spec) and
  `proc_macro_hygiene` (loop invariants) may change between rustc versions.

## 8. Open problems

- Trusted wrappers are unchecked; review them, or later use vstd's
  `raw_ptr`/`PointsTo` interface (needs vstd in the BPF build: not possible
  today, vstd as shipped needs `std`).
- Helper effects are not modelled (§4); only bounds-style properties are sound
  without more modelling.
- Helper specs in `verus/specs.rs` are written by hand per helper; they mirror
  `bpf-rs-core/src/helpers.rs` and could be generated from it (signature only).
- A broken-variant runner (`// VERUS-MUTANT:` lines applied one by one, each
  expected to fail) would make the "broken bound is rejected" criterion
  mechanical.
