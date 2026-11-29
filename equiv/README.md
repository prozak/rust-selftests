# Z3 semantic equivalence checker (Heimdall stages 4–5 analog)

Proves, per BPF program, that the Rust translation's object code is
observationally equivalent to the kernel's C-compiled object: for every input
(symbolic context, symbolic kernel memory, symbolic initial globals), both
produce the same return value and the same final contents of every named
global and of the context.

## Usage

```sh
# one program (a venv with ../requirements.txt; make picks up .venv/)
.venv/bin/python equiv/check.py fentry_test

# whole corpus, 10-way parallel
equiv/sweep.sh <names-file> <out-dir> 10
```

`check.py` exits 0 iff every paired program is proved EQUIV (or EQUIV32).

## Files

- `bpfelf.py` — standalone ELF64-LE reader: sections, symbols, RELs, and
  `.BTF.ext` CO-RE relocation coverage (per-section).
- `bpfcore.py` — CO-RE relocation engine: full-fidelity BTF parser
  (bitfields, enums, split/distilled-base module BTF) plus libbpf's
  candidate-search / spec-match / patch algorithm (relo_core.c) applied
  against the target kernel's BTF before lifting.
- `bpfsym.py` — BPF ISA → Z3 lifter with path-enumerating symbolic execution.
  Anything unmodeled raises `Bail` (never guesses).
- `bpfhelpers.py` — helper prototypes parsed out of the kernel's own UAPI
  header (the doc comments above the `FN()` list), so the generic helper
  model is driven by the kernel's declaration of what each helper reads
  rather than a hand-maintained table.
- `check.py` — pairs programs by (section, func) across the two objects,
  builds ITE path summaries, asks Z3 for a distinguishing input.
- `sweep.sh` — parallel driver + verdict histogram.
- `guard.py` — hash-gated regression guard (see below); `testkit.py` —
  synthetic in-memory objects for hermetic tests and docs; `gendoc.py` —
  regenerates `SEMANTICS.md`, an example-by-example record of how each
  BPF construct becomes a Z3 term, produced by running the real lifter
  (`make semantics`; CI fails if it is stale, so an encoding change shows
  up as a reviewable diff).

## Model

- Registers hold 64-bit bitvectors or `Ptr(region, offset)` values.
- Regions: shared symbolic `ctx`; shared symbolic `kmem` (backs probe-reads
  through scalar pointers, read-only); one shared symbolic array per named
  writable global (`g:<sym>` — the observables); per-object concrete-initialized
  read-only sections; per-run 512-byte stack; opaque `map:<name>` pointers.
- Paths are enumerated with Z3 feasibility pruning; per-path summaries are
  ITE-folded, so the final query covers all executions at once.
- Void-return programs (r0 never assigned — verifier-enforced BTF void) skip
  the return-value comparison.
- `EQUIV32`: return values agree in the low 32 bits only; benign when the BTF
  return type is ≤32 bits (not yet checked automatically).
- CO-RE relocations are APPLIED before lifting (no more `CORESKIP`): both
  objects are relocated against the same target BTF — the qemu-flavor
  kernel's vmlinux (`bld/vmlinux.btf`, extracted from
  `.build/bpf-next/vmlinux`) plus the split BTFs of the
  selftest modules (`*.ko`, distilled-base aware) — exactly as libbpf would
  at load time. All 13 relocation kinds are implemented per relo_core.c:
  field byte offset/size/exists/signed and the bitfield lshift/rshift pair,
  type id/exists/size/matches, enumval exists/value. libbpf's failure
  semantics are preserved: an unresolvable field/enumval-value relocation
  poisons that instruction (`call 0xbad2310`), and the executor BAILs only
  if a poisoned instruction is actually reachable — EXISTS-guarded dead
  branches (kernel-version flavors like `kernfs_node___52`) stay provable.
  `TYPE_ID_LOCAL` values are patched faithfully but marked
  poison-for-equivalence: they are each object's own BTF id, incomparable
  across objects by construction. `--kernel-btf none` restores the old
  CORESKIP behavior.
- The implementation is validated instruction-for-instruction against
  libbpf itself: a `bpf_object__prepare()` harness runs in the qemu guest
  (same kernel, modules insmoded) and dumps every program's relocated
  stream; across 550 objects (2975 programs, 296 relo-carrying objects)
  our patched sections are byte-identical to libbpf's on every instruction
  that doesn't carry an ELF relocation (map fds / subprog offsets / kfunc
  ids, which the lifter resolves symbolically instead).

Helper calls (tier 1):

- probe_read/_kernel/_user: byte copy from the shared `kmem` (or source
  region) — deterministic, no oracle; concrete size ≤ 512 required.
- probe_read_*_str: NUL position abstracted as a shared per-call-index oracle
  length clamped to [1, size]; bytes past it keep prior contents.
- Argument-free environment reads (ktime, pid_tgid, smp_processor_id, ...):
  shared oracle streams at the helper's true return width; pid_tgid is
  additionally masked to kernel-possible values (both halves < 2^31), since
  C sign-extends `int` pid compares where Rust compares 32-bit.

Helper calls (tier 2) — observable call trace:

- Side-effecting helpers (map_update/delete/push/pop/peek,
  perf_event_output, ringbuf_output, get_stackid, trace_printk) append an
  event `[helper id][len][payload]` to a shared `trace` region that is
  compared like any other observable: equivalence requires the same call
  sequence with the same arguments. Key/value pointer args are compared by
  pointed-to bytes, sizes taken from each object's own `.maps` BTF def (so a
  key/value-size mismatch between C and Rust surfaces as INEQUIV). The
  concrete trace cursor makes encodings prefix-comparable: the first
  diverging event differs in place, and a missing trailing event leaves
  symbolic `trace_init` residue some input distinguishes.
- Their environment-determined errno return is a shared per-call-index
  oracle sign-extended from 32 bits (real returns fit in an int; full-width
  freedom would fake divergences between C `long` and Rust `i32` compares).
  Per-index sharing is sound *because* traces are compared: equal traces
  imply equal map/env state at the nth call.
- map_pop/peek produce value bytes from a shared per-call-index oracle,
  written only when the shared errno says success.
- trace_printk requires a concrete format string (rodata/stack); numeric
  conversions compare at the width the kernel reads (%d → 4 bytes,
  %ld/%lld → 8); `%s`/`%p` bail.
- Pure environment reads keyed by their question, not by call order:
  get_current_comm bytes are `oracle(size, k)` (kernel NUL-pads per size, so
  different sizes must not alias); skb_load_bytes reads a shared symbolic
  `skbdata` packet array with success `oracle(offset, len)`; both zero-fill
  the destination on error, as the kernel does.
- bswap (BPF_END) and atomics (add/or/and/xor ± fetch, xchg, cmpxchg,
  load-acquire/store-release) are modeled exactly; atomics get sequential
  semantics, consistent with the model's single-threaded stance.

Helper calls (tier 3) — nullable pointer returns:

- map_lookup_elem (and _percpu_elem, sk/inode/task/cgrp storage_get) emits
  a trace event with its question (map, key bytes / object+flags), then
  FORKS the path on a shared per-call-index NULL oracle: in any one model
  both programs' nth call takes the same branch. The non-null side returns
  a pointer into a per-call-index `mapval:` region with shared initial
  contents; writes through it are map state, compared as observables.
  Sharing per index is justified exactly as in tier 2: the trace pins the
  question and the mutation order. get_local_storage is verifier-typed
  non-null, so it gets the region without the fork.
- Same-key aliasing between separate lookups is NOT modeled (each call gets
  a fresh region); this cannot fake equivalence — a value written via one
  pointer and reread via another shows up as a mapval observable diff — and
  adds no false INEQUIVs beyond what trace equality already demands.
- map-in-map lookups return a dynamic inner-map handle whose key/value
  sizes come from the outer def's `values` BTF member.
- ringbuf_reserve forks NULL/pointer into a shared-residue `rbuf:` region;
  submit's trace event captures the buffer bytes — publication is the
  observable moment — while discarded buffers stay unobservable, as in the
  kernel. ringbuf_query is a per-index oracle read with a trace event.
- spin_lock/unlock are no-ops under sequential semantics, kept as trace
  events (region + offset) so lock placement must match.
- Pointer spills to the stack live in a per-region shadow keyed by concrete
  offset: 8-byte reloads return the pointer, partial/overlapping reads bail
  rather than see garbage, and data overwrites invalidate the slot.

Tier 4 — bpf2bpf calls and tail calls:

- Subprog calls are executed inline: the callee's section is decoded on
  demand (CO-RE-carrying callee sections bail), a per-path return stack
  tracks (section, pc, caller r10), and each call instance gets a fresh
  stack frame region. Callee r6-r9 save/restore happens naturally by
  executing the callee's own code; r1-r5 flow through as real values.
  Call targets resolve uniformly as `sym.value/8 + imm + 1` for
  FUNC/SECTION relocs and `pc + 1 + imm` for same-section calls (verified
  against both compilers' encodings). Depth capped at the verifier's 8.
  ld_imm64 of a function (callback helpers: bpf_loop, for_each_map_elem,
  timer callbacks) still bails.
- tail_call emits a trace event (prog-array map + index), then forks on a
  shared per-call-index success oracle: the success side ends the path with
  the target program's return modeled as a shared oracle (the target also
  mutates state identically for both programs, so leaving it unmodeled is
  consistent); the failure side continues with an errno oracle.

Tier 5 — kfuncs, arena, may_goto, and the helper tail:

- kfunc calls (call insns whose relocation names an undefined symbol, in
  both objects) dispatch by name onto the tier-2/3 patterns:
  rcu_read_lock/unlock and preempt toggles are no-ops with a trace event;
  release-style kfuncs (task/cgroup/cpumask release, key_put) are events
  pinning the object identity; acquire-style kfuncs (task_from_pid,
  cgroup_from_id, cpumask_create, lookup_user_key, ...) return a shared
  per-index oracle *address* — derefs read the shared kmem and the
  program's own NULL check is the fork; bpf_cast_to_kern_ctx is identity.
  Every cpumask operation is an event + shared per-index oracle result
  (equal traces imply equal object state at the nth op). Iterators
  (bpf_iter_<kind>_new/next/destroy, generically) put their args in the
  trace and fork each next() on a shared NULL oracle whose non-null side
  is a shared per-index element region. Unknown kfuncs still bail.
- Pure string kfuncs (bpf_strcmp/strstr/strlen family) are functions of
  their contents: the event captures the actual bytes (exactly up to NUL
  when concrete; a fixed symbolic window for shared-region contents), and
  the result is a shared per-index oracle.
- bpf_throw is modeled exactly, not through an oracle: it unwinds the
  frame stack and transfers to the program's `exception_callback:` BTF
  decl-tagged callback with the cookie as argument (or returns the cookie
  when untagged), so a translation that reaches the same state without
  throwing (rustc cannot emit decl tags) proves equivalent.
- Arena: `addr_space_cast` is a provenance-preserving identity; arena
  globals in `.addr_space.1` are ordinary named observables;
  bpf_arena_alloc_pages forks NULL/pointer into a per-index zero-
  initialized observable region (kernel pages are zeroed), free is an
  event. Pointer values stored into observable regions (arena/global data
  structures) keep a spill-shadow entry AND write a canonical
  (region, offset) identity encoding into the byte array, so storing
  different abstract pointers stays distinguishable.
- may_goto (JCOND) is modeled as never taken: its escape branch fires
  after ~8M iterations, far beyond any enumerable path (deliberate,
  documented assumption).
- Unwinding (2026-11-29): `unwind_exit` (EXIT with src_reg 1) leaves a
  subprogram like `exit`, and the caller goes on at the target of the
  `unwind_goto` (JCOND with src_reg 1) that follows the call, with r0
  and its own frame; reached by a return, `unwind_goto` falls through.
  In the top frame (the main program, an exception callback after
  bpf_throw) `unwind_exit` is `exit`. A return to anything but
  `unwind_goto`, an `unwind_exit` of a helper callback and the reserved
  src_reg values BAIL: the verifier rejects them. The unwinding that the
  verifier adds when a program runs out of budget is not modeled, the
  same stance as for may_goto.
- Helper-tail coverage, all on tier-2 rationale: a data-driven
  side-effect table (redirect family, skb_adjust_room/change_head/
  pull_data, set_tunnel_key, setsockopt, bind, lwt_push_encap, sk_assign,
  sk_release, the four *_storage_delete helpers) emits events with
  value/memory/map/pointer-identity args and an errno oracle;
  buffer-writing env reads (get_stack, skb_get_tunnel_key, getsockopt,
  check_mtu) write shared per-index oracle bytes on success;
  copy_from_user reads shared user memory with an (addr, len)-keyed
  success oracle and kernel-faithful zero-fill on failure; seq_printf/
  seq_write events carry the format and raw data bytes (the bpf_iter
  observable); sk_lookup_tcp/udp fork into per-index socket-state
  regions; sk_fullsock returns its argument or NULL; tcp_sock derives a
  per-index view region; get_socket_cookie is an oracle keyed by the
  socket identity; get_func_ip/arg_cnt, get_attach_cookie and
  xdp_get_buff_len are per-index oracle streams.

Tier 6 — callback helpers, packet writes, ksym addresses:

- Callback helpers (`bpf_for_each_map_elem`, `bpf_loop`) execute the
  callback — a function pointer materialized by `ld_imm64` of a `.text`
  symbol — inline, once per iteration, extending the tier-4 frame stack
  with a callback frame. `bpf_loop`'s trip count is `nr_loops` (concrete
  or symbolic: the loop forks on `i < n` per iteration); for_each's bound
  is the map's `max_entries`. Each iteration gets shared per-index inputs
  (loop: the index; for_each: a shared key region and an observable
  per-index `mapval:cb:` value region), so both objects run their own
  callback against the same environment and equal observables prove the
  callbacks equivalent. A nonzero callback return stops the loop (forked
  when symbolic); the unroll is capped at 8 iterations (larger loops
  bail rather than explode). A trace event pins the helper + map + bound.
- `skb_store_bytes` writes `from` bytes into the packet: `skbdata` (the
  same shared array `skb_load_bytes` reads) is now an observable region,
  so a divergent packet write surfaces; the write is guarded by a shared
  (offset, len)-keyed success oracle and leaves the packet unchanged on
  error.
- `ld_imm64` of an undefined symbol is a kernel address (ksym — a
  function or variable resolved at load, e.g. `ip == &bpf_fentry_test1`
  in get_func_ip checks): each `(symbol, addend)` gets a DISTINCT fixed
  constant (both objects resolve a given symbol identically, and distinct
  kernel symbols get distinct addresses). A free oracle would let two
  symbols alias, which breaks clang's switch-lowering of a chain of
  address compares — it assumes distinct addresses — against an
  unoptimized translation's independent compares (this precise imprecision
  produced a spurious kprobe_multi INEQUIV, and fixing it then surfaced a
  genuine `test_cookie` bool-compare bug). `__kconfig` externs
  (LINUX_HAS_SYSCALL_WRAPPER, LINUX_KERNEL_VERSION) are build constants the
  translations hardcode; they bail rather than compare, since the prover
  can't adjudicate them without the target config.

Tier 7 — kernel-memory writes, timers, and the helper tail:

- **Writable, observable `kmem`.** A store through a data-valued pointer
  (a socket or task pointer loaded from the ctx, a probe-read'd kernel
  address) writes the same shared `kmem` array that probe-reads and
  data-pointer loads read, and `kmem` joins the observables. Both objects
  start from one symbolic snapshot, so agreeing writes cancel and a
  divergent address or value surfaces — replacing the previous blanket
  bail (34 objects). Control: mutating the value stored through
  `ctx->sk` in bind4_prog makes the `kmem` observable alone differ.
- **Timers.** init/start/cancel are ordinary trace events with an errno
  oracle; `set_callback` records the timer slot, its map, and the
  callback's *source symbol name*, so registering a different callback is
  caught. `timer_init` binds the slot to its map so later calls resolve.
  DELIBERATE GAP: the callback's *body* is not proved — it runs
  asynchronously, and executing it inline at registration proved
  unsound-in-practice (it interleaves the callback's own trace events at
  a point they never occur, which flagged equivalent programs; measured,
  then removed). Same-named callbacks with divergent bodies are therefore
  not distinguished. Closing this means proving callback bodies as
  separately-paired programs with the callback calling convention — a
  tier-8 item.
- **Re-typing casts alias their argument.** `skc_to_tcp_sock`,
  `bpf_tcp_sock` and friends hand back the *same* kernel object with a new
  type, so they return the argument pointer (forked against NULL) rather
  than a fresh region — a fresh region made a program that reads through
  the cast disagree with one that reads through the original (a false
  INEQUIV in bpf_iter_setsockopt, whose C macro does `sk = (struct sock *)tp`).
  `per_cpu_ptr`/`this_cpu_ptr` DO yield a distinct object, so they keep a
  region keyed by the source pointer's identity.
- **Helper tail**: get_func_arg/ret (env read keyed by which argument),
  get_netns_cookie (oracle keyed by ctx identity), strncmp (contents in
  the event, oracle result — like the string kfuncs), skb_get/set_tunnel_opt,
  skc_to_* socket down-casts and per_cpu/this_cpu_ptr (views keyed by the
  SOURCE pointer's identity, so repeated casts of one object alias),
  kptr_xchg, and side-effect entries for clone_redirect, redirect_peer,
  skb_change_proto/type/tail, sk_select_reuseport.

Rust v0-mangled static names are normalized to their source identifier so the
same logical global maps to the same region in both objects. (The
demangler previously mis-parsed multi-digit length prefixes, so any name of
10+ characters stayed mangled — fixed in tier 7, which is what let timer
callback identities compare.) The C object's BTF is ground truth for return
contracts: void functions skip the return comparison, ≤32-bit return types
compare low 32 bits.

**Object hygiene:** `make test-<name>` swaps the Rust object INTO the
selftests output directory and relies on `make restore-<name>` to put the
C one back; an interrupted run leaves the C slot holding a Rust object, so
every later comparison is Rust-vs-Rust and trivially "equivalent". A
corpus audit found 20 such objects. `check.py` now refuses to run when a C
object differs from its `.corig` backup, and `make restore-all` fixes the
whole tree in one shot.

`equiv/waivers.tsv` records accepted semantic divergences (verdict WAIVED,
non-failing, reason required). Two classes: kernel-impossible-input
divergences (test_stack_var_off, test_global_func16 — C deliberately reads
uninit stack residue where Rust zero-inits; bpf_flow/flow_dissector_4 —
LLVM folds `!(data + thoff)` to `!data`; test_tc_dtime — Rust masks
skb->protocol to 16 bits) and deliberate, documented translation
divergences (lru_bug — Rust reconstructs the kernel's LRU node-reuse race
by probe-reading stale bytes instead of relying on allocator internals;
test_xdp_devmap_tailcall — Rust establishes PROG_ARRAY ownership with a
never-taken tail_call because the C `.values` flexible-array reloc isn't
expressible; test_core_reloc_type_based — the translation is the C
source's own no-builtin `#else` skip branch, since rustc has no
`__builtin_preserve_type_info`).

Soundness stance: unsupported constructs BAIL rather than being approximated,
so EQUIV verdicts only rest on modeled semantics. Known deliberate
assumptions: probe-reads never fault; LD_IMM64 global/map pointers are
non-NULL; both programs see the same kernel memory snapshot and the same
initial (uninit) stack residue; the nth call to a given helper observes the
same environment value in both programs; `may_goto`'s escape branch (which
fires after ~8M iterations) is never taken; callback loops are unrolled to
at most 8 iterations; and a timer callback's identity is compared but its
BODY is not (see tier 7) — a same-named callback with a divergent body
would not be distinguished.

## Verdict sweeps (2026-08-05)

550-object corpus, per-program totals:

- v1 (no helpers): 335 EQUIV / 0 INEQUIV; all 26 initial INEQUIVs were
  model artifacts (void rets, .text subprogs, .struct_ops data, CO-RE).
- tier 1 (probe_read family + pure oracles): **366 EQUIV / 0 INEQUIV /
  1 WAIVED** (83 objects fully proved). The tier-1 triage surfaced and fixed:
  oracle return widths, pid_tgid range refinement, Rust static demangling,
  BTF-based return contracts, shared stack residue — and found one genuine
  divergence (test_stack_var_off, waived).
- tier 2 (2026-08-10; call trace + bswap + atomics + retval state):
  **456 EQUIV / 0 INEQUIV / 2 WAIVED** (106 objects fully proved; object
  verdicts 106 EQUIV / 268 BAIL / 164 CORESKIP / 11 NOPROGS / 1 TIMEOUT).
  Negative controls: mutated map_update flags and key offset both flagged
  INEQUIV through the trace observable. **Second true finding**:
  cgroup_getset_retval_getsockopt compared `optlen > page_size` signed where
  C (with `__u32 page_size`, unlike its sibling files' `__s32`) compares
  unsigned — the Rust translation misbehaved for negative optlen, invisible
  to the test oracle; fixed in progs/ and re-proved + QEMU-verified.

- tier 3 (2026-08-10; nullable-pointer helpers + pointer spills +
  map-in-map): **495 EQUIV / 0 INEQUIV / 2 WAIVED / 4 UNKNOWN** (128
  objects fully proved; object verdicts 128 EQUIV / 237 BAIL /
  164 CORESKIP / 11 NOPROGS / 9 TIMEOUT / 1 UNKNOWN). Negative controls:
  mutated lookup key, value flowing through the looked-up pointer, and a
  store offset through it — all flagged INEQUIV (the last via the mapval
  region observable). The 9 TIMEOUTs are the pyperf/strobemeta
  verifier-stress class: single-side path enumeration alone exceeds 300 s
  (50+-iteration unrolled loops; would need join-point path merging).
  access_map_in_map is UNKNOWN — Z3 gives up on its equality query even at
  a 5-minute budget. strobemeta_nounroll1 bails on a symbolic-size
  probe_read (bounded symbolic copies are future work).

- tier 4 (2026-08-10; bpf2bpf inlining + tail_call): **541 EQUIV /
  0 INEQUIV / 4 WAIVED / 5 UNKNOWN** (157 objects fully proved; object
  verdicts 157 EQUIV / 207 BAIL / 164 CORESKIP / 11 NOPROGS / 10 TIMEOUT /
  1 UNKNOWN). Control: a mutated load offset inside a .text subprog
  propagates through the inlined chain to an INEQUIV with a concrete
  counterexample (a first control attempt hit genuinely dead code, which
  the prover rightly called EQUIV). New waivers, both kernel-impossible
  inputs: test_global_func16 (C returns uninit stack residue by design;
  Rust zero-inits) and test_tc_dtime/ingress_host (Rust masks
  skb->protocol to 16 bits; C compares the full 32-bit ctx word the kernel
  always zero-extends). The TIMEOUT class grew to the whole pyperf family
  (subprog variants now execute instead of bailing, and blow up the same
  way).

- CO-RE application (2026-08-11): **665 EQUIV / 0 INEQUIV / 7 WAIVED /
  3 UNKNOWN** (197 objects fully proved; object verdicts 197 EQUIV /
  327 BAIL / 14 TIMEOUT / 11 NOPROGS / 1 UNKNOWN). The CORESKIP class
  (164 objects / 504 programs) is gone: both objects are relocated
  against the qemu kernel's vmlinux + module BTFs before lifting, with
  the implementation validated byte-for-byte against libbpf's own
  `bpf_object__prepare()` output across the whole corpus (the validation
  itself caught four bugs: typedef-rooted candidate search, type-relos
  resolving to 0 when the target type is absent, TYPE_MATCHES offset
  over-strictness, and distilled-base module split BTF). Negative
  control: skewing the Rust side's applied field offsets by +8 flips
  kfree_skb to INEQUIV. **True findings #3–#6, all fixed and
  QEMU-verified**: bpf_smc returned the raw `default_ip_strat_value`
  byte where C's `bool` return normalizes to 0/1;
  task_local_storage did 64-bit arithmetic where C's unsigned-int
  `0xabcd1234 + cnt` wraps at 32 bits before widening; test_overhead
  stubbed prog1–3 returns that C computes from pt_regs/raw_tp args;
  test_sock_fields logged line 293 where C's RET_LOG() records 294;
  test_core_reloc_module read task comm with size 12 where C uses
  `sizeof("test_progs")` = 11. The TIMEOUT class (pyperf/strobemeta ×9,
  rhash, access_map_in_map, and now the newly-unlocked loop3,
  test_verif_scale2, test_core_reloc_kernel, test_parse_tcp_hdr_opt)
  still needs join-point path merging; 3 UNKNOWNs are Z3 giving up on
  very large single programs (bpf_flow _dissect, cls_redirect
  balancer_ingress, cgroup_hierarchical_stats flusher).

- tier 5 (2026-08-11; kfuncs + arena + may_goto + helper tail):
  **1020 EQUIV / 0 INEQUIV / 8 WAIVED / 6 UNKNOWN** (254 objects fully
  proved; object verdicts 254 EQUIV / 260 BAIL / 21 TIMEOUT /
  11 NOPROGS / 4 UNKNOWN). Negative controls: a mutated string-kfunc
  rodata literal and a mutated seq_write length both flag INEQUIV
  through the trace. **True findings #7–#15, all fixed and
  QEMU-gated**: the `0xabcd1234` unsigned-int wrap again in
  cgrp_ls_tp_btf; the `_Bool`-byte compare class (clang emits `!= 0` at
  some sites and `== 1` at others — even within one file) in three
  cgrp_ls files and vrf_socket_lookup; a struct-padding residue leak
  into a map value in lsm_bdev; C pointer-arithmetic scaling kept
  unfaithfully in test_sk_lookup_kern (`tuple + sizeof *tuple` = +1296
  bytes; `sk += 1` = +80); a 4-byte store through a `__u64*` value in
  test_skmsg_load_helpers; an unsigned-promotion compare in
  test_sockmap_strp; copy_from_user result discarded in
  test_spin_lock_fail; int sign-extension into a u64 helper arg in
  xdp_redirect_multi_kern; and 62 dropped bpf_printk error/success-log
  sites restored across test_tunnel_kern and test_sk_lookup. Model
  fixes surfaced by the same triage: per-run region tags neutralized in
  pointer-identity captures, clang/rustc function-local static names
  canonicalized to one region, and the buffer-helper errno oracle
  clamped to the kernel's 0-or-negative contract. The TIMEOUT class
  (21) now also includes fork-heavy iterator/cpumask objects.

- tier 6 (2026-08-11; callbacks + skb_store_bytes + ksym addresses):
  **1063 EQUIV / 0 INEQUIV / 8 WAIVED / 6 UNKNOWN** (268 objects fully
  proved; object verdicts 268 EQUIV / 242 BAIL / 25 TIMEOUT /
  11 NOPROGS / 4 UNKNOWN). Newly proved include the whole for_each_*
  cluster, test_tc_tunnel (19 programs), kprobe_multi/_session, and
  several packet-rewriting TC tests. Controls: a mutated callback body
  flips to INEQUIV via the accumulated global; skb_store_bytes and the
  callback trace event are both distinguishing. **True finding #16**:
  the distinct-address ksym refinement (see the ksym note above)
  unmasked a `test_cookie` bool-compare bug in kprobe_multi — clang
  compiles every `test_cookie` test as `!= 1`, so the `bool` translation
  diverged for out-of-range bytes; fixed with u8 + `== 1`, re-proved
  7/7 and QEMU-gated. The linter had already flagged `test_cookie` in
  its backlog — the guard/linter/prover loop closing.

- tier 7 (2026-08-11; writable kmem + timers + helper tail):
  **1158 EQUIV / 3 INEQUIV / 16 WAIVED / 13 UNKNOWN** (307 objects fully
  proved; object verdicts 307 EQUIV / 195 BAIL / 29 TIMEOUT / 11 NOPROGS /
  7 UNKNOWN / 1 INEQUIV). **True findings #17–#25**, all fixed and
  QEMU-gated: three dropped `bpf_printk`s in timer plus ten more in
  test_tunnel_kern (including 4-/5-arg prints that lower to
  `trace_vprintk`, helper 177, not 6); timer_crash selecting its map with
  `== 1` where C uses a truthiness test, *and* leaking struct padding into
  a map value; bpf_iter_setsockopt's bool compare plus a zero-init where
  C leaves the buffer uninitialized; timer_start_deadlock masking a
  `bool` ctx arg to a byte where C tests the full 64-bit word;
  tracing_struct staging `get_func_arg` through zeroed locals instead of
  writing the globals directly (so a failed call published 0 rather than
  leaving the previous value); test_tc_dtime masking `skb->protocol` to
  16 bits; and test_sockmap_listen's two bool globals — the sharpest
  example of that class yet, since clang compiled `if (test_sockmap)` as
  `jne 1` at three sites and `jne 0` at the sk_reuseport site **in the
  same file**. Model fixes found by the same triage: re-typing casts must
  alias their argument; `redirect_peer`'s argument indices were off by
  one; `sk_select_reuseport`'s key is compared by CONTENTS (the two
  compilers place it at different stack offsets); and a `NameError` on
  the non-map helper path. The four remaining erspan divergences in
  test_tunnel_kern are a bug in the C selftest itself —
  `BPF_CORE_WRITE_BITFIELD` roots its relocation at `erspan_metadata`
  instead of `erspan_md2`, so every md2 write lands past the 12-byte
  struct into the adjacent stack slot — waived with that diagnosis rather
  than replicated. Open: 3 test_tc_dtime programs still diverge (traced
  to a one-increment difference in `errs[]`, not yet isolated).

- tier 8 (2026-08-12; generic kfunc model, callback bodies):
  **1228 EQUIV / 0 INEQUIV / 16 WAIVED** (322 objects fully proved, from
  310). Three pieces. (1) The kfunc tail was 88 distinct names over 177
  sites with no dominant member, so instead of 88 bespoke models there is
  one GENERIC one: the call is pinned in the trace with every argument —
  scalars at the width the KERNEL reads them (the declared parameter
  type, so an un-truncated product passed to a `u8` parameter is not a
  different call), pointers by canonical identity AND pointed-to contents
  — and the return is a shared per-(name, index) oracle. It still bails
  on pointer RETURNS (unmodeled provenance) and on unsized pointees.
  (2) Kfunc signatures are intersected across the two objects before use:
  each declares the kfuncs it calls in its own BTF and the declarations
  differ in ways that say nothing about behaviour (the C object has
  `bpf_timer` at 16 bytes, the translation declares it opaque), which
  would otherwise capture two different payload lengths and read as a
  divergence. (3) Timer callback bodies are now PROVED, closing the gap
  tier 7 documented: callbacks registered via `bpf_timer_set_callback`
  run asynchronously and were never executed inline, so a same-named
  callback with a divergent body went unchecked. They are paired by
  source symbol name and entered with shared per-position argument
  regions. for_each/bpf_loop callbacks are deliberately NOT proved this
  way — they are already executed inline at their call site with the real
  map and per-iteration arguments.

- tier 9 (2026-08-12; generic helper model):
  **1274 EQUIV / 0 INEQUIV / 17 WAIVED** (356 objects fully proved, from
  322). The helper tail was the same shape as tier 8's kfunc tail — ~106
  sites over ~30 helpers with no dominant member — so it gets the same
  treatment: one generic model instead of thirty bespoke ones, driven by
  the prototypes in the kernel's OWN uapi header (`bpfhelpers.py` parses
  the doc comments above the `FN()` list, 184 signatures). Each argument
  enters the trace event the way the kernel reads it: scalars at their
  declared width, pointers into observable regions by identity (their
  contents are compared in their own right, and the prototype's pointee is
  often not the layout the program sees — the context argument is declared
  `struct xdp_buff *` where the program holds an `xdp_md`), private
  buffers by their bytes. Buffer extents come from the prototype too:
  struct pointees sized against the same kernel BTF used for CO-RE, and
  `void *dst, u32 size` pairs sized from the paired argument, which the
  header states positionally and by name. A `void *` with no length
  partner, and a symbolic length, still bail — the extent is precisely
  what is not worth guessing. 6 helper bail-sites remain, from 106.

  Three model refinements fell out of triage, each now a hermetic test.
  (1) A private buffer's ADDRESS is not an observable: the two objects
  place their locals at different frame offsets, and even in different
  FRAMES (clang inlined `clobber_regs_stack` where rustc left it a bpf2bpf
  callee, making the same local `stack:T` in one object and `stack:T:f1`
  in the other). Identity is now the aliasing structure — is this argument
  the same buffer as an earlier one — and nothing else. (2) Bytes the
  program never stored to are reported as zero rather than as residue,
  since an output buffer holds nothing else at call time and each object
  would otherwise read its own. (3) Writtenness is recorded at store time,
  NOT inferred by comparing against the entry value: residue is symbolic,
  so `cur == init` is satisfiable for a byte that WAS written, and a
  solver picking that model on one side only invented a divergence between
  two buffers holding identical data. The one imprecision left is that a
  byte stored as zero reads the same as one never stored.

  Five real translation bugs, all QEMU-gated: `test_xdp_meta` kept
  `bpf_xdp_get_buff_len()`'s u64 where C narrows to `__u32 len` before the
  guard; `test_tc_neigh` narrowed `skb->protocol` to u16 where C switches
  on the full `__u32`; `ima` narrowed a `bool` ctx argument to its low byte
  where C's bool conversion tests all 64 bits, and used a Rust `bool` for
  four globals clang compiles three different ways in this one file
  (`!= 0`, `!= 1`, and `(x & 1) != 0`) — the sharpest bool-global case
  after test_sockmap_listen; `tailcall_bpf2bpf_hierarchy3` was missing the
  `clobber_regs_stack()` call outright; and `syscall` named its
  function-local statics in SCREAMING_CASE, so they never paired with C's
  by name. Three waived with diagnosis: `bpf_iter_task_btf` and
  `rcu_read_lock` both take the C source's own fallback path (no rustc
  equivalent for `__builtin_btf_type_id`; the other path is
  verifier-rejected before it can run), and `syscall`'s remainder is the
  right-sized prefix structs its header documents against C's full
  168-byte `union bpf_attr` statics.

- tier 10 (2026-08-13; kfunc prototypes from the KERNEL's BTF):
  **1321 EQUIV / 0 INEQUIV / 19 WAIVED** (374 objects fully proved, from
  356). Kfunc signatures no longer come from intersecting what the two
  objects declare. Each object declares only the kfuncs it calls, in its
  own BTF, and they disagree constantly in ways that say nothing about
  behaviour — the C object has `struct bpf_dynptr` at 16 bytes where rustc
  declares the pointee opaque at 0 — so the size had to be dropped and the
  model bailed. That was the biggest remaining bail class: 102 sites. The
  KERNEL has the real prototype, and being one table handed to both
  objects it cannot manufacture a divergence, exactly as with the helper
  table in tier 9. 222 of the 223 kfuncs the corpus calls resolve from
  vmlinux plus the five selftest module BTFs; unsized kfunc sites fell
  102 -> 9.

  Buffer extents come from the kernel's own kfunc ABI, which turned out to
  be recorded in the BTF parameter NAMES (bpfcore was discarding them):
  `p__sz` gives the preceding pointer's length and `p__str` marks a
  NUL-terminated string, routed to the `_cstr_bytes` capture the string
  kfuncs already used. So `bpf_sock_addr_set_sun_path(sa, sun_path,
  sun_path__sz)` sizes its buffer from the next argument, and
  `bpf_stream_vprintk(id, fmt__str, args, len__sz)` gets both treatments.
  Same bail-not-guess rule as the helpers: struct pointees sized by the
  struct, wide scalars as single out-parameters, `void *` with no partner
  still bails.

  ONE MODEL BUG, exposed only because these calls stopped bailing: the
  generic kfunc model still compared pointer arguments by raw identity,
  the bug already fixed for the generic HELPER model in tier 9.
  kfunc_call_test's payloads were identical except the frame offset — the
  C's `p1` at `stack:T+496` where the translation has it at +376. Private
  pointers now compare by aliasing structure, as helpers do.

  Three real translation bugs, all QEMU-gated. test_xdp_pull_data narrowed
  a pointer difference to i32 where C's `int data_len != data_end - data`
  promotes to 64 bits. test_sig_in_xattr is the subtle one: the C's
  `set_if_not_errno_or_zero(ret, -EFAULT)` macro means "keep a valid
  errno", but clang holds the kfunc's `int` return via MOV32 (`w7 = w0`,
  then `w7 = w7`), which ZERO-extends, and the asm then compares the full
  64-bit register — so the errno-preserving branch is unreachable in the
  compiled object and every nonzero return becomes -EFAULT. The
  translation compared as i32 and kept errnos the C object throws away;
  it now mirrors the object's width, with the disassembly in a comment.
  read_vsyscall is waived: its two `*_str` kfuncs have a bare `void *dst`
  that makes add_ksyms.py emit IR this LLVM rejects, so the translation
  reimplements their contract on bpf_probe_read_user_str.

  METHOD NOTE: the first sweep ran 12-way and reported test_tunnel_kern as
  TIMEOUT with ZERO programs; standalone it takes 24.7s and proves 28/31.
  sweep.sh gives each object a fixed 120s while N run in parallel, so load
  alone can fabricate a TIMEOUT — which silently dropped 28 proved
  programs AND stopped 4 waivers from firing, the tier-7b failure mode. At
  8-way it recovered. Real regressions: `stream` and `read_cgroupfs_xattr`
  went BAIL -> TIMEOUT because the model now goes deeper (cost, not
  divergence).

- tier 11 (2026-08-14; pointer provenance):
  **1336 EQUIV / 0 INEQUIV / 19 WAIVED** (383 objects fully proved, from
  374). Five distinct mechanisms, each traced to a cause rather than
  patched generically; the pointer bail class fell 55 -> 37 and the
  map-pointer deref 15 -> 1.

  (1) BPF_SEQ_PRINTF spills every argument into an `unsigned long long
  ___param[]` slot, so a `%s` argument is a POINTER in that array. The
  byte-wise capture hit the spilled-pointer shadow and bailed, and
  comparing the pointer would have been wrong anyway — the same literal
  sits at different rodata offsets in the two objects. The format string is
  now walked as trace_printk's already was: numerics compared at the width
  the kernel reads, `%s` by the string's CONTENTS.

  (2) BPF_PROBE_READ chains spill a pointer into a global (`k_probe_in.next
  = &k_probe_in`) and probe-read 8 bytes back out to walk the chain; the
  byte-at-a-time copy read into the slot and bailed. probe_read now moves a
  whole spilled pointer as a pointer, so provenance survives.

  (3) A map argument is an opaque HANDLE. `struct bpf_map *` has a size in
  the kernel's BTF, so tier 9's generic helper model dutifully tried to
  capture its pointed-to bytes — but a map has no modeled memory.

  (4) `void *key` has no size of its own; the MAP argument gives it one,
  which is exactly how the kernel decides. Same information the bespoke map
  helpers already used, now available to the generic model.

  (5) A map key or value is compared by its BYTES wherever it lives.
  Skipping contents for an observable region (tier 9's rule) made the same
  lookup look different depending only on where the caller kept the key —
  the C passing `&sk_index`, a global, where the translation passes a stack
  copy of it.

  (3) and (5) were latent bugs in tier 9's own generic model that only
  became REACHABLE as other bails cleared. Worth recording that the first
  attempt at (3) silently did not apply — it was written against an
  argument ordering that function does not use — and only re-running and
  seeing the identical bail caught it.

  One translation bug, QEMU-gated (sockmap_listen OK across 152 subtests):
  test_sockmap_listen writes `test_ingress ? BPF_F_INGRESS : 0`, and since
  BPF_F_INGRESS is 1 and a `bool` byte is 0 or 1, clang drops the branch
  entirely and passes the RAW BYTE. The translation branched on `== 1`,
  sending 0 where the C object sends the byte. That is a FOURTH encoding
  for the bool-global class, alongside `jne 0`, `jne 1` and `(x & 1) != 0`
  — which is why `scripts/boolsites.py` now exists to read the compiled
  answer off the C object rather than guessing it.

- bpf-next bump 520d7d7 -> 3ccdb078 (2026-09-05; kernel, selftests
  output, bpftool and all 577 Rust objects rebuilt, `kernel-commit`
  introduced): **400 EQUIV / 113 BAIL / 35 TIMEOUT / 16 UNKNOWN /
  13 NOPROGS, zero INEQUIV** (`results/sweep-2026-09-05-577.tsv`),
  against 405 / 112 / 35 / 12 / 13 on 2026-08-20. 572 objects reproduce
  their verdict exactly; the five that move are explained by upstream,
  not by the prover: four EQUIV -> UNKNOWN where the C object gained
  programs the translation lacks (UNPAIRED: fib_lookup, rcu_read_lock,
  tracing_failure, xdp_dummy), and test_tc_tunnel EQUIV -> BAIL because
  the rewritten `decap_internal` now does `bpf_core_cast(kskb->head +
  kskb->end, struct skb_shared_info)` -- a type-id CO-RE relocation plus
  `bpf_rdonly_cast` the C object carries and the Rust pipeline cannot
  emit. (`guard.py --all`, with its 180 s wall instead of the sweep's
  120 s, additionally turns bpf_loop's and test_l4lb_noinline's TIMEOUT
  into the BAIL / UNKNOWN they reach given the time; unchanged code.)
  547 of the 577 C objects are byte-identical in
  code to the old pin's; the other 30 are the eight source-modified
  objects plus the pyperf/profiler family and a handful of small
  vmlinux.h-driven diffs, all of which still prove. lirc_mode2 (the
  renamed test_lirc_mode2_kern, with its flag bits followed) proves
  EQUIV. Not visible to the prover but caught by the QEMU gate:
  mptcp_subflow and netif_receive_skb hard-coded kernel BTF type ids
  from the old vmlinux (both BAIL here) and fail to load/run now.

- Runtime repair follow-up (2026-09-07): `scripts/type_id.py` now lowers
  explicit Rust polyfills to standard TYPE_ID_TARGET relocations.
  `mptcp_subflow` and `netif_receive_skb` use it instead of pinned IDs;
  MPTCP's list walk also uses field relocations and the C `can_loop` guard.
  Both pass their unmodified QEMU consumers. Earlier observations above
  describe the pipeline at the time of those sweeps.

Results tables: `results/`. Remaining bail classes after tier 11:
kfunc tail ×46 (dominated by POINTER RETURNS — dynptr slices); pointer
provenance ×37 (spill tail, pointer-as-data, cross-region compares);
`__kconfig` externs ×33; core-type-id-local poison ×28; oversized copies
×18; symbolic size/address ×13; `%s`/`%p` printk conversions ×10; helper
`void *` with no length partner ×9; kfunc unsized ×8; path-too-long ×4.
18 objects are blocked by the pointer class alone.

## Roadmap

1. **Tier 7 candidates**: dynptr family (16-byte stack dynptr state +
   slice provenance), timers/wq (needs callback identity), ctx
   pointer-field windows (skb/xdp `data`/`data_end` as a shared packet
   region — the 60 "store through data-valued pointer" bails), larger
   bounded copies, remaining kfunc tail (obj_new, testmod).
2. **Path-merging at join points** for the pyperf/strobemeta/iterator
   TIMEOUT class (25 objects).
3. **Rust collections extensions** (collections/): BTreeMap/nested
   collections need a rustc BPF arena address space.
4. ~~Regression guard~~ DONE: `equiv/guard.py` — hash-gated re-proving
   against a committed baseline (results/baseline.tsv); the full corpus
   checks in under a second when nothing changed, alarms on INEQUIV and
   on verdict downgrades. Paired with `scripts/translint.py`, which
   mechanically checks new translations for every divergence class the
   prover has caught (see TRANSLATING.md). The cache includes kernel BTF
   and each test module's `.BTF`/`.BTF.base`, since the checker uses both
   for CO-RE resolution and kfunc signatures.
