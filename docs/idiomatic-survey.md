# Survey: where a Rust data structure would be the natural form (#112, step 1 of #110)

In simple words: the translations follow the C line by line. This document
lists the translated tests in which some piece of code would more naturally be
a Rust data structure: a slice with an iterator, `Option`/`Result`, an enum
that carries data, a `MaybeUninit` buffer, an iterator type with `Drop`, or a
collection built on libarena-rs. It is the input for choosing which second,
"idiomatic" versions to write in `progs/idiomatic/` (#110). Nothing was built
or run for it; every "would" below is a reading, not a result.

State surveyed: `main` at e416e3d (2026-12-14), 1033 translations in
`progs/*.rs`, 117 hand-written body files in `progs/hand/` (each belongs to
the generated object of the same name and is counted with it), kernel pin
7a632bb2.

## How it was made, and its limits

1. A grep pass sorted the 1150 files by signals: a loop, a `union`, the word
   `arena`, list or tree words (`.next`, `bpf_list_`, `bpf_rbtree`, `htab`), a
   zeroed buffer (`[0u8; N]`, `mem::zeroed`, `MaybeUninit`), pointer
   arithmetic (`data_end`, `.add(`, `.offset(`). Generated naked-asm objects
   and files with no signal were set aside as non-candidates **by rule,
   without being read** (541 objects).
2. The other 492 files were read by five agents (Opus), split by file-name
   range, each file with its C source where the Rust was unclear, and for a
   candidate its upstream consumer. They read the regions the signals point
   at, not every line of every file.
3. The rule was checked on a random sample of 40 of the files it set aside
   (36 no-signal or small, 4 naked): a sixth agent read them and found no
   candidate among them. Closest: `kprobe_multi` (16 compares into 16 named
   globals), `verifier_kfunc_prog_types` (acquire/release pairs that could be
   a `Drop` guard; load only).

Limits:

- A candidate hidden in a file with no signal is missed; the sample says this
  is rare, not that it never happens.
- A lone null check after `bpf_map_lookup_elem` is not a row. 173 translations
  call that helper; writing the result as `Option<&mut T>` is natural in all
  of them and is one blanket category, best done once in the binding
  (`bpf-rs-core`), not per test. An `option-result` row needs a real chain:
  several fallible steps, error codes passed through helper functions.
- Variants of a candidate are counted as non-candidates ("other") to keep the
  table short: `strobemeta_bpf_loop`, `strobemeta_nounroll1/2` (see
  `strobemeta`), `test_cls_redirect_dynptr`, `test_cls_redirect_subprogs`,
  `test_l4lb_noinline`, `test_l4lb_noinline_dynptr`,
  `test_parse_tcp_hdr_opt_dynptr`, `profiler2/3`, the `pyperf*` family except
  `pyperf100`. The same structure applies to them.
- "Difficulty" and "consumer checks" are the reading agent's judgement. The
  consumer column was checked by opening the consumer or the test tags, not by
  running anything. Borderline rows the agents flagged as weak:
  `test_attach_probe`, `test_dst_clear`, `xdp_metadata`, `test_tcp_estats`,
  `test_ringbuf_overwrite`, `iters` (a verifier test of iterators).
- Five agents drew the line in five slightly different places (candidates per
  list: 38 of 103, 29 of 104, 12 of 97, 30 of 99, 20 of 89).

## Counts

One line per object; an object with a hand-written body file is counted once.

| what | how decided | objects |
|---|---|---|
| candidate (has at least one row below) | read by an agent | 129 |
| not a candidate: no signal (no data-walking loop, union, arena, list or tree word, zeroed buffer, pointer arithmetic) | by rule, not read | 225 |
| not a candidate: generated naked-asm object (its hand-written body file, if it has one, showed no signal) | by rule, not read | 158 |
| not a candidate: under 60 lines and no signal | by rule, not read | 158 |
| not a candidate: the C-shaped access pattern is what the test checks | read by an agent | 83 |
| not a candidate: straight-line helper or kfunc calls, no data walked | read by an agent | 80 |
| not a candidate: other (CO-RE and BTF-shape tests, benches, variants of a candidate, ...) | read by an agent | 76 |
| not a candidate: a few lines | read by an agent | 70 |
| not a candidate: verifier negative test (`__failure`) | read by an agent | 47 |
| not a candidate: only the null check after a map lookup | read by an agent | 6 |
| not a candidate: naked asm bodies | read by an agent | 1 |
| **total** | | **1033** |

Rows by structure (an object with two structures has two rows):

| structure | rows | objects |
|---|---|---|
| `slice-iter` | 53 | 53 |
| `option-result` | 30 | 30 |
| `enum-data` | 19 | 18 |
| `other:kernel-iterator` | 14 | 14 |
| `maybeuninit` | 13 | 13 |
| `other (single cases)` | 10 | 10 |
| `other:Iterator (linked chain)` | 6 | 6 |
| `arena:BTreeMap` | 5 | 5 |
| `arena:HashMap` | 4 | 4 |
| `arena:LinkedList` | 4 | 4 |
| `arena:VecDeque` | 1 | 1 |
| **total** | **159** | **129** |

Of the 159 rows, 98 are rated small, 46 medium, 15 large; 133 have a consumer
that checks behaviour, 26 are load only. Of the 129 candidate objects, 127 are
PASS in the gate baseline and 2 are NO-ORACLE (`xdp_features`,
`sockmap_verdict_prog`).

Structure keys: `slice-iter` a pointer-plus-length or index loop over data;
`option-result` a chain of null or error-code checks; `enum-data` a tag with
per-case payload, or integer states matched by hand; `maybeuninit` a buffer
zeroed only so a helper can fill it; `arena:<collection>` a data structure
hand-written in a BPF arena or with `bpf_obj_new` nodes; `other:<what>` the
rest, mostly an `Iterator`: with `Drop` over the kernel's open-coded iterators
(`bpf_iter_*_new/next/destroy`), or over a linked chain such as a kernel
`list_head`.

## What stands out

- **Copies are the largest group and aim at a known bug.** Many `slice-iter`
  rows are hand-written byte or word loops whose comments say why: an
  aggregate copy, `copy_nonoverlapping` or `==` on arrays is lowered to a call
  of the `bpf_arena_memcpy` kfunc (or memcmp/memmove), which does not load.
  `copy_from_slice`, `copy_within`, `fill` and slice `==` are the natural
  forms and would hit that lowering directly (`lsm_inode_init_xattr`,
  `test_xdp_vlan`, `xdp_redirect_map`, `test_assign_reuse`, `test_tc_neigh_fib`,
  `test_xdp`, `test_xdp_meta`, `xdp_lb_bench`, `xdp_flowtable`, `connect_ping`,
  `fib_lookup`, `bind4_prog`). Good for finding bugs, weak as showcases.
- **Kernel iterators are the cleanest idiom.** 14 objects spell out
  new/next/destroy loops; one `Iterator` type with `Drop` for each kind of
  kernel iterator (num, css, css_task, task, task_vma, testmod_seq,
  kmem_cache, dmabuf, bits) covers all of them (`iters_num`,
  `iters_testmod_seq`, `iters_task`, `iters_css`, `iters_css_task`,
  `iters_task_vma`, `kmem_cache_iter`, `dmabuf_iter`, `verifier_bits_iter`,
  ...). The wrappers belong in `bpf-rs-core`, not in libarena-rs.
- **Found on the way, not fixed here:** `progs/bpf_iter_setsockopt.rs:103`
  calls `MaybeUninit::uninit().assume_init()` on a byte array that a helper
  then fills, which is undefined behaviour as written (reported by the
  reading agent; not verified further).
- **No candidate needs `Vec`, `String` or `Box`**, the collections libarena-rs
  is shown to support. Every `arena:` row needs a list, a hash map or an
  ordered map (next section).

## libarena-rs: what the candidates need and the crate does not have

Checked against the vendored crate `collections/vendor/libarena-rs`, version
0.2.0, commit 46162fe (the checkout `../libarena-rs` is the same commit), by
reading it; nothing was built.

What the crate is: a `GlobalAlloc` over libarena's buddy allocator
(`src/arena_alloc.rs`), `cast_kern`/`cast_user` (`src/cast.rs`), raw
`arena_malloc`/`arena_free` (`src/raw.rs`), panic and alloc-error handlers. It
has **no collection of its own**; it makes `alloc`'s collections usable. Its
one test file, `examples/collections_smoke.rs`, shows `Box`, `Vec`, `String`
and `VecDeque` working (6 programs).

| needed by the candidates | candidates | state in libarena-rs 0.2.0 |
|---|---|---|
| linked list (`LinkedList`, or an intrusive list) | `arena_list`, `plain_c_arena_list`, `linked_list`, `bpf_qdisc_fq`; as buckets in the hash tables | not mentioned in the crate, untested. Its nodes store pointers in arena memory, which the README documents as failing (a pointer reloaded from the arena is a scalar to the verifier; `README.md:201-206`), so it should fail the same way (inference, not run) |
| hash map | `arena_htab`, `arena_htab_asm`, `plain_c_arena_htab`, `plain_c_arena_htab_asm` | none. `alloc` has no hash map and the crate has no dependency (no hashbrown) and no table of its own |
| ordered map (`BTreeMap`) | `rbtree`, `rbtree_search`, `plain_c_rbtree_search`, `plain_c_rbtree_search_kptr`, `bpf_qdisc_fq` | documented as not working (`README.md:201-206`, `examples/collections_smoke.rs:116-121`), with `Vec<Vec<_>>` and `Box<Box<_>>`, for the pointer-in-arena reason. The README says a fix is under review as rust-selftests PR 35; that PR is closed unmerged, so the line is stale |
| queue (`VecDeque`) | `bpf_qdisc_fifo` (its twin `plain_c_bpf_qdisc_fifo` is filed under `other:` as a safe wrapper over `bpf_list`) | works for plain values. Here the elements own `sk_buff` kernel pointers (kptrs), which cannot be stored in arena memory at all: not a missing collection but a limit of arenas |
| `slice::sort`, `BinaryHeap`, `Rc`/`Arc`, `BTreeSet` | none of the candidates | not exercised by the crate (its "sort" test is a hand-written insertion sort); listed only so nobody assumes them |

Three more things that are not collections but decide whether an `arena:` row
can be done at all:

- **Layout is part of the test.** The consumers of `arena_list` and
  `arena_htab` walk the arena structure from user space with their own C
  definition of it. A variant using an `alloc` collection has a different
  layout and fails the unmodified consumer by design.
- **The test's subject would be replaced.** `linked_list`, `rbtree`,
  `rbtree_search` and the qdisc objects exist to exercise the kernel's
  `bpf_list`/`bpf_rbtree` kfuncs. An arena collection in their place tests
  libarena-rs and no longer the kfuncs. The natural Rust there is a safe
  wrapper over the kfuncs (`Option` pop, `Drop`, a lock guard), which is not
  libarena-rs's job.
- **Set-up.** An object using the crate brings its own `arena` map and needs
  `arena_buddy_reset` run from user space first, with its own linker pipeline
  and `panic=immediate-abort`; an upstream consumer does none of it. That is
  #116.

So today no `arena:` row can pass an unmodified upstream consumer, and the
findings to file against libarena-rs are: pointers stored in arena memory
(blocks `LinkedList`, `BTreeMap`, nesting), no hash map, the stale README
line about the fix, and two stale mentions of `mk/libarena.mk`
(`src/lib.rs:41`, here `collections/README.md:11`).

## Proposed pilot

Five objects, five structures, each PASS in the gate today with a consumer
that checks what the program computed. No arena collection is in it, for the
reasons above; #110 already takes collections out of the first batch.

| # | object | structure | the rewrite | consumer checks | size |
|---|---|---|---|---|---|
| 1 | `test_xdp_vlan` | `slice-iter` | `vmove_fwd`, a backward byte loop that is an overlapping memmove of the MAC header, becomes `copy_within` | `prog_tests/xdp_vlan.c` pings through the rewritten VLAN headers | small; probes memmove lowering |
| 2 | `test_select_reuseport_kern` | `option-result` | about 12 fallible steps that each set a result code and a line number and break out become `Result<_, (u32, u32)>` with `?` | `prog_tests/select_reuseport.c` reads the result and line-number maps | medium |
| 3 | `user_ringbuf_success` | `enum-data` | the wire struct (`u32` `msg_op` tag plus operand union) stays for the memory user space writes; the program reads the tag first and converts it with a checked `TryFrom<u32>` into an enum carrying the operand, so the unknown-op path (`err = 2`) stays: the tag comes from user space, and an out-of-range tag in a Rust enum is undefined behaviour. Only the value built inside the program is the enum | `prog_tests/user_ringbuf.c` checks the computed values | small; probes a checked tag conversion and a `match` on a data-carrying enum |
| 4 | `iters_num` | `other:Iterator` | `bpf_iter_num` new/next/destroy loops become an `Iterator` with `Drop`, then `.sum()`, `.count()` | `prog_tests/iters.c` compares `res_*` with `exp_*` | small; the same `bpf_iter_num` wrapper serves the loops of 9 more candidates (the iterator rows `bpf_ma_ttrace`, `iters`, `percpu_alloc_array`, `percpu_alloc_cgrp_local_storage`, `test_wakeup_source`, and loops inside rows of another structure in `bpf_qdisc_fifo`, `bpf_qdisc_fq`, `cpumask_success`, `dynptr_success`); the other kernel iterators (css, css_task, task, task_vma, testmod_seq, kmem_cache, dmabuf, bits) need a type each |
| 5 | `bpf_flow` | `maybeuninit` (and `option-result`) | header buffers zeroed and then filled by `bpf_skb_load_bytes` become `MaybeUninit<T>`; about 20 early drop exits after `get_header` become `?` | `prog_tests/flow_dissector.c` compares the dissected flow keys | medium |

Second choices, same structures: `lsm_inode_init_xattr` (`copy_from_slice`,
straight at the memcpy-kfunc lowering), `test_cls_redirect`
(`ControlFlow`/`Result` for its "keep going" sentinel), `cgroup_tcp_skb` (TCP
state machine as an enum; the global stays `u32` because user space writes
it), `verifier_bits_iter`, `test_parse_tcp_hdr_opt` (an option iterator
yielding an enum, about 170 lines).

An arena pilot waits for #116 and for the libarena-rs findings above. When it
can start, the best first objects are `plain_c_arena_list` and
`plain_c_arena_htab`: their checks run inside the program, so the layout seen
from user space does not matter (for `plain_c_arena_htab` the return value
the test tags check is a constant, so a failure shows only as a load or run
error).

## The candidates

Sorted by object. "gate" is the object's verdict in `qemu/gate/baseline.tsv`.
Line numbers are those of `main` at e416e3d.

| object | structure | where | why it is natural there | difficulty | consumer checks | consumer | gate |
|---|---|---|---|---|---|---|---|
| `arena_htab` | `arena:HashMap` | progs/arena_htab.rs:355-404 (select_bucket, lookup_elem_raw, htab_update_elem, htab_init) | hand-written chained hash table in the arena (bucket array of arena_list heads, bump allocator bpf_alloc at :248, hand list_add_head/list_del) that would be a HashMap<i32,i32> on libarena-rs | large | behaviour (userspace walks htab_for_user with its own C build of the table, so the layout is part of the contract) | prog_tests/arena_htab.c | PASS |
| `arena_htab_asm` | `arena:HashMap` | progs/arena_htab_asm.rs:348-423 (lookup_elem_raw, htab_update_elem, htab_init) | same hand-written arena chained hash table as arena_htab (BPF_ARENA_FORCE_ASM variant, explicit cast_kern/cast_user) | large | behaviour (userspace walks htab_for_user; layout is part of the contract) | prog_tests/arena_htab.c | PASS |
| `arena_list` | `arena:LinkedList` | progs/arena_list.rs:263-300 list_add_head/__list_del, arena_list_add:329, arena_list_del:380 | hand-written doubly linked list with pprev pointers plus a bump allocator in the arena, built, summed by walking, then freed | large | behaviour (list_sum checked; userspace also walks list_head, so layout is part of the contract) | prog_tests/arena_list.c | PASS |
| `arena_spin_lock` | `other:lock guard` | progs/arena_spin_lock.rs:174 arena_spin_lock, :197 arena_spin_unlock, :212 prog | paired lock/unlock calls around a critical section that would be a guard type whose Drop releases the lock | small | behaviour (counter == repeat*nthreads) | prog_tests/arena_spin_lock.c | PASS |
| `arena_strsearch` | `slice-iter` | progs/arena_strsearch.rs:181 bpf_arena_strlen, :195 glob_match, :329 arena_strsearch | walks NUL-terminated byte strings with raw pointer add/sub and back-tracking pointers; a &[u8] split on 0 plus index-based glob over slices is the natural shape | medium | behaviour (program return value) | prog_tests/arena_strsearch.c | PASS |
| `bind4_prog` | `option-result` | progs/bind4_prog.rs:69 bind_to_device | six setsockopt/getsockopt steps each `!= 0 => return 1`, a Result chain with `?` | small | behaviour (bind succeeds/denied) | prog_tests/sock_addr.c | PASS |
| `bind4_prog` | `slice-iter` | progs/bind4_prog.rs:60 fill_name | byte-by-byte volatile copy of a name into a [u8; IFNAMSIZ], i.e. buf[..n].copy_from_slice(name) (the memcpy lowering the volatile loop avoids is exactly what a rewrite would test) | small | behaviour | prog_tests/sock_addr.c | PASS |
| `bind6_prog` | `option-result` | progs/bind6_prog.rs:90 bind_to_device, :178 bind_reuseport, :230 misc_opts | setsockopt chains returning 1 on the first failure, called from bind_v6_prog (the u8/u16 narrow-load part at :311-341 is a verifier pattern and stays) | small | behaviour | prog_tests/sock_addr.c | PASS |
| `bpf_flow` | `maybeuninit` | progs/bpf_flow.rs:360 `_dissect` and every get_header caller | stack header buffers are zeroed then filled by bpf_skb_load_bytes inside get_header; MaybeUninit<IpHdr> etc. is the natural type | small | behaviour | prog_tests/flow_dissector.c | PASS |
| `bpf_flow` | `option-result` | progs/bpf_flow.rs:312 get_header, :380 parse_ip_proto, flow_dissector_0..5 (:538-754) | about 20 `if hdr.is_null() { return export_flow_keys(keys, BPF_DROP) }` exits after get_header; an Option<&Hdr> with `?` and one drop exit is the natural parse pipeline | medium | behaviour (flow keys compared) | prog_tests/flow_dissector.c | PASS |
| `bpf_iter_bpf_percpu_array_map` | `slice-iter` | progs/bpf_iter_bpf_percpu_array_map.rs:57-66 | walks the per-CPU value buffer with a manual 8-byte stride pointer and counter; a slice chunks_exact(8)/step_by sum | small | behaviour (val_sum checked) | prog_tests/bpf_iter.c | PASS |
| `bpf_iter_bpf_percpu_hash_map` | `slice-iter` | progs/bpf_iter_bpf_percpu_hash_map.rs:73 | same per-CPU stride walk as the array-map iterator | small | behaviour (val_sum checked) | prog_tests/bpf_iter.c | PASS |
| `bpf_iter_setsockopt` | `maybeuninit` | progs/bpf_iter_setsockopt.rs:103 cur_cc | `MaybeUninit::uninit().assume_init()` on a [u8; TCP_CA_NAME_MAX] that bpf_getsockopt fills (UB as written); MaybeUninit<[u8; N]> passed by pointer is the correct form | small | behaviour (congestion control switched to dctcp) | prog_tests/bpf_iter_setsockopt.c | PASS |
| `bpf_iter_setsockopt_unix` | `slice-iter` | progs/bpf_iter_setsockopt_unix.rs:94-120 | index loop comparing buf against sun_path (slice ==) and a paired index loop over sndbuf_setsockopt/sndbuf_getsockopt (zip) | small | behaviour (getsockopt values checked) | prog_tests/bpf_iter_setsockopt_unix.c | PASS |
| `bpf_iter_task_stack` | `slice-iter` | progs/bpf_iter_task_stack.rs:71 | indexes entries[i] for i < retlen/8 with a per-index guard; entries[..n].iter() | small | load only (do_dummy_read) | prog_tests/bpf_iter.c | PASS |
| `bpf_iter_tasks` | `slice-iter` | progs/bpf_iter_tasks.rs:373 | raw-pointer index loop checking a 4999-byte buffer alternates b/a; iter().enumerate().all() | small | behaviour (num_success_copy_from_user_task_str > 0) | prog_tests/bpf_iter.c | PASS |
| `bpf_ma_ttrace` | `other:Iterator` | progs/bpf_ma_ttrace.rs:94 check_ttrace | open-coded bpf_iter_num new/next/destroy loop with a destroy on each early return; an Iterator type with Drop | small | behaviour (nr_caches, in_progress, not_freed) | prog_tests/bpf_ma_ttrace.c | PASS |
| `bpf_qdisc_fifo` | `arena:VecDeque` | progs/bpf_qdisc_fifo.rs:175 bpf_fifo_enqueue, :216 bpf_fifo_dequeue, :258 bpf_fifo_reset | a FIFO of bpf_obj_new skb_node via bpf_list_push_back/pop_front; but the nodes hold sk_buff kptrs, which arena memory cannot hold | large | behaviour (traffic through the qdisc) | prog_tests/bpf_qdisc.c | PASS |
| `bpf_qdisc_fq` | `arena:BTreeMap` | progs/bpf_qdisc_fq.rs:628 bpf_fq_enqueue (bpf_rbtree_add :711), :466 skbn_tstamp_less | per-flow rbtree of skb nodes ordered by timestamp (and flows by time_next_packet) is an ordered map / priority queue; same sk_buff-kptr-in-arena obstacle | large | behaviour | prog_tests/bpf_qdisc.c | PASS |
| `bpf_qdisc_fq` | `arena:LinkedList` | progs/bpf_qdisc_fq.rs:485-540 fq_flows_add_head/add_tail/remove_front/is_empty | new/old flow lists as bpf_list under a spin lock, pushed front/back and popped | large | behaviour | prog_tests/bpf_qdisc.c | PASS |
| `bpf_tcp_ops` | `other:bounded push` | progs/bpf_tcp_ops.rs:36 record_listen, :48 record_connect | bounds-checked append to a fixed [u32; 8] plus a separate count; an ArrayVec-style push or slice get_mut | small | behaviour (listen_order/connect_order checked) | prog_tests/bpf_tcp_ops.c | PASS |
| `cgroup_skb_sk_lookup_kern` | `maybeuninit` | progs/cgroup_skb_sk_lookup_kern.rs:109 ingress_lookup | Ipv6Hdr and TcpHdr are mem::zeroed() then filled by bpf_skb_load_bytes; MaybeUninit (also an element-wise array copy at :74 standing in for a struct copy) | small | behaviour (connections allowed/denied) | prog_tests/cgroup_skb_sk_lookup.c | PASS |
| `cgroup_tcp_skb` | `enum-data` | progs/cgroup_tcp_skb.rs:23-35 states, :153-290 ingress/egress_* | TCP state machine kept as u32 consts and `s if s == X` match guards; a #[repr(u32)] enum with match (userspace sets and reads g_sock_state, so it must stay u32 in the global) | small | behaviour (g_unexpected == 0, g_sock_state == CLOSED) | prog_tests/cgroup_tcp_skb.c | PASS |
| `connect4_prog` | `option-result` | progs/connect4_prog.rs:158 verify_cc, :175 set_cc, :209 bind_to_device, :234 set_keepalive, :266 set_notsent_lowat | error codes propagated through five helper functions, each a `!= 0 => return 1` chain; Result with `?` | small | behaviour | prog_tests/sock_addr.c | PASS |
| `connect_ping` | `slice-iter` | progs/connect_ping.rs:62 vcopy | volatile byte loop standing in for an address copy (copy_from_slice would hit MemCpyOpt -> bpf_arena_memcpy, a compile bug worth exposing) | small | behaviour (invocations, has_error, address) | prog_tests/connect_ping.c | PASS |
| `connect_unix_prog` | `slice-iter` | progs/connect_unix_prog.rs:104 | index loop comparing sun_path with SERVUN_PATH; slice == | small | behaviour | prog_tests/sock_addr.c | PASS |
| `core_kern` | `slice-iter` | progs/core_kern.rs:82 jhash, :243 packet loop | jhash walks a byte pointer 12 bytes at a time (chunks_exact(12) + remainder) over successive packet offsets (windows) | medium | load only (the consumer checks only the core_relo_proto output) | prog_tests/core_kern.c | PASS |
| `cpumask_success` | `option-result` | progs/cpumask_success.rs:561 test_and_or_xor (and siblings) | nested `if check { err = N } else { ... }` ladders; a Result<(), i32> with `?` that stores err once | small | behaviour (err == 0) | prog_tests/cpumask.c | PASS |
| `cpumask_success` | `other:Drop-owned kptr` | progs/cpumask_success.rs:561 test_and_or_xor and the other test_* progs (40 bpf_cpumask_release calls) | every test creates up to four cpumasks and releases each by hand on every exit path; an owned wrapper whose Drop calls bpf_cpumask_release | medium (verifier must see the release on every path) | behaviour (err == 0) | prog_tests/cpumask.c | PASS |
| `crypto_sanity` | `option-result` | progs/crypto_sanity.rs:172 skb_dynptr_validate, :249 crypto_sanity | parse pipeline returning -1 at each of six steps, then status codes set from several fallible lookups; Result with `?` and one status write | small | behaviour (status, decrypted/encrypted dst compared) | prog_tests/crypto_sanity.c | PASS |
| `crypto_sanity` | `slice-iter` | progs/crypto_sanity.rs:162 copy_words | volatile word loop for memcpy of algo/key into params; copy_from_slice | small | behaviour | prog_tests/crypto_sanity.c | PASS |
| `dmabuf_iter` | `other:Iterator` | progs/dmabuf_iter.rs:197 iter_dmabuf_for_each | bpf_iter_dmabuf new/next/destroy with destroy repeated on two early returns; Iterator + Drop | small | behaviour | prog_tests/dmabuf_iter.c | PASS |
| `dmabuf_iter` | `slice-iter` | progs/dmabuf_iter.rs:241 | volatile loop zeroing name[len..] after probe_read_kernel_str; name[len..].fill(0) (the memset the loop avoids is what a rewrite would test) | small | behaviour (testbuf_hash entries found) | prog_tests/dmabuf_iter.c | PASS |
| `dynptr_success` | `slice-iter` | progs/dynptr_success.rs:212 test_read_write (loop :239), :910 bpf_memcmp | raw-pointer index loops comparing read_data against write_data and a hand memcmp; slice == | small | behaviour (err == 0) | prog_tests/dynptr.c | PASS |
| `fib_lookup` | `other:Copy struct assignment` | progs/fib_lookup.rs:216 | `params = fib_params` written as a 16-word volatile copy into MaybeUninit to dodge memcpy -> bpf_arena_memcpy; a plain Copy assignment is what C does | small | behaviour (fib_lookup_ret, params checked) | prog_tests/fib_lookup.c | PASS |
| `file_reader` | `option-result` | progs/file_reader.rs:285 validate_file_read | eight `if loc_err == 0 { loc_err = ... }` steps; a Result chain with `?` | small | behaviour (err == 0, run_success) | prog_tests/file_reader.c | PASS |
| `file_reader` | `slice-iter` | progs/file_reader.rs:235 verify_cb, :256 verify_dynptr_read | byte compare of tmp_buf[..len] against user_buf[off..off+len] through a bpf_loop callback; slice == | medium (bounds on len/off) | behaviour | prog_tests/file_reader.c | PASS |
| `get_branch_snapshot` | `slice-iter` | progs/get_branch_snapshot.rs:48 test1 | indexes entries[i] for i < min(total, ENTRY_CNT) via base.add(i); entries[..total].iter() | small | behaviour, but SKIPs under QEMU (no LBR; gate summary "1 SKIPPED") | prog_tests/get_branch_snapshot.c | PASS |
| `getpeername_unix_prog` | `slice-iter` | progs/getpeername_unix_prog.rs:106 | same sun_path index comparison loop | small | behaviour | prog_tests/sock_addr.c | PASS |
| `getsockname_unix_prog` | `slice-iter` | progs/getsockname_unix_prog.rs:106 | same sun_path index comparison loop | small | behaviour | prog_tests/sock_addr.c | PASS |
| `icmp_send` | `option-result` | progs/icmp_send.rs:99 egress, :174 recursion | IPv4/IPv6/TCP header parse with a bounds-checked exit at each layer (about 10 `return SK_PASS`); an Option-returning header cursor with `?` | medium (packet bounds) | behaviour (ICMP received, kfunc_ret) | prog_tests/icmp_send_kfunc.c | PASS |
| `iters` | `other:Iterator` | progs/hand/iters.rs iter_array_fill / iter_nested_iters / fill / sum (bpf_for!) | every loop is bpf_iter_num_new/next/destroy spelled out (via the bpf_for! macro), which is exactly `impl Iterator for NumIter` plus `Drop` calling destroy, `for i in NumIter::new(0, 256)`; the file is an iterator verifier test, so only the __success bodies qualify. | medium | load only | test_loader (prog_tests/iters.c RUN_TESTS) | PASS |
| `iters_css` | `other:Iterator` | progs/iters_css.rs:123-180 | four bpf_iter_css new/next/destroy loops counting and tracking last id; an Iterator with Drop (count(), last()) | small | behaviour (counts, last_cg_id) | prog_tests/iters.c | PASS |
| `iters_css_task` | `other:Iterator` | progs/iters_css_task.rs:110, :173, :200 | bpf_iter_css_task loops counting tasks with pid == target; Iterator + filter().count() | small | behaviour (css_task_cnt) | prog_tests/iters.c | PASS |
| `iters_num` | `other:Iterator` | progs/iters_num.rs:34 sum_range and the num_* progs | bpf_iter_num new/next/destroy loops summing or counting; an Iterator with Drop turns sum_range into .sum() | small | behaviour (res_* == exp_*) | prog_tests/iters.c | PASS |
| `iters_task` | `other:Iterator` | progs/iters_task.rs:68-121 | five bpf_iter_task loops counting tasks matching target_pid; Iterator + filter().count() | small | behaviour (procs_cnt, threads_cnt, proc_threads_cnt) | prog_tests/iters.c | PASS |
| `iters_task_vma` | `other:Iterator+Drop over open-coded bpf_iter` | iter_task_vma_for_each (progs/iters_task_vma.rs:85) | A loop calls bpf_iter_task_vma_next until null and writes each vma into vm_ranges through ranges_base.add(seen); this is a `for vma in TaskVmaIter::new(task).take(1000)` zipped with `vm_ranges.iter_mut()`, with destroy in Drop. | medium | behaviour | iters.c | PASS |
| `iters_testmod_seq` | `other:Iterator+Drop over open-coded bpf_iter` | testmod_seq_empty / testmod_seq_full / testmod_seq_truncated (progs/iters_testmod_seq.rs:51) | Each program calls bpf_iter_testmod_seq_next in a loop until null, sums the values, and calls destroy by hand (the truncated one also counts to 1000000); these are `TestmodSeq::new(..).sum()` and `.take(1_000_000).sum()` with destroy in Drop. | small | behaviour | iters.c | PASS |
| `kmem_cache_iter` | `other:Iterator+Drop over open-coded bpf_iter` | open_coded_iter (progs/kmem_cache_iter.rs:164) | A hand-written loop calls bpf_iter_kmem_cache_next until null, then calls destroy by hand; it is a `for s in KmemCacheIter::new()` with destroy in Drop and the count as `.take_while(..).count()`. | small | behaviour | kmem_cache_iter.c | PASS |
| `kprobe_multi_session` | `slice-iter` | session_check (progs/kprobe_multi_session.rs:53) | An index while-loop searches the kfuncs address array and bumps kprobe_session_result[i] via raw pointer add; this is `kfuncs.iter().position()` on addr plus indexing the result array. | small | behaviour | kprobe_multi_test.c | PASS |
| `ksock_wq` | `option-result` | wq_set_callback_start / ksock_wq_start (progs/ksock_wq.rs:137) | bpf_wq_init, bpf_wq_set_callback and bpf_wq_start each return an error code checked and returned by hand, and ksock_wq_start repeats that for create/insert/two wq starts; a `Result<(), i32>` with `?` replaces six if-return blocks. | small | behaviour | ksock_wq.c | PASS |
| `linked_list` | `arena:LinkedList` | list_push_pop / list_push_pop_multiple / list_in_list (progs/linked_list.rs:215) | Nodes come from bpf_obj_new and are pushed and popped on a bpf_list_head under a bpf_spin_lock that is taken by hand around every call, with container_of casts and an obj_drop on each early-return path; the idiomatic form is a `LinkedList<Foo>` (arena-backed, or a safe wrapper over bpf_list with `Option<Box>` pop, Drop and a lock guard). The arena version no longer exercises the kernel bpf_list kfuncs. | large | behaviour | linked_list.c | PASS |
| `loop6` | `other:Iterator over a linked chain` | sum_lengths / sg_next (progs/loop6.rs:61) | Nested while-loops walk a scatterlist chain through sg_next() with probe reads and add up sg_length(); this is an `impl Iterator for SgIter` with `.take(SG_MAX).map(sg_length).sum()`. It is a verif_scale object, so the test only checks that it loads. | medium | load only | bpf_verif_scale.c | PASS |
| `lsm_inode_init_xattr` | `slice-iter` | init_label (progs/lsm_inode_init_xattr.rs:138) | The inherited 32-byte label is copied into zone_scratch by a word-by-word read_unaligned/write_unaligned while-loop, kept that way because copy_nonoverlapping turns into a bpf_arena_memcpy kfunc; the natural form is `scratch[..n].copy_from_slice(&parent.v[..n])`, which hits that known codegen trap directly. | small | behaviour | lsm_inode_init_xattr.c | PASS |
| `map_ptr_kern` | `option-result` | check / check_bpf_map_fields / check_* (progs/map_ptr_kern.rs:163) | Every check is a verify!(line, cond) macro that stores the line in g_line and returns 0, and callers test the 0 and return 0 again across three levels (check_* -> check -> check_bpf_map_ptr); the natural shape is `Result<(), u32>` carrying the line, with `?` at each call. | small | behaviour | map_ptr.c | PASS |
| `mptcp_sock` | `maybeuninit` | _sockops (progs/mptcp_sock.rs:198) | ca_name_buf is zeroed as [0; TCP_CA_NAME_MAX] only to be overwritten by bpf_probe_read_kernel, then copied into storage->ca_name byte by byte with write_volatile in a for-loop; this is `MaybeUninit<[u8; N]>` plus one `copy_from_slice`/`fill(0)`. | small | behaviour | mptcp.c | PASS |
| `mptcp_subflow` | `other:Iterator over kernel list_head` | check_getsockopt_subflow_mark / check_getsockopt_subflow_cc (progs/mptcp_subflow.rs:251) | Both functions walk msk->conn_list by hand (list_first_entry, compare to head, list_next_entry, can_loop), and the cc one compares the CA name to `cc` with an index while-loop; the idiomatic form is a `ListIter<mptcp_subflow_context>` with `.enumerate()`/`.all()` and a slice `==`. | medium | behaviour | mptcp.c | PASS |
| `net_timestamping` | `option-result` | bpf_test_delay (progs/net_timestamping.rs:277) | Five fallible steps in a row (socket cookie, sk storage, shinfo tskey, time_map lookup, delay tolerance) each `return false`; as an `Option<()>` with `?` (cookie via `NonZeroU64`, lookups as Option) the body becomes a straight chain. | small | behaviour | net_timestamping.c | PASS |
| `percpu_alloc_array` | `other:Iterator over bpf_iter_num` | sum_cpus (progs/percpu_alloc_array.rs:131) | A bpf_iter_num loop over 0..nr_cpus calls bpf_per_cpu_ptr, skips nulls, keeps cpu 0's d and adds up c; that is a `NumIter::new(0, nr_cpus)` with `filter_map` (per_cpu_ptr), `map` (field c) and `sum()`, with destroy in Drop. | small | behaviour | percpu_alloc.c | PASS |
| `percpu_alloc_cgrp_local_storage` | `other:Iterator over bpf_iter_num` | test_cgrp_local_storage_3 (progs/percpu_alloc_cgrp_local_storage.rs:155) | The same hand-written bpf_iter_num loop over CPUs as percpu_alloc_array (per_cpu_ptr, null skip, sum of c); `(0..nr_cpus)` as a NumIter with `filter_map(..).sum()`. | small | behaviour | percpu_alloc.c | PASS |
| `plain_c_arena_htab` | `arena:HashMap` | progs/hand/plain_c_arena_htab.rs bpf_alloc / list_add_head / select_bucket / lookup_elem_raw / htab_update_elem / htab_init | a hash table hand-built in the arena: page-frag allocator, intrusive bucket lists with LIST_POISON, hash -> bucket select, linear bucket search, insert-or-replace; `arena::HashMap<i32, i32>` (with `arena::LinkedList` buckets) is the natural type. | large | load only (runs; __retval 0 is constant) | test_loader (prog_tests/plain_c.c); the twin arena_htab has prog_tests/arena_htab.c that reads the table | PASS |
| `plain_c_arena_htab_asm` | `arena:HashMap` | progs/hand/plain_c_arena_htab_asm.rs (same functions as plain_c_arena_htab) | the same hand-built arena hash table (allocator, bucket lists, lookup, update), globals in .bss instead of the arena section. | large | load only (runs; __retval 0 is constant) | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_arena_list` | `arena:LinkedList` | bpf_alloc / list_add_head / arena_list_add / arena_list_del (progs/plain_c_arena_list.rs:182) | A page-bump allocator (bpf_alloc/bpf_free) and an intrusive hlist (list_add_head, __list_del, list_entry_safe) are written by hand with cast_kern asm in the arena; arena_list_add pushes cnt elements and arena_list_del walks, sums and frees them, which is `arena::LinkedList<Elem>` with `extend` and `drain()` plus `map` and `sum()` over the values. | large | behaviour | plain_c.c (arena_list_add_del) | PASS |
| `plain_c_arena_strsearch` | `slice-iter` | progs/hand/plain_c_arena_strsearch.rs bpf_arena_strlen / arena_strsearch / glob_match | NUL-terminated strings walked with pointer increments: strlen by scanning, a test table split on '\0' by `p += strlen(p) + 1`, glob_match by cursor; `split` on the NUL byte, slice patterns and `iter().position` are natural (the file notes LLVM turns the strlen loop into a `call strlen`, a bug class worth probing). | medium | behaviour (returns -1 unless every glob matches as expected) | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_bpf_qdisc_fifo` | `other:safe bpf_list FIFO wrapper (Option pop, Drop, lock guard)` | bpf_fifo_enqueue / bpf_fifo_dequeue / bpf_fifo_reset (progs/plain_c_bpf_qdisc_fifo.rs:178) | The qdisc is a FIFO of skb nodes: bpf_obj_new, push_back and pop_front under spin_lock/spin_unlock pairs written out at every call, container_of casts, and obj_drop by hand; a `KList<SkbNode>` with a lock guard and an `Option<KBox<SkbNode>>` pop is the natural form. An arena VecDeque cannot hold the skb kptrs. | medium | load only | plain_c.c (RUN_TESTS) | PASS |
| `plain_c_bpf_qdisc_fq` | `other:safe bpf_rbtree/bpf_list wrappers (ordered map + deques)` | fq_flows_add_head/tail, fq_flows_remove_front, bpf_fq_enqueue, fq_dequeue_nonprio_flows, fq_check_throttled (progs/plain_c_bpf_qdisc_fq.rs:486) | Per-flow rbtrees of skbs ordered by tstamp, a throttled-flow rbtree ordered by time_next_packet, and new/old flow lists are all driven by raw kfunc calls with lock pairs and container_of; the logic is a BTreeMap plus two VecDeques, but the nodes hold kptrs, so safe wrappers over the kernel collections are the realistic form. | large | load only | plain_c.c (RUN_TESTS) | PASS |
| `plain_c_dynptr_success` | `slice-iter` | progs/hand/plain_c_dynptr_success.rs bpf_memcmp / test_dynptr_memset_xdp_chunks | bpf_memcmp is an index loop comparing two 32-byte buffers, and the chunk loop computes offset = i*32 and min(32, rest) by hand; `buf[..n] == expected[..n]` (or `iter().all`) and `(0..size).step_by(32)` are natural. | small | behaviour (prog_tests/plain_c.c dynptr_run checks bss err == 0 per prog) | prog_tests/plain_c.c dynptr_run | PASS |
| `plain_c_mptcp_subflow` | `other:Iterator over kernel list_head` | progs/hand/plain_c_mptcp_subflow.rs check_getsockopt_subflow_mark / check_getsockopt_subflow_cc | mptcp_for_each_subflow written out as list_first_entry + `while node != head` + list_next_entry over a kernel list_head; an `Iterator` over the intrusive kernel list is natural. | medium | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_mptcp_subflow` | `slice-iter` | progs/hand/plain_c_mptcp_subflow.rs check_getsockopt_subflow_cc (inner `while j < TCP_CA_NAME_MAX`) | `__builtin_memcmp(name, cc, TCP_CA_NAME_MAX)` is an index loop; `name[..] != cc[..]` is natural. | small | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_rbtree_search` | `arena:BTreeMap` | progs/hand/plain_c_rbtree_search.rs rbtree_search | bpf_obj_new nodes inserted into two bpf_rbtree roots with less0/less1 comparators, then a hand-coded binary descent (root/left/right) to find a key and remove nodes; `BTreeMap<i32, Node>` insert/get/remove is natural (but the test exists to exercise the bpf_rbtree_root/left/right kfuncs, so an idiomatic twin tests libarena-rs, not those kfuncs). | large | behaviour (returns __LINE__ on any miss, __retval 0) | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_rbtree_search` | `slice-iter` | progs/hand/plain_c_rbtree_search.rs rbtree_search (gc_ns / nr_gc) | a fixed array plus a count used as a bounded push stack, then two index loops over gc_ns[0..nr_gc]; an ArrayVec-style push and `gc_ns[..nr_gc].iter_mut()` are natural. | small | behaviour | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_rbtree_search_kptr` | `arena:BTreeMap` | progs/hand/plain_c_rbtree_search_kptr.rs rbtree_search_kptr / rbtree_search_kptr_ref | rbtree of tree_node with a __kptr node_data swapped in and out by bpf_kptr_xchg, a manual left/right search, then a drain loop (rbtree_first + remove + obj_drop); `BTreeMap<u64, Box<NodeData>>` with get and `pop_first` is natural (same caveat: the test is about the rbtree and kptr kfuncs). | large | behaviour (__LINE__ codes, __retval 0) | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_strobemeta_bpf_loop` | `enum-data` | progs/hand/plain_c_strobemeta_bpf_loop.rs read_var_callback / read_var_ctx.type | one bpf_loop callback switches on an integer `type` (READ_INT_VAR/STR/MAP) and runs three different readers with different bounds; `enum ReadVar { Int, Str, Map }` with match is natural. | small | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_strobemeta_bpf_loop` | `option-result` | progs/hand/plain_c_strobemeta_bpf_loop.rs read_map_var / read_str_var / read_strobe_meta | chained bpf_probe_read_user calls that each return early with the unchanged offset, read_strobe_meta returning null after each of three bpf_loop count checks; `Result`/`Option` with `?` over the reads and a payload cursor is natural. | medium | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_test_wakeup_source` | `other:Iterator over kernel list_head` | progs/hand/plain_c_test_wakeup_source.rs iterate_wakeupsources | a bounded walk of the kernel wakeup-source list_head via bpf_probe_read_kernel of `next` with `pos == head` / null stops, container_of by hand; an `Iterator` over the kernel list yielding wakeup_source refs is natural. | medium | load only (runs; __retval 0 is constant, ringbuf not read) | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_xdp_lb_bench` | `enum-data` | progs/hand/plain_c_xdp_lb_bench.rs process_packet (is_v6 + flow_key unions) | `is_v6` picks the valid union arm of flow_key/vip_definition throughout; enum IpAddr { V4, V6 } is natural. | medium | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_xdp_lb_bench` | `option-result` | progs/hand/plain_c_xdp_lb_bench.rs process_packet / connection_table_lookup / get_packet_dst | same load-balancer body as the xdp_lb_bench twin: `break 'out` chain and null/bool + out-parameter helpers, natural as Option/Result with `?`. | medium | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `plain_c_xdp_lb_bench` | `slice-iter` | progs/hand/plain_c_xdp_lb_bench.rs vcopy8 / vcopy32 / vzero32 / ipv4_csum | volatile element loops stand in for copies, memset and the checksum sum because aggregate copies lower to bpf_arena_memcpy; copy_from_slice / fill / chunks sum are natural. | small | load only | test_loader (prog_tests/plain_c.c) | PASS |
| `profiler1` | `maybeuninit` | cread (progs/profiler1.rs:461) | Every BPF_CORE_READ goes through cread(), which builds a `core::mem::zeroed()` T and then fills it with bpf_probe_read_kernel; a `MaybeUninit<T>` (the kernel zeroes the destination on a fault) is the natural type, on a hot path used dozens of times. | small | load only | test_profiler.c / bpf_verif_scale.c | PASS |
| `profiler1` | `slice-iter` | get_var_spid_index / populate_ancestors / read_full_cgroup_path (progs/profiler1.rs:505) | An index search over the kill-data array (`iter().position()` on meta.pid), a parent-chain walk that fills three parallel ancestor arrays by index (an Iterator over real_parent zipped with the slots), and a raw payload cursor advanced by probe_read_str lengths (a bounded writer over a `&mut [u8]`). | medium | load only | test_profiler.c / bpf_verif_scale.c | PASS |
| `pyperf100` | `other:Iterator over a linked chain (Python frames) + slice zip` | on_event_once / get_frame_data (progs/pyperf100.rs:298) | A counted for-loop follows frame.f_back through get_frame_data and writes symbol ids into event.stack via stack_base.add(i) and stack_len; this is a `FrameIter` zipped with `event.stack.iter_mut()`, and the probe_read_user targets (key, thread_state, frame) are MaybeUninit. It is a verif_scale object, so only loading is checked; the other pyperf* objects are the same code with a different loop mechanism. | medium | load only | bpf_verif_scale.c | PASS |
| `rbtree` | `arena:BTreeMap` | __add_three / rbtree_add_and_remove / rbtree_add_and_remove_array / rbtree_first_and_remove (progs/rbtree.rs:133) | Nodes are bpf_obj_new'd, inserted with a less() callback and removed or first()-ed under manual lock pairs, with an obj_drop on every error label; the operations are `BTreeMap<i64, Data>` insert/remove/first_key_value (or a safe bpf_rbtree wrapper with Drop and a lock guard). The arena version no longer exercises the kernel rbtree kfuncs. | large | behaviour | rbtree.c | PASS |
| `rbtree_search` | `arena:BTreeMap` | rbtree_search (progs/rbtree_search.rs:146) | NR_NODES keys are inserted into two trees, then a hand-written binary descent with bpf_rbtree_root/left/right looks up NR_NODES/2 and pushes the visited nodes onto a fixed gc_ns array for later removal; this is `BTreeMap::get` plus a `Vec` (or ArrayVec) of nodes to remove. | large | behaviour | test_loader (__retval) | PASS |
| `read_cgroupfs_xattr` | `other:Iterator+Drop over open-coded bpf_iter` | test_file_open (progs/read_cgroupfs_xattr.rs:93) | A bpf_iter_css ancestors-up loop reads each cgroup's xattr and compares it with two expected strings to set found_value_a/b; this is `for css in CssIter::ancestors(css)` with destroy in Drop and slice `==` in place of bpf_strncmp. | small | behaviour | cgroup_xattr.c | PASS |
| `recvmsg_unix_prog` | `slice-iter` | recvmsg_unix_prog (progs/recvmsg_unix_prog.rs:81) | An index while-loop compares sun_path with SERVUN_ADDRESS byte by byte; it is `sun_path[..N] == SERVUN_ADDRESS[..]`, which probes whether a slice compare lowers to a memcmp/bcmp call (the file already avoids a bulk array copy because it becomes bpf_arena_memcpy). The program returns 1 on both paths, so the result of the compare cannot be observed. | small | load only | sock_addr.c | PASS |
| `sendmsg_unix_prog` | `slice-iter` | sendmsg_unix_prog (progs/sendmsg_unix_prog.rs:108) | After bpf_sock_addr_set_sun_path, an index while-loop compares the kernel's sun_path with the rewrite address byte by byte and returns 0 on a mismatch; that is `sun_path[..REWRITE_LEN] == REWRITE[..]`, which probes how a slice compare lowers (memcmp/bcmp). | small | behaviour | sock_addr.c | PASS |
| `setget_sockopt` | `option-result` | bpf_test_sockopt_flip / bpf_test_sockopt_int / the TCP_CONGESTION branch (progs/setget_sockopt.rs:333) | Each test is a chain of 4-6 bpf_getsockopt/bpf_setsockopt calls, each `!= 0 -> return 1`, with read-back checks; a `Result<(), ()>` with `?` around the get/set calls makes these straight chains. | small | behaviour | setget_sockopt.c | PASS |
| `setget_sockopt` | `slice-iter` | bpf_test_socket_sockopt / bpf_test_ip_sockopt / bpf_test_ipv6_sockopt / bpf_test_tcp_sockopt (progs/setget_sockopt.rs:409) | Four near-identical bpf_loop callbacks bounds-check i by hand, then do `addr_of!(sol_*_tests).cast().add(i)` and stop at opt == 0; with the tables as `&[sockopt_test]` this is `TABLE.get(i)?` (or one generic callback over a slice), and the verifier has to accept the slice bounds. | medium | behaviour | setget_sockopt.c | PASS |
| `sock_iter_batch` | `slice-iter` | jhash2 / load_port use in iter_tcp_soreuse (progs/sock_iter_batch.rs:232) | jhash2 walks the key in groups of three with a manual len/idx while-loop and handles a 1-3 word tail by hand (`k.chunks(3)` with a tail match), and the port index is picked by comparing ports[0] and ports[1] read through raw pointer adds (`ports.iter().position(..)`). | small | behaviour | sock_iter_batch.c | PASS |
| `sockmap_verdict_prog` | `slice-iter` | bpf_prog2 (progs/sockmap_verdict_prog.rs:63) | After the data+8 > data_end check (with a pull_data retry), the program reads two bytes and writes eight constant bytes through d.add(0..7); the idiomatic form is a checked `&mut [u8; 8]` view of the packet and `copy_from_slice(&[0xd, 0xe, ..])`, which tests whether a packet slice and an 8-byte copy get past the verifier. The gate has no oracle for this object (only test_maps.c uses it). | small | behaviour | test_maps.c (gate NO-ORACLE) | NO-ORACLE |
| `sockopt_qos_to_cc` | `maybeuninit` | sockopt_qos_to_cc (progs/sockopt_qos_to_cc.rs:69) | A [0; 16] buffer is zeroed only so that bpf_getsockopt(TCP_CONGESTION) can fill it before bpf_strncmp reads it; `MaybeUninit<[u8; 16]>` (as setget_sockopt.rs already does for old_cc/tmp_cc) is the natural type. | small | behaviour | sockopt_qos_to_cc.c | PASS |
| `sockopt_sk` | `enum-data` | _getsockopt / _setsockopt (progs/sockopt_sk.rs:121) | Both programs are an if-chain over (level, optname) pairs (IP_TOS, SO_SNDBUF, TCP_CONGESTION, TCP_ZEROCOPY_RECEIVE, IP_FREEBIND, SOL_CUSTOM, ...), each with its own optval bounds check and payload handling; a `match (level, optname)`, or an enum built from the pair, with the optval region as a checked slice, is the natural shape. | medium | behaviour | sockopt_sk.c | PASS |
| `strobemeta` | `option-result` | calc_location (progs/strobemeta.rs:199) | TLS lookup is three dependent probe reads (tls_index, dtv, tls_ptr) each ending in a null/-1 check, returning a null pointer for "no location"; Option<*mut c_void> with `?` fits. | small | load only | bpf_verif_scale.c | PASS |
| `strobemeta` | `slice-iter` | read_map_var loop (progs/strobemeta.rs:376) | walks map.entries[0..cnt] by index, writing key_lens[i]/val_lens[i] through raw base pointers and advancing a payload offset; entries.iter().take(cnt).zip(key_lens/val_lens) plus a payload cursor. | medium | load only | bpf_verif_scale.c | PASS |
| `tcp_autolowat` | `enum-data` | tcp_parse_descriptor (progs/tcp_autolowat.rs:145) | returns 0 = whole descriptor, 1 = partial, -1 = disable, and the caller loops on the int; an enum Parse { Complete, Partial } in a Result fits. | small | behaviour | tcp_autolowat.c | PASS |
| `test_assign_reuse` | `other:copy_from_slice` | vcopy/vmemeq (progs/test_assign_reuse.rs:37,46; uses at 212,226,289,316) | hand-written volatile byte loops copy and compare tcp/udp headers because memcpy/memcmp lowering breaks; the natural code is `headers.copy_from_slice(..)` / `a == b` on slices. | small | behaviour | assign_reuse.c | PASS |
| `test_attach_probe` | `maybeuninit` | handle_uprobe_byname2 (progs/test_attach_probe.rs:126) | a zeroed 2-byte mode_buf is filled by bpf_probe_read_user and then compared; MaybeUninit<[u8; 2]> fits. | small | behaviour | attach_probe.c | PASS |
| `test_btf_skc_cls_ingress` | `enum-data` | handle_ip_tcp (progs/test_btf_skc_cls_ingress.rs:304) | an if/else on h_proto fills five loose out-variables (th, tuple, tuple_len, iphdr, iphdr_size) per family; an enum Ip { V4(&IpHdr), V6(&Ipv6Hdr) } with methods fits. | medium | behaviour | btf_skc_cls_ingress.c | PASS |
| `test_cls_redirect` | `enum-data` | verdict_t consts (progs/test_cls_redirect.rs:162), classify_tcp (955) | INVALID/UNKNOWN/ECHO_REQUEST/SYN/SYN_COOKIE/ESTABLISHED are i32 constants passed around and switched on; a Verdict enum with match fits. | medium | behaviour | cls_redirect.c | PASS |
| `test_cls_redirect` | `option-result` | maybe_return!/CONTINUE_PROCESSING (progs/test_cls_redirect.rs:98), buf_assign (512), get_next_hop (893) | functions return -1 as a "keep going" sentinel unwrapped by a macro, and buf_assign/pkt_parse_ipv4 return null on failure; ControlFlow/Result with `?` and Option<&T> fit. | medium | behaviour | cls_redirect.c | PASS |
| `test_dst_clear` | `maybeuninit` | dst_clear (progs/test_dst_clear.rs:72) | iphdr and udphdr are zeroed and then filled by two bpf_skb_load_bytes calls before being read; MaybeUninit<iphdr>/<udphdr> fits. | small | behaviour | test_dst_clear.c | PASS |
| `test_l4lb` | `enum-data` | union AddrUnion (progs/test_l4lb.rs:137), flags & F_IPV6 (619) | v4/v6 addresses share a union and an F_IPV6 flag bit picks the member; an enum Addr { V4(u32), V6([u32; 4]) } fits. | medium | behaviour | l4lb_all.c | PASS |
| `test_l4lb` | `option-result` | process_packet (progs/test_l4lb.rs:489), parse_icmp (418) | about a dozen early `return TC_ACT_SHOT` exits, and parse_icmp returns SHOT/OK/-1 = continue; Result<_, Action> with `?` fits. | medium | behaviour | l4lb_all.c | PASS |
| `test_lwt_seg6local` | `enum-data` | is_valid_tlv_boundary / has_egr_tlv (progs/test_lwt_seg6local.rs:187,376) | the code branches on tlv.type == PADDING/HMAC/EGRESS and reads a per-type payload (pad size, egress addr); an enum Tlv { Pad(len), Hmac, Egress(addr) } fits. | medium | behaviour | lwt_seg6local.c | PASS |
| `test_lwt_seg6local` | `slice-iter` | is_valid_tlv_boundary loop (progs/test_lwt_seg6local.rs:210) | up to 10 TLVs walked by advancing cur_off by size+len and loading each into a zeroed Sr6TlvT; an iterator over SRH TLVs fits. | medium | behaviour | lwt_seg6local.c | PASS |
| `test_map_lock` | `slice-iter` | progs/test_map_lock.rs:60,74 | index loops store rnd into every var[i] of a map value while holding a spin lock; `var.fill(rnd)` fits. | small | behaviour | map_lock.c | PASS |
| `test_misc_tcp_hdr_options` | `other:repr(C) union scratch` | check_active_hdr_in_common (progs/test_misc_tcp_hdr_options.rs:219) | the C's local union (reg_opt / exprm_opt / ip6+tcp hdr) is a raw [u8;100] read and written with ld8/st16 at hand offsets, a workaround for the packed-copy landmine; a #[repr(C)] union or typed views fit. | medium | behaviour | tcp_hdr_options.c | PASS |
| `test_parse_tcp_hdr_opt` | `slice-iter` | parse_hdr_opt + loop (progs/test_parse_tcp_hdr_opt.rs:78,156) | a bounded loop steps a byte_offset/hdr_bytes_remaining state through TCP options (EOL, NOP, kind/len TLV) and returns -1/0/1; an option iterator yielding enum TcpOpt fits. | medium | behaviour | parse_tcp_hdr_opt.c | PASS |
| `test_ringbuf_overwrite` | `slice-iter` | progs/test_ringbuf_overwrite.rs:130 | An index loop writes 0xdd byte by byte into the reserved record rec5, where `slice::from_raw_parts_mut(rec5, LEN3).fill(0xdd)` is the natural form, and that form may be lowered to a memset. | small | behaviour | prog_tests/ringbuf.c | PASS |
| `test_select_reuseport_kern` | `option-result` | _select_by_skb_data (progs/test_select_reuseport_kern.rs:151) | About 12 fallible steps (load_bytes_relative, the bounds checks, map lookups, sk_select_reuseport) each set `result` and `linum` and `break 'done`, which is a `Result<_, (u32, u32)>` with `?`; the cmd read from the packet or from the stack copy would also be an enum. | medium | behaviour | prog_tests/select_reuseport.c | PASS |
| `test_sig_in_xattr` | `option-result` | test_file_open (progs/test_sig_in_xattr.rs:71) | The chain get_fsverity_digest -> get_file_xattr -> lookup_user_key -> verify_pkcs7_signature returns 0, -EPERM or -ENOENT at each early exit, which is natural as `Result<i32, i32>` with `?`/`ok_or`. | small | behaviour | prog_tests/verify_pkcs7_sig.c | PASS |
| `test_sk_assign` | `enum-data` | get_tuple (progs/test_sk_assign.rs:166) | get_tuple returns a raw tuple pointer plus `ipv4`/`tcp` bool out-params, and tuple_dport/tuple_len branch on the bool; `Option<(Tuple::{V4(&TupleIpv4),V6(&TupleIpv6)}, L4)>` with `match` is the natural form. | small | behaviour | prog_tests/sk_assign.c | PASS |
| `test_sk_assign_libbpf` | `enum-data` | get_tuple (progs/test_sk_assign_libbpf.rs:135) | This already returns `Option<(*mut u8, bool, bool)>`, but the tuple stays an untyped pointer with v4/v6 and tcp/udp bools, where an enum carrying the typed tuple is natural. | small | behaviour | prog_tests/sk_assign.c | PASS |
| `test_sk_lookup` | `other:Drop-guard` | sk_assign_eexist/sk_assign_replace_flag/sk_assign_null (progs/test_sk_lookup.rs:359-450) | Every sk taken from redir_map is released by hand on each error path and on success; an RAII wrapper that calls bpf_sk_release in Drop is the natural form, and it would test whether verifier reference tracking accepts a compiler-placed release. | medium | behaviour | prog_tests/sk_lookup.c | PASS |
| `test_skc_to_unix_sock` | `slice-iter` | progs/test_skc_to_unix_sock.rs:101 | An index loop copies sun_path one probe-read byte at a time into `path[1..len]`, which is `path[1..n].iter_mut().enumerate()` (or one bounded probe_read of the slice). | small | behaviour | prog_tests/skc_to_unix_sock.c | PASS |
| `test_skeleton` | `slice-iter` | handler (progs/test_skeleton.rs:156) | A pointer-add loop copies in_dynarr to out_dynarr up to in_dynarr_sz, which is `out[..n].copy_from_slice(&in[..n])` or a zip, so slice bounds against a runtime length get exercised. | small | behaviour | prog_tests/skeleton.c | PASS |
| `test_sock_fields` | `option-result` | egress_read_sock_fields (progs/test_sock_fields.rs:294) | A chain sk -> sk_fullsock -> tcp_sock -> skc_to_tcp_sock -> sk_cgroup_id -> ancestor_cgroup_id -> sk_storage_get exits through `ret_log(linum_idx, <line>)` at each failure, which is `Result<_, u32>` with `?` and a single logging site. | medium | behaviour | prog_tests/sock_fields.c | PASS |
| `test_sysctl_prog` | `maybeuninit` | sysctl_tcp_mem (progs/test_sysctl_prog.rs:58) | `value` and `name` are zero-initialised and then fully written by bpf_sysctl_get_current_value/get_name, so `MaybeUninit<[u8; N]>` is the natural type. | small | behaviour | prog_tests/test_sysctl.c | PASS |
| `test_sysctl_prog` | `slice-iter` | is_tcp_mem (progs/test_sysctl_prog.rs:32) | An index loop compares the name buffer with tcp_mem_name byte by byte, which is `name == tcp_mem_name` (slice equality, possibly lowered to bcmp). | small | behaviour | prog_tests/test_sysctl.c | PASS |
| `test_task_local_data` | `option-result` | tld_object_init/tld_get_data/task_main (progs/test_task_local_data.rs:119-319) | tld_object_init returns -ENODATA/-ENOMEM, tld_get_data returns a nullable pointer through several null checks, and task_main maps each failure to return code 1-5, which is `Result`/`Option` with `?`. | medium | behaviour | prog_tests/test_task_local_data.c | PASS |
| `test_tc_dtime` | `enum-data` | skb_get_type (progs/test_tc_dtime.rs:274) | The parse result is packed into an i32 (-1 = shot, 0 = not test traffic, otherwise `(ns << 8) + proto`) and unpacked with skb_proto/skb_ns, which is `Result<Option<SkbType { ns: Ns, proto: L4 }>, ()>`. | medium | behaviour | prog_tests/tc_redirect.c | PASS |
| `test_tc_link` | `maybeuninit` | tc1/tc7/tc8 (progs/test_tc_link.rs:112,188,214) | ethhdr and iphdr locals are zero-filled and then overwritten by bpf_skb_load_bytes before they are read, so `MaybeUninit<ethhdr>` is natural. | small | behaviour | prog_tests/tc_links.c | PASS |
| `test_tc_neigh` | `slice-iter` | v6_daddr_equal (progs/test_tc_neigh.rs:97) | A 16-iteration read_unaligned loop compares an IPv6 address with a constant, which is `*daddr == *addr` (array equality, a possible bcmp). | small | behaviour | prog_tests/tc_redirect.c | PASS |
| `test_tc_neigh_fib` | `slice-iter` | copy_in6_addr / tc_redir mac loop (progs/test_tc_neigh_fib.rs:158,305) | Word-at-a-time and byte-at-a-time loops stand in for `dst = *src` / `copy_from_slice`, because an aggregate copy turns into a bpf_arena_memcpy kfunc; the idiomatic version targets exactly that lowering bug. | small | behaviour | prog_tests/tc_redirect.c | PASS |
| `test_tc_tunnel` | `enum-data` | __encap_ipv4 (progs/test_tc_tunnel.rs:343) | encap_proto (GRE/UDP/IPIP), l2_proto (MPLS/TEB) and an ext_proto VXLAN flag select which header is written into a raw outer byte buffer through casts at fixed offsets, which is an `Encap { Gre, Udp { dport }, Ipip }` x `L2 { Mpls, Eth, Vxlan }` enum with a match that builds the header. | medium | behaviour | prog_tests/test_tc_tunnel.c | PASS |
| `test_tc_tunnel` | `maybeuninit` | __encap_ipv4 (progs/test_tc_tunnel.rs:344-436) | iph_inner, iph6_inner and tcph are built field by field as zero literals and then filled by bpf_skb_load_bytes, so `MaybeUninit` is natural. | small | behaviour | prog_tests/test_tc_tunnel.c | PASS |
| `test_tc_tunnel` | `slice-iter` | set_ipv4_csum (progs/test_tc_tunnel.rs:323) | An index loop sums the iphdr as u16 words, which is `chunks_exact(2).map(..).sum()` over the header bytes. | small | behaviour | prog_tests/test_tc_tunnel.c | PASS |
| `test_tcp_custom_syncookie` | `enum-data` | TcpSyncookie / tcp_load_headers (progs/test_tcp_custom_syncookie.rs:206,519) | The context holds nullable `ipv4` and `ipv6` pointers of which exactly one is set, and later code branches on `!ctx.ipv4.is_null()`, which is `enum L3 { V4(*mut IpHdr), V6(*mut Ipv6Hdr) }`. | medium | behaviour | prog_tests/tcp_custom_syncookie.c | PASS |
| `test_tcp_custom_syncookie` | `option-result` | next/tcp_parse_option (progs/test_tcp_custom_syncookie.rs:655,672) | next() returns null on overflow and every option arm null-checks the result, and load/reload/validate return -1 chains, which is `Option<&[u8]>`/`Result` with `?` (the per-opcode match could also become a TcpOpt enum). | medium | behaviour | prog_tests/tcp_custom_syncookie.c | PASS |
| `test_tcp_estats` | `slice-iter` | conn_id_ipv6_init (progs/test_tcp_estats.rs:111) | Eight hand-unrolled unaligned_u32_set4 calls over the 4-byte windows of local_address/rem_address are `chunks_exact_mut(4).enumerate()`. | small | load only | prog_tests/tcp_estats.c | PASS |
| `test_tcp_hdr_options` | `option-result` | handle_active_estab/handle_passive_estab/handle_parse_hdr (progs/test_tcp_hdr_options.rs:723-940) | load_option, sk_storage_get, set_delack_max and set_rto_min failures each go through `ret_cg_err!`, which is a `Result<(), i32>` with `?` and one error sink. | medium | behaviour | prog_tests/tcp_hdr_options.c | PASS |
| `test_tcp_hdr_options` | `other:bitflags` | option_total_len/write_test_option/parse_test_option (progs/test_tcp_hdr_options.rs:296,321,381) | A flags byte with OPTION_* bit indices is tested by test_option_flags, counted by a loop and used to decide which optional bytes are present, which is a bitflags newtype with `count_ones()` and an `Option<u8>` per optional field. | small | behaviour | prog_tests/tcp_hdr_options.c | PASS |
| `test_tunnel_kern` | `maybeuninit` | erspan_get_tunnel and 11 other *_get_tunnel (progs/test_tunnel_kern.rs:573) | About 27 sites `core::mem::zeroed()` a BpfTunnelKey/ErspanMetadata/VxlanMetadata only for bpf_skb_get_tunnel_key/opt to fill it; `MaybeUninit` is the natural type (ErspanMetadata version+union could also be a `#[repr(C, i32)]` enum). | small | behaviour | prog_tests/test_tunnel.c | PASS |
| `test_verify_pkcs7_sig` | `option-result` | bpf (progs/test_verify_pkcs7_sig.rs:87) | copy_from_user -> data_len/sig_len bounds -> key lookup -> verify returns a distinct code at each exit with a manual bpf_key_put, which is `Result` with `?` (plus a Drop guard for the key). | small | behaviour | prog_tests/verify_pkcs7_sig.c | PASS |
| `test_wakeup_source` | `other:Iterator over kernel list_head` | iterate_wakeupsources (progs/test_wakeup_source.rs:155) | Walks the kernel wakeup_sources list_head by probe-reading `pos->next` inside bpf_for until it returns to head, then does container_of; an `Iterator` over the kernel list (with `.take(MAX_LOOP_ITER)`) is the natural shape. | medium | behaviour | prog_tests/wakeup_source.c | PASS |
| `test_xdp` | `slice-iter` | handle_ipv4 csum loop / vcopy (progs/test_xdp.rs:254,45) | The iphdr checksum sums u16 words through pointer stepping and the MAC copies go through a volatile byte loop, which are `chunks_exact(2)` and `copy_from_slice` (the latter targets the memcpy-to-arena-kfunc lowering). | small | behaviour | prog_tests/xdp.c | PASS |
| `test_xdp_dynptr` | `slice-iter` | handle_ipv4 csum loop / vcopy (progs/test_xdp_dynptr.rs:379,82) | Same checksum word loop and byte copy as test_xdp, over dynptr slices, so `chunks_exact`/`copy_from_slice` on the slice returned by dynptr_slice is natural. | small | load only | prog_tests/xdp_attach.c | PASS |
| `test_xdp_meta` | `slice-iter` | bytes_eq/vcopy/vzero (progs/test_xdp_meta.rs:145-172) | Three hand loops compare, copy and zero META_SIZE byte regions, which are `==`, `copy_from_slice` and `fill(0)` on slices. | small | behaviour | prog_tests/xdp_context_test_run.c | PASS |
| `test_xdp_noinline` | `slice-iter` | copy_words/vcopy/csum loops (progs/test_xdp_noinline.rs:116,128,474,890) | Word-copy and byte-copy loops stand in for array assignment or `copy_from_slice`, and two checksum loops step through u16 words, all natural as slice operations. | small | behaviour | prog_tests/xdp_noinline.c | PASS |
| `test_xdp_update_frags` | `maybeuninit` | xdp_adjust_frags (progs/test_xdp_update_frags.rs:35) | `val: [u8; 16]` is zeroed and then filled by bpf_xdp_load_bytes before it is read, which is `MaybeUninit<[u8; 16]>`. | small | behaviour | prog_tests/xdp_adjust_frags.c | PASS |
| `test_xdp_vlan` | `slice-iter` | vmove_fwd (progs/test_xdp_vlan.rs:42) | A backward volatile byte loop implements an overlapping memmove of the MAC header, which is `slice.copy_within(src..src+len, dst)` and a direct probe of memmove lowering. | small | behaviour | prog_tests/xdp_vlan.c | PASS |
| `uprobe_multi_session` | `slice-iter` | uprobe_multi_check (progs/uprobe_multi_session.rs:49) | An index loop searches the funcs array for the probed address and bumps the matching counter, which is `funcs.iter().position(..)` with an equality closure. | small | behaviour | prog_tests/uprobe_multi_test.c | PASS |
| `user_ringbuf_success` | `enum-data` | TestMsg/handle_sample_msg/publish_next_kern_msg (progs/user_ringbuf_success.rs:91,151,184) | A `msg_op` u32 tag plus a `union { i64, i32 }` operand is matched by hand on both the read and write side. The natural form keeps the wire struct for the memory user space writes, reads the `u32` tag first and converts it with a checked `TryFrom<u32>` into `enum Msg { Inc64(i64), Inc32(i32), Mul64(i64), Mul32(i32) }`, so the unknown-op arm (`err = 2`, :161) stays; a `#[repr(C, u32)]` enum laid over the user-written bytes would be undefined behaviour for an out-of-range tag. Only the value built inside the program is the enum. | small | behaviour | prog_tests/user_ringbuf.c | PASS |
| `verifier_bits_iter` | `other:Iterator` | progs/hand/verifier_bits_iter.rs bits_copy / bits_memalloc / bit_index / fewer_words / max_words | each __success test spells out bpf_iter_bits_new + `loop { next; if null break }` + destroy over a MaybeUninit iterator state and counts or tracks bits; `impl Iterator<Item = u32> for BitsIter` with Drop, then `.count()` / `.last()`, is natural. | small | behaviour (__retval 10, 64, 8 ...) | test_loader (prog_tests/verifier.c) | PASS |
| `xdp_features` | `option-result` | xdp_process_echo_packet | eth -> ip/ipv6 -> udp -> tlv parse is nine sequential bounds/field checks each returning -EINVAL, then xdp_update_stats maps nonzero to -EINVAL again; a `Result<(), i32>` parse with `?` is the natural shape. | small | behaviour | xdp_features.c (standalone tool, NO-ORACLE in the gate) | NO-ORACLE |
| `xdp_features` | `slice-iter` | xdp_process_echo_packet (IPv6 branch) | the two in6_addr compares are four unrolled `saddr[i] == read_unaligned(p.add(i))` terms each, i.e. a `[u32;4] == [u32;4]` / `iter().eq()`. | small | behaviour | xdp_features.c (standalone tool, NO-ORACLE in the gate) | NO-ORACLE |
| `xdp_flowtable` | `option-result` | handle_ipv4 / handle_ipv6 / check_iphdr / check_tcp_state | the header checks are bool helpers chained by `return XDP_PASS` and a 0 "go on" code, then fill a bpf_fib_lookup; `fn parse(..) -> Option<bpf_fib_lookup>` with `?` is the natural form. | small | behaviour | prog_tests/xdp_flowtable.c | PASS |
| `xdp_flowtable` | `slice-iter` | copy_in6_addr | word loop with ptr.add copying an in6_addr into the fib tuple, the comment says the aggregate copy was avoided because it lowers to bpf_arena_memcpy: `copy_from_slice` is the natural form (and the bug to probe). | small | behaviour | prog_tests/xdp_flowtable.c | PASS |
| `xdp_lb_bench` | `enum-data` | process_packet / flow_key / vip_definition | an `is_v6` bool selects which union arm (`src`/`srcv6`, `vip`/`vipv6`) is valid in each step and in update_vip_lru_miss_stats; `enum IpAddr { V4(u32), V6([u32;4]) }` with match is natural (map key layout must stay the C union). | medium | behaviour | benchs/bench_xdp_lb.c | PASS |
| `xdp_lb_bench` | `option-result` | process_packet ('out block), connection_table_lookup, get_packet_dst | about 15 `break 'out` exits plus helpers returning null or bool with an out-parameter (`&mut real`, `&mut out_pos`): `Option<(&real_definition, u32)>` returns and a `Result<Action, Action>` body with `?` are the natural shape. | medium | behaviour | benchs/bench_xdp_lb.c (scripts/extra-consumers, 24 scenarios) | PASS |
| `xdp_lb_bench` | `slice-iter` | vcopy8 / vcopy32 / vzero32 / ipv4_csum | the file says every fixed-size copy and zero-init is a volatile index loop because aggregate copy/memset lowers to bpf_arena_memcpy/memset; `copy_from_slice`/`fill(0)` and `chunks(2).map(..).sum()` for the checksum are natural. | small | behaviour | benchs/bench_xdp_lb.c | PASS |
| `xdp_metadata` | `option-result` | rx | the eth -> ip/ipv6 -> udp parse uses `udp: usize = 0` as a "none" sentinel across nested ifs; `Option<*const udphdr>` built with `?` is the natural form. | small | behaviour | prog_tests/xdp_metadata.c | PASS |
| `xdp_redirect_map` | `slice-iter` | store_mac | a 6-step index loop ORs h_source bytes into a u64 (comment: copy_nonoverlapping would become bpf_arena_memcpy); `iter().enumerate().fold` or copying into `[u8;8]` + `u64::from_le_bytes` is natural. | small | behaviour | prog_tests/test_xdp_veth.c (reads rx_mac) | PASS |
| `xdp_redirect_multi_kern` | `slice-iter` | xdp_devmap_prog | a 6-step index loop copies the MAC from mac_map into eth->h_source byte by byte (same arena-memcpy comment); `h_source.copy_from_slice(mac)` is natural. | small | behaviour | prog_tests/test_xdp_veth.c (checks result via rx_mac) | PASS |
| `xdp_synproxy_kern` | `enum-data` | header_pointers / tcp_dissect | `header_pointers` carries both `ipv4` and `ipv6` pointers with the unused one set to null, and later code branches on which is non-null; `enum L3 { V4(*mut iphdr), V6(*mut ipv6hdr) }` is natural. | medium | behaviour | prog_tests/xdp_synproxy.c via ./xdp_synproxy | PASS |
| `xdp_synproxy_kern` | `enum-data` | tscookie_tcpopt_parse / next | TCP option parser: opcode if-chain (EOL/NOP/WINDOW/TIMESTAMP/SACK_PERM) over a cursor whose `next()` returns null on end; an iterator yielding `enum TcpOpt { Window(u8), Timestamp(u32), SackPerm, .. }` with match is natural (verifier bounds need help). | medium | behaviour | prog_tests/xdp_synproxy.c via ./xdp_synproxy | PASS |
| `xdp_synproxy_kern` | `option-result` | tcp_dissect / tcp_lookup / syncookie_part1 / syncookie_part2 | every stage returns an XDP action and uses XDP_TX as the "go on" value (`if ret != XDP_TX { return ret }`); `Result<(), Action>` with `?` is exactly this protocol. | medium | behaviour | prog_tests/xdp_synproxy.c via ./xdp_synproxy (scripts/extra-consumers) | PASS |
| `xdpwall` | `enum-data` | PktInfo (kind + ip) | PktInfo stores `kind` = IP_V4/IP_V6 and an untyped `ip: *const u8` whose meaning depends on kind; `enum Ip { V4(*const IpHdr), V6(*const Ipv6Hdr) }` is natural. | small | load only | prog_tests/xdpwall.c | PASS |
| `xdpwall` | `option-result` | parse_ipv6_gue / parse_gue_v6 / parse_ethhdr / get_transport_hdr / edgewall | header parsers return null pointers or u8 error codes (NO_ERR, BAD_IP6_HDR, BAD_IP6GUE_HDR) that edgewall maps to XDP_DROP; `Result<_, ParseErr>` with `?` is natural. | small | load only | prog_tests/xdpwall.c | PASS |
