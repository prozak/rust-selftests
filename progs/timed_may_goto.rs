// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(non_upper_case_globals, non_camel_case_types, unused_variables, dead_code)]

// Direct translation of tools/testing/selftests/bpf/progs/timed_may_goto.c
// (bpf-rs-core idiom), its x86 branch (the `#else dummy_test` is not built).
// Run by prog_tests/timed_may_goto.c's RUN_TESTS: every program runs once
// and its __retval (and dead_may_goto's __xlated) is checked; the retvals
// count how often a function could spin until the may_goto time slice of
// the invocation was used up, so the call structure is the C's: `spin()`
// is #[inline(always)], every `__noinline` function and every callback is
// an out-of-line #[no_mangle] function (internalized by the keep list, so
// the static ones stay LOCAL under their C names, global_spins and
// exception_cb_loops stay GLOBAL).
//
// Written by hand, not by scripts/naked_gen.py: the generator rejects
// returns_pair_after_may_goto's `unsigned __int128` return type. The naked
// functions are the C's asm with the string macros (COUNT_INIT, LDn, SUMn,
// CALL_ALL_LIVE, ...) expanded, operands resolved as clang does (the
// helper id as a literal, globals and subprograms as `sym`), each a
// `// BPF_NAKED:` function (scripts/naked_abi.py), checked against the C
// object by translint's naked-verbatim class. returns_pair_after_may_goto
// returns u128 (R0:R2, as arena_word_pair in progs/hand/verifier_arena.rs):
// its BTF return type is INT 'u128' size 16 where C has INT 'unsigned
// __int128' size 16; the callers consume it in asm only.
//
// `can_loop` is bpf_experimental.h's asm goto over a may_goto insn (opcode
// 0xe5, hand-encoded as in timed_may_goto_user.rs). Callbacks keep the C's
// `int` return: where a helper binding wants a `long` callback the fn
// pointer is transmuted (the kernel calls it; R0 is the zero-extended w0).
// The rb root and its lock are private(A) statics (`__hidden`, BTF static)
// with C's __contains(tree_node, rb) decl tag; bpf_obj_new takes
// tree_node's local type id. `.data` and `.bss` keep the C's layout. Every
// `void *` is C `void *` in BTF.
// BTF_C_VOID: c_void
// C_LAYOUT: .data .bss
// BTF_TYPE_ID: tree_node_id local struct tree_node
// BTF_WEAK_KFUNC: bpf_obj_new
// BTF_WEAK_KFUNC: bpf_rbtree_add
// BTF_WEAK_KFUNC: bpf_rbtree_first
// BTF_WEAK_KFUNC: bpf_rbtree_remove
// BTF_WEAK_KFUNC: bpf_obj_drop
// BTF_WEAK_KFUNC: bpf_throw
// BPF_PROGRAM_ORDER: call_subprog short_loop_after_timeout main_loop_after_timeout call_through call_global callx_subprog loop_inlined loop_not_inlined loop_ends_inlined loop_ends_not_inlined loop_in_loop loop_and_call loop_short_cb rest_of_batch clock_after_65535_calls for_each_array for_each_hash find_vma rbtree_add regs_across_may_goto_main dead_reg dead_reg_time_is_up regs_when_time_is_up loop_calls_subprog_with_may_goto three_levels_of_short_loops loop_calls_subprog_with_65534_iterations subprog_with_may_goto_returns_pair dead_may_goto throw_after_timeout

use bpf_rs_core::helpers::{
    bpf_find_vma, bpf_for_each_map_elem, bpf_get_current_task_btf, bpf_ktime_get_ns, bpf_loop,
    bpf_map_update_elem, bpf_spin_lock, bpf_spin_unlock,
};
use bpf_rs_core::{bpf_map, bpf_object, maps, test_tags};
use btf_macros::btf_tag;
use core::ffi::c_void;
use core::ptr::addr_of_mut;

test_tags! {
    call_subprog:
        __description("timed may_goto: call"),
        __success, __retval(1);
    short_loop_after_timeout:
        __description("timed may_goto: a call after the time is up makes no iteration"),
        __success, __retval(0);
    main_loop_after_timeout:
        __description("timed may_goto: the loop of the main prog stops when the time is up in a subprog"),
        __success, __retval(1);
    call_through:
        __description("timed may_goto: call through a function without a loop"),
        __success, __retval(1);
    call_global:
        __description("timed may_goto: call of a global function"),
        __success, __retval(1);
    callx_subprog:
        __description("timed may_goto: callx"),
        __success, __retval(1);
    loop_inlined:
        __description("timed may_goto: bpf_loop() inlined"),
        __success, __retval(1);
    loop_not_inlined:
        __description("timed may_goto: bpf_loop() not inlined"),
        __success, __retval(1);
    loop_ends_inlined:
        __description("timed may_goto: bpf_loop() inlined ends when the time is up"),
        __success, __retval(10);
    loop_ends_not_inlined:
        __description("timed may_goto: bpf_loop() not_inlined ends when the time is up"),
        __success, __retval(10);
    loop_in_loop:
        __description("timed may_goto: bpf_loop() in bpf_loop() ends when the time is up"),
        __success, __retval(1);
    loop_and_call:
        __description("timed may_goto: bpf_loop() with a callback that is called as well"),
        __success, __retval(45);
    loop_short_cb:
        __description("timed may_goto: bpf_loop() the callback makes 60000 iterations"),
        __success, __retval(1);
    rest_of_batch:
        __description("timed may_goto: a loop that is on the stack ends when the time is up"),
        __success, __retval(1);
    clock_after_65535_calls:
        __description("timed may_goto: 65535 calls that make one iteration read the clock"),
        __success, __retval(1);
    for_each_array:
        __description("timed may_goto: bpf_for_each_map_elem() array"),
        __success, __retval(21);
    for_each_hash:
        __description("timed may_goto: bpf_for_each_map_elem() hash"),
        __success, __retval(21);
    find_vma:
        __description("timed may_goto: bpf_find_vma()"),
        __success, __retval(1);
    rbtree_add:
        __description("timed may_goto: bpf_rbtree_add()"),
        __success, __retval(1);
    regs_across_may_goto_main:
        __description("timed may_goto: registers across may_goto"),
        __success, __retval(70046);
    dead_reg:
        __description("timed may_goto: may_goto takes a register that is dead"),
        __success, __retval(840180);
    dead_reg_time_is_up:
        __description("timed may_goto: may_goto takes a register that is dead, the time is up"),
        __success, __retval(181);
    regs_when_time_is_up:
        __description("timed may_goto: registers across may_goto when the time is up"),
        __success, __retval(46);
    loop_calls_subprog_with_may_goto:
        __description("timed may_goto: 9 insns"),
        __success, __retval(1);
    three_levels_of_short_loops:
        __description("timed may_goto: three levels of loops that end before they read the clock"),
        __success, __retval(1);
    loop_calls_subprog_with_65534_iterations:
        __description("timed may_goto: the subprog makes 65534 iterations"),
        __success, __retval(1);
    subprog_with_may_goto_returns_pair:
        __description("timed may_goto: the subprog returns 16 bytes"),
        __success, __retval(3);
    dead_may_goto:
        __description("timed may_goto: may_goto in dead code"),
        __success, __retval(0),
        __xlated("0: call pc+1"),
        __xlated("1: exit"),
        __xlated("2: r0 = 0"),
        __xlated("3: exit");
    throw_after_timeout:
        __description("timed may_goto: bpf_throw() the exception callback has a loop"),
        __success, __retval(0);
}

const TRIES: i32 = 4;

#[no_mangle]
static mut zero: i32 = 0;

/// bpf_experimental.h's `can_loop`: a may_goto insn (BPF_JMP | BPF_JCOND,
/// opcode 0xe5) that falls through while the loop may go on and jumps to the
/// label when the time is up.
#[inline(always)]
unsafe fn can_loop() -> bool {
    let mut ret = true;
    core::arch::asm!(
        "1:",
        ".byte 0xe5",
        ".byte 0",
        ".long (({0} - 1b - 8) / 8) & 0xffff",
        ".short 0",
        label {
            ret = false;
        },
    );
    ret
}

/* Return 1 if the loop went on until the time was up. */
#[inline(always)]
fn spin() -> i32 {
    let t0 = bpf_ktime_get_ns();

    while unsafe { can_loop() } {}
    (bpf_ktime_get_ns().wrapping_sub(t0) > 100 * 1000 * 1000) as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn spins() -> i32 {
    spin()
}

#[no_mangle]
#[inline(never)]
extern "C" fn counts_to_1000() -> i32 {
    let mut cnt = unsafe { zero };
    let mut i = unsafe { zero };

    while i < 1000 && unsafe { can_loop() } {
        cnt = cnt.wrapping_add(1);
        i += 1;
    }
    cnt
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn call_subprog(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(spins());
        i += 1;
    }
    n
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn short_loop_after_timeout(ctx: *mut c_void) -> i32 {
    spins();
    counts_to_1000()
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn main_loop_after_timeout(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    while unsafe { can_loop() } && n < 2 * TRIES {
        n = n.wrapping_add(spins());
    }
    n
}

#[no_mangle]
#[inline(never)]
extern "C" fn passes(i: i32) -> i32 {
    spins().wrapping_add(i)
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn call_through(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(passes(unsafe { zero }));
        i += 1;
    }
    n
}

#[no_mangle]
#[inline(never)]
extern "C" fn global_spins() -> i32 {
    spin()
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn call_global(ctx: *mut c_void) -> i32 {
    let mut n: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        n = n.wrapping_add(global_spins());
        i += 1;
    }
    n
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_subprog
extern "C" fn callx_subprog() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 0;",
            "1:",
            "r3 = {spins} ll;",
            "callx r3;",
            "r6 += r0;",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r0 = r6;",
            "exit;",
            spins = sym spins,
            options(nostack)
        );
    }
}

type LoopCbC<T> = extern "C" fn(u64, *mut T) -> i32;
type LoopCbHelper<T> = extern "C" fn(u64, *mut T) -> i64;

/// The C's `int` bpf_loop callback as the binding's `long` one: same
/// address, the kernel calls it.
#[inline(always)]
fn loop_callback<T>(f: LoopCbC<T>) -> LoopCbHelper<T> {
    unsafe { core::mem::transmute::<LoopCbC<T>, LoopCbHelper<T>>(f) }
}

/* With a time slice for each call it gives up, so that the test fails and doesn't lock up. */
#[no_mangle]
extern "C" fn loop_cb(i: u64, spun: *mut i32) -> i32 {
    // `*spun += spin()`: clang reads *spun after the call
    let s = spin();
    unsafe {
        *spun = (*spun).wrapping_add(s);
        (*spun > 2 * TRIES) as i32
    }
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_inlined(ctx: *mut c_void) -> i32 {
    let mut spun: i32 = 0;

    bpf_loop(1 << 20, loop_callback(loop_cb), &mut spun, 0);
    spun
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_not_inlined(ctx: *mut c_void) -> i32 {
    let mut spun: i32 = 0;

    bpf_loop(1 << 20, loop_callback(loop_cb), &mut spun, unsafe { zero } as i64 as u64);
    spun
}

#[no_mangle]
extern "C" fn count_cb(i: u64, calls: *mut i32) -> i32 {
    unsafe { *calls = (*calls).wrapping_add(1) };
    0
}

/* The time is up: the helper calls the callback one more time. It returns 1 in its first insns. */
// LOOP_ENDS(inlined, 0)
#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_ends_inlined(ctx: *mut c_void) -> i32 {
    let mut calls: i32 = 0;

    spins();
    let ret = bpf_loop(1000, loop_callback(count_cb), &mut calls, 0);
    (ret as i32).wrapping_mul(10).wrapping_add(calls)
}

// LOOP_ENDS(not_inlined, zero)
#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_ends_not_inlined(ctx: *mut c_void) -> i32 {
    let mut calls: i32 = 0;

    spins();
    let ret = bpf_loop(1000, loop_callback(count_cb), &mut calls, unsafe { zero } as i64 as u64);
    (ret as i32).wrapping_mul(10).wrapping_add(calls)
}

// C's `{ .t0 = ... }` zeroes the 4 tail bytes too: the gap is named and set.
#[repr(C)]
struct nested {
    t0: u64,
    spun: i32,
    _pad: [u8; 4],
}

/* Without an end of bpf_loop(): give up, so that the test fails and doesn't lock up. */
#[no_mangle]
extern "C" fn inner_cb(i: u64, n: *mut nested) -> i32 {
    unsafe {
        if (*n).spun == 0 {
            (*n).spun = spin();
        }
        ((i & 1023) == 0 && bpf_ktime_get_ns().wrapping_sub((*n).t0) > 1000 * 1000 * 1000) as i32
    }
}

#[no_mangle]
extern "C" fn outer_cb(i: u64, n: *mut nested) -> i32 {
    bpf_loop(1 << 23, loop_callback(inner_cb), n, 0);
    (bpf_ktime_get_ns().wrapping_sub(unsafe { (*n).t0 }) > 1000 * 1000 * 1000) as i32
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_in_loop(ctx: *mut c_void) -> i32 {
    let mut n = nested { t0: bpf_ktime_get_ns(), spun: 0, _pad: [0; 4] };

    bpf_loop(1 << 23, loop_callback(outer_cb), &mut n, 0);
    (n.spun != 0 && bpf_ktime_get_ns().wrapping_sub(n.t0) < 500 * 1000 * 1000) as i32
}

#[no_mangle]
#[inline(never)]
extern "C" fn called_cb(i: u64, calls: *mut i32) -> i32 {
    unsafe { *calls = (*calls).wrapping_add(1) };
    0
}

/* BPF code calls the callback too, so its return value has to be its own. bpf_loop() goes on. */
#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_and_call(ctx: *mut c_void) -> i32 {
    let mut calls: i32 = 0;

    spins();
    if called_cb(unsafe { zero } as i64 as u64, &mut calls) != 0 {
        return 100;
    }
    let ret = bpf_loop(TRIES as u32, loop_callback(called_cb), &mut calls, 0);
    (ret as i32).wrapping_mul(10).wrapping_add(calls)
}

#[no_mangle]
extern "C" fn short_cb(i: u64, t0: *mut u64) -> i32 {
    let mut j = unsafe { zero };
    while j < 60000 && unsafe { can_loop() } {
        j += 1;
    }
    ((i & 1023) == 0 && bpf_ktime_get_ns().wrapping_sub(unsafe { *t0 }) > 1000 * 1000 * 1000) as i32
}

/*
 * The main prog has no may_goto. Each call of the callback ends before it reads the clock. The
 * iterations of all calls add up.
 */
#[link_section = "tc"]
#[no_mangle]
extern "C" fn loop_short_cb(ctx: *mut c_void) -> i32 {
    let mut t0 = bpf_ktime_get_ns();

    bpf_loop(1 << 20, loop_callback(short_cb), &mut t0, 0);
    (bpf_ktime_get_ns().wrapping_sub(t0) < 1000 * 1000 * 1000) as i32
}

/* spins() uses up the time. The loop that calls it ends at its next may_goto. */
#[no_mangle]
#[inline(never)]
extern "C" fn loops_around_spins() -> i32 {
    let mut n = unsafe { zero };

    while unsafe { can_loop() } && n < 20000 {
        if n < 2 * TRIES {
            spins();
        }
        n += 1;
    }
    n
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn rest_of_batch(ctx: *mut c_void) -> i32 {
    loops_around_spins()
}

#[no_mangle]
#[inline(never)]
extern "C" fn one_iteration() -> i32 {
    let mut n = unsafe { zero };
    let mut i = unsafe { zero };

    while i < 1 && unsafe { can_loop() } {
        n = n.wrapping_add(1);
        i += 1;
    }
    n
}

// C `long`: isize is `long` in BTF (i64 is `long long`).
#[no_mangle]
static mut calls_ok: isize = 0;

#[no_mangle]
extern "C" fn call_one(i: u64, t0: *mut u64) -> i32 {
    if one_iteration() == 0 {
        return 1;
    }
    unsafe {
        calls_ok = calls_ok.wrapping_add(1);
        /* With a time slice for each call: give up. */
        ((i & 1023) == 0 && bpf_ktime_get_ns().wrapping_sub(*t0) > 1000 * 1000 * 1000) as i32
    }
}

#[no_mangle]
extern "C" fn call_many(i: u64, t0: *mut u64) -> i32 {
    let before = unsafe { calls_ok };

    bpf_loop(1 << 23, loop_callback(call_one), t0, 0);
    (unsafe { calls_ok }.wrapping_sub(before) != 1 << 23) as i32
}

/*
 * The iterations of all calls count: the prog reads the clock in each 65535th call. The call that
 * finds out that the time is up makes its iteration.
 */
#[link_section = "tc"]
#[no_mangle]
extern "C" fn clock_after_65535_calls(ctx: *mut c_void) -> i32 {
    let mut t0 = bpf_ktime_get_ns();

    unsafe { calls_ok = 0 };
    bpf_loop(1000, loop_callback(call_many), &mut t0, 0);
    let c = unsafe { calls_ok };
    (c > 0 && c % 65535 == 0) as i32
}

// MAP(array, BPF_MAP_TYPE_ARRAY, 0); MAP(hash, BPF_MAP_TYPE_HASH, 0);
bpf_map! {
    array {
        r#type: *const [i32; maps::ARRAY],
        max_entries: *const [i32; TRIES as usize],
        map_flags: *const [i32; 0],
        key: *const i32,
        value: *const i32,
    }
}

bpf_map! {
    hash {
        r#type: *const [i32; maps::HASH],
        max_entries: *const [i32; TRIES as usize],
        map_flags: *const [i32; 0],
        key: *const i32,
        value: *const i32,
    }
}

type ElemCbC = extern "C" fn(*mut c_void, *mut i32, *mut i32, *mut i32) -> i32;

/// The C's `int elem_cb(void *map, ...)` as the binding's callback type for
/// map `M` (see loop_callback).
#[inline(always)]
fn elem_callback<M>(f: ElemCbC) -> extern "C" fn(*mut M, *mut i32, *mut i32, *mut i32) -> i64 {
    unsafe { core::mem::transmute(f) }
}

/* The first call uses up the time. The second call ends the loop of the helper. */
#[no_mangle]
extern "C" fn elem_cb(map: *mut c_void, key: *mut i32, val: *mut i32, spun: *mut i32) -> i32 {
    let s = spin();
    unsafe { *spun = (*spun).wrapping_add(s) };
    0
}

// FOR_EACH(array)
#[link_section = "tc"]
#[no_mangle]
extern "C" fn for_each_array(ctx: *mut c_void) -> i32 {
    let mut spun: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        let key: i32 = i;
        bpf_map_update_elem(&array, &key, &key, 0);
        i += 1;
    }
    let ret = bpf_for_each_map_elem(&array, elem_callback(elem_cb), &mut spun, 0);
    (ret as i32).wrapping_mul(10).wrapping_add(spun)
}

// FOR_EACH(hash)
#[link_section = "tc"]
#[no_mangle]
extern "C" fn for_each_hash(ctx: *mut c_void) -> i32 {
    let mut spun: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        let key: i32 = i;
        bpf_map_update_elem(&hash, &key, &key, 0);
        i += 1;
    }
    let ret = bpf_for_each_map_elem(&hash, elem_callback(elem_cb), &mut spun, 0);
    (ret as i32).wrapping_mul(10).wrapping_add(spun)
}

// The CO-RE views live in a module: #[btf]'s accessors bind a local named
// `root`, which may not shadow the private(A) static `root` below.
mod vmlinux {
    use btf_macros::btf;

    #[btf]
    pub struct mm_struct {
        pub arg_start: u64,
    }

    #[btf]
    pub struct task_struct {
        pub mm: *mut mm_struct,
    }

    #[btf]
    pub struct vm_area_struct {
        pub vm_start: u64,
    }
}
use vmlinux::{mm_struct, task_struct, vm_area_struct};

// C `long` return; the binding's callback type is i64.
#[no_mangle]
extern "C" fn vma_cb(task: *mut task_struct, vma: *mut vm_area_struct, spun: *mut i32) -> i64 {
    let s = spin();
    unsafe { *spun = (*spun).wrapping_add(s) };
    0
}

#[link_section = "raw_tp"]
#[no_mangle]
extern "C" fn find_vma(ctx: *mut c_void) -> i32 {
    let task: *mut task_struct = bpf_get_current_task_btf();
    let mm: *mut mm_struct = *unsafe { &*task }.mm().get().unwrap();
    let addr: u64 = *unsafe { &*mm }.arg_start().get().unwrap();
    let mut spun: i32 = 0;

    let mut i = 0;
    while i < TRIES {
        if bpf_find_vma(task, addr, vma_cb, &mut spun, 0) != 0 {
            return 100;
        }
        i += 1;
    }
    spun
}

#[repr(C)]
struct bpf_spin_lock {
    val: u32,
}

#[repr(C, align(8))]
struct bpf_rb_root {
    __opaque: [u64; 2],
}

#[repr(C, align(8))]
struct bpf_rb_node {
    __opaque: [u64; 4],
}

#[repr(C)]
struct tree_node {
    rb: bpf_rb_node,
    key: i32,
}

// private(A): C `__hidden` statics in SEC(".data.A"), laid out as the C
// object has them (lock at 0, root at 8).
#[link_section = ".data.A"]
static mut lock: bpf_spin_lock = bpf_spin_lock { val: 0 };

#[btf_tag(decl_tag = "contains:tree_node:rb")]
#[link_section = ".data.A"]
static mut root: bpf_rb_root = bpf_rb_root { __opaque: [0; 2] };

#[no_mangle]
static mut less_spun: i32 = 0;
#[no_mangle]
static mut less_calls: i32 = 0;

extern "C" {
    fn tree_node_id() -> u64;
    fn bpf_obj_new(local_type_id: u64) -> *mut c_void;
    fn bpf_obj_drop(obj: *mut c_void);
    fn bpf_rbtree_add(
        root: *mut bpf_rb_root,
        node: *mut bpf_rb_node,
        less: extern "C" fn(*mut bpf_rb_node, *const bpf_rb_node) -> bool,
    ) -> i32;
    fn bpf_rbtree_first(root: *mut bpf_rb_root) -> *mut bpf_rb_node;
    fn bpf_rbtree_remove(root: *mut bpf_rb_root, node: *mut bpf_rb_node) -> *mut bpf_rb_node;
}

// container_of(ptr, struct tree_node, rb): rb is at offset 0
#[inline(always)]
fn entry(n: *const bpf_rb_node) -> *mut tree_node {
    n as *mut tree_node
}

#[no_mangle]
extern "C" fn less(a: *mut bpf_rb_node, b: *const bpf_rb_node) -> bool {
    let mut n: isize = unsafe { zero } as isize;

    /* no helpers under the lock */
    while unsafe { can_loop() } {
        n = n.wrapping_add(1);
    }
    unsafe {
        less_calls = less_calls.wrapping_add(1);
        less_spun = less_spun.wrapping_add((n > 1000 * 1000) as i32);
        (*entry(a)).key < (*entry(b)).key
    }
}

#[link_section = "tc"]
#[no_mangle]
extern "C" fn rbtree_add(ctx: *mut c_void) -> i32 {
    unsafe {
        less_calls = 0;
        less_spun = 0;
        let mut i = 0;
        while i < TRIES {
            let n = bpf_obj_new(tree_node_id()) as *mut tree_node;
            if n.is_null() {
                return 100;
            }
            (*n).key = TRIES - i;
            bpf_spin_lock(addr_of_mut!(lock));
            bpf_rbtree_add(addr_of_mut!(root), addr_of_mut!((*n).rb), less);
            bpf_spin_unlock(addr_of_mut!(lock));
            i += 1;
        }
        let mut i = 0;
        while i < TRIES {
            bpf_spin_lock(addr_of_mut!(lock));
            let mut rb = bpf_rbtree_first(addr_of_mut!(root));
            if !rb.is_null() {
                rb = bpf_rbtree_remove(addr_of_mut!(root), rb);
            }
            bpf_spin_unlock(addr_of_mut!(lock));
            if rb.is_null() {
                return 101;
            }
            bpf_obj_drop(entry(rb) as *mut c_void);
            i += 1;
        }
        if less_calls < TRIES - 1 {
            return 102;
        }
        less_spun
    }
}

/*
 * All registers are live at the may_goto, so it saves one of them in the stack. They are the same
 * after 70000 iterations: the loop reads the clock.
 */
#[no_mangle]
#[inline(never)]
// BPF_NAKED: regs_across_may_goto
extern "C" fn regs_across_may_goto() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = 10;",
            "r6 = 6;",
            "r7 = 7;",
            "r8 = 8;",
            "r9 = 0;",
            "1:",
            "may_goto 2f;",
            "r9 += 1;",
            "if r9 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r0 += r7;",
            "r0 += r8;",
            "r0 += r9;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: regs_across_may_goto_main
extern "C" fn regs_across_may_goto_main() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {regs_across_may_goto};",
            "exit;",
            regs_across_may_goto = sym regs_across_may_goto,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r0
extern "C" fn live_r0_r0() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r1 = {zero64} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "*(u64 *)(r10 - 8) = r1;",
            "r0 = {vals} ll;",
            "r0 = *(u64 *)(r0 + 0);",
            "1:",
            "may_goto 2f;",
            "r1 = *(u64 *)(r10 - 8);",
            "r1 += 1;",
            "*(u64 *)(r10 - 8) = r1;",
            "if r1 < 70000 goto 1b;",
            "2:",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r1
extern "C" fn live_r0_r1() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r2 = {zero64} ll;",
            "r2 = *(u64 *)(r2 + 0);",
            "*(u64 *)(r10 - 8) = r2;",
            "r1 = {vals} ll;",
            "r0 = *(u64 *)(r1 + 0);",
            "r1 = *(u64 *)(r1 + 8);",
            "1:",
            "may_goto 2f;",
            "r2 = *(u64 *)(r10 - 8);",
            "r2 += 1;",
            "*(u64 *)(r10 - 8) = r2;",
            "if r2 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r2
extern "C" fn live_r0_r2() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = {zero64} ll;",
            "r3 = *(u64 *)(r3 + 0);",
            "*(u64 *)(r10 - 8) = r3;",
            "r2 = {vals} ll;",
            "r0 = *(u64 *)(r2 + 0);",
            "r1 = *(u64 *)(r2 + 8);",
            "r2 = *(u64 *)(r2 + 16);",
            "1:",
            "may_goto 2f;",
            "r3 = *(u64 *)(r10 - 8);",
            "r3 += 1;",
            "*(u64 *)(r10 - 8) = r3;",
            "if r3 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r3
extern "C" fn live_r0_r3() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r4 = {zero64} ll;",
            "r4 = *(u64 *)(r4 + 0);",
            "*(u64 *)(r10 - 8) = r4;",
            "r3 = {vals} ll;",
            "r0 = *(u64 *)(r3 + 0);",
            "r1 = *(u64 *)(r3 + 8);",
            "r2 = *(u64 *)(r3 + 16);",
            "r3 = *(u64 *)(r3 + 24);",
            "1:",
            "may_goto 2f;",
            "r4 = *(u64 *)(r10 - 8);",
            "r4 += 1;",
            "*(u64 *)(r10 - 8) = r4;",
            "if r4 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r4
extern "C" fn live_r0_r4() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r5 = {zero64} ll;",
            "r5 = *(u64 *)(r5 + 0);",
            "*(u64 *)(r10 - 8) = r5;",
            "r4 = {vals} ll;",
            "r0 = *(u64 *)(r4 + 0);",
            "r1 = *(u64 *)(r4 + 8);",
            "r2 = *(u64 *)(r4 + 16);",
            "r3 = *(u64 *)(r4 + 24);",
            "r4 = *(u64 *)(r4 + 32);",
            "1:",
            "may_goto 2f;",
            "r5 = *(u64 *)(r10 - 8);",
            "r5 += 1;",
            "*(u64 *)(r10 - 8) = r5;",
            "if r5 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r5
extern "C" fn live_r0_r5() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = {zero64} ll;",
            "r6 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 8) = r6;",
            "r5 = {vals} ll;",
            "r0 = *(u64 *)(r5 + 0);",
            "r1 = *(u64 *)(r5 + 8);",
            "r2 = *(u64 *)(r5 + 16);",
            "r3 = *(u64 *)(r5 + 24);",
            "r4 = *(u64 *)(r5 + 32);",
            "r5 = *(u64 *)(r5 + 40);",
            "1:",
            "may_goto 2f;",
            "r6 = *(u64 *)(r10 - 8);",
            "r6 += 1;",
            "*(u64 *)(r10 - 8) = r6;",
            "if r6 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r6
extern "C" fn live_r0_r6() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r7 = {zero64} ll;",
            "r7 = *(u64 *)(r7 + 0);",
            "*(u64 *)(r10 - 8) = r7;",
            "r6 = {vals} ll;",
            "r0 = *(u64 *)(r6 + 0);",
            "r1 = *(u64 *)(r6 + 8);",
            "r2 = *(u64 *)(r6 + 16);",
            "r3 = *(u64 *)(r6 + 24);",
            "r4 = *(u64 *)(r6 + 32);",
            "r5 = *(u64 *)(r6 + 40);",
            "r6 = *(u64 *)(r6 + 48);",
            "1:",
            "may_goto 2f;",
            "r7 = *(u64 *)(r10 - 8);",
            "r7 += 1;",
            "*(u64 *)(r10 - 8) = r7;",
            "if r7 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r7
extern "C" fn live_r0_r7() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero64} ll;",
            "r8 = *(u64 *)(r8 + 0);",
            "*(u64 *)(r10 - 8) = r8;",
            "r7 = {vals} ll;",
            "r0 = *(u64 *)(r7 + 0);",
            "r1 = *(u64 *)(r7 + 8);",
            "r2 = *(u64 *)(r7 + 16);",
            "r3 = *(u64 *)(r7 + 24);",
            "r4 = *(u64 *)(r7 + 32);",
            "r5 = *(u64 *)(r7 + 40);",
            "r6 = *(u64 *)(r7 + 48);",
            "r7 = *(u64 *)(r7 + 56);",
            "1:",
            "may_goto 2f;",
            "r8 = *(u64 *)(r10 - 8);",
            "r8 += 1;",
            "*(u64 *)(r10 - 8) = r8;",
            "if r8 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r0 += r7;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_r0_r8
extern "C" fn live_r0_r8() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r9 = {zero64} ll;",
            "r9 = *(u64 *)(r9 + 0);",
            "*(u64 *)(r10 - 8) = r9;",
            "r8 = {vals} ll;",
            "r0 = *(u64 *)(r8 + 0);",
            "r1 = *(u64 *)(r8 + 8);",
            "r2 = *(u64 *)(r8 + 16);",
            "r3 = *(u64 *)(r8 + 24);",
            "r4 = *(u64 *)(r8 + 32);",
            "r5 = *(u64 *)(r8 + 40);",
            "r6 = *(u64 *)(r8 + 48);",
            "r7 = *(u64 *)(r8 + 56);",
            "r8 = *(u64 *)(r8 + 64);",
            "1:",
            "may_goto 2f;",
            "r9 = *(u64 *)(r10 - 8);",
            "r9 += 1;",
            "*(u64 *)(r10 - 8) = r9;",
            "if r9 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r0 += r7;",
            "r0 += r8;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_back_edge
extern "C" fn live_back_edge() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = {zero64} ll;",
            "r3 = *(u64 *)(r3 + 0);",
            "*(u64 *)(r10 - 8) = r3;",
            "r2 = {vals} ll;",
            "r0 = *(u64 *)(r2 + 0);",
            "r1 = *(u64 *)(r2 + 8);",
            "r2 = *(u64 *)(r2 + 16);",
            "1:",
            "*(u64 *)(r10 - 16) = r2;",
            "may_goto 2f;",
            "r3 = *(u64 *)(r10 - 8);",
            "r3 += 1;",
            "*(u64 *)(r10 - 8) = r3;",
            "if r3 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r2 = *(u64 *)(r10 - 16);",
            "r0 += r2;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_target
extern "C" fn live_target() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = {zero64} ll;",
            "r3 = *(u64 *)(r3 + 0);",
            "*(u64 *)(r10 - 8) = r3;",
            "r2 = {vals} ll;",
            "r0 = *(u64 *)(r2 + 0);",
            "r1 = *(u64 *)(r2 + 8);",
            "r2 = *(u64 *)(r2 + 16);",
            "1:",
            "may_goto 2f;",
            "r3 = *(u64 *)(r10 - 8);",
            "r3 += 1;",
            "*(u64 *)(r10 - 8) = r3;",
            "if r3 < 70000 goto 1b;",
            "goto 3f;",
            "2:",
            "r0 += r2;",
            "3:",
            "r0 += r1;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_fall_through
extern "C" fn live_fall_through() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = {zero64} ll;",
            "r3 = *(u64 *)(r3 + 0);",
            "*(u64 *)(r10 - 8) = r3;",
            "r1 = {vals} ll;",
            "r0 = *(u64 *)(r1 + 0);",
            "r1 = *(u64 *)(r1 + 8);",
            "*(u64 *)(r10 - 16) = r0;",
            "1:",
            "r2 = {vals} ll;",
            "r2 = *(u64 *)(r2 + 16);",
            "may_goto 2f;",
            "*(u64 *)(r10 - 16) = r2;",
            "r3 = *(u64 *)(r10 - 8);",
            "r3 += 1;",
            "*(u64 *)(r10 - 8) = r3;",
            "if r3 < 70000 goto 1b;",
            "2:",
            "r0 += r1;",
            "r2 = *(u64 *)(r10 - 16);",
            "r0 += r2;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            "exit;",
            vals = sym vals,
            zero64 = sym zero64,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_reg
extern "C" fn dead_reg() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "call {live_r0_r0};",
            "r6 += r0;",
            "call {live_r0_r1};",
            "r6 += r0;",
            "call {live_r0_r2};",
            "r6 += r0;",
            "call {live_r0_r3};",
            "r6 += r0;",
            "call {live_r0_r4};",
            "r6 += r0;",
            "call {live_r0_r5};",
            "r6 += r0;",
            "call {live_r0_r6};",
            "r6 += r0;",
            "call {live_r0_r7};",
            "r6 += r0;",
            "call {live_r0_r8};",
            "r6 += r0;",
            "call {live_back_edge};",
            "r6 += r0;",
            "call {live_target};",
            "r6 += r0;",
            "call {live_fall_through};",
            "r6 += r0;",
            "r0 = r6;",
            "exit;",
            live_r0_r0 = sym live_r0_r0,
            live_r0_r1 = sym live_r0_r1,
            live_r0_r2 = sym live_r0_r2,
            live_r0_r3 = sym live_r0_r3,
            live_r0_r4 = sym live_r0_r4,
            live_r0_r5 = sym live_r0_r5,
            live_r0_r6 = sym live_r0_r6,
            live_r0_r7 = sym live_r0_r7,
            live_r0_r8 = sym live_r0_r8,
            live_back_edge = sym live_back_edge,
            live_target = sym live_target,
            live_fall_through = sym live_fall_through,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_reg_time_is_up
extern "C" fn dead_reg_time_is_up() {
    unsafe {
        core::arch::asm!(
            "call {spins_on_may_goto};",
            "r6 = 0;",
            "call {live_r0_r0};",
            "r6 += r0;",
            "call {live_r0_r1};",
            "r6 += r0;",
            "call {live_r0_r2};",
            "r6 += r0;",
            "call {live_r0_r3};",
            "r6 += r0;",
            "call {live_r0_r4};",
            "r6 += r0;",
            "call {live_r0_r5};",
            "r6 += r0;",
            "call {live_r0_r6};",
            "r6 += r0;",
            "call {live_r0_r7};",
            "r6 += r0;",
            "call {live_r0_r8};",
            "r6 += r0;",
            "call {live_back_edge};",
            "r6 += r0;",
            "call {live_target};",
            "r6 += r0;",
            "call {live_fall_through};",
            "r6 += r0;",
            "r0 = r6;",
            "exit;",
            spins_on_may_goto = sym spins_on_may_goto,
            live_r0_r0 = sym live_r0_r0,
            live_r0_r1 = sym live_r0_r1,
            live_r0_r2 = sym live_r0_r2,
            live_r0_r3 = sym live_r0_r3,
            live_r0_r4 = sym live_r0_r4,
            live_r0_r5 = sym live_r0_r5,
            live_r0_r6 = sym live_r0_r6,
            live_r0_r7 = sym live_r0_r7,
            live_r0_r8 = sym live_r0_r8,
            live_back_edge = sym live_back_edge,
            live_target = sym live_target,
            live_fall_through = sym live_fall_through,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_on_may_goto
extern "C" fn spins_on_may_goto() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "1:",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: regs_when_time_is_up
extern "C" fn regs_when_time_is_up() {
    unsafe {
        core::arch::asm!(
            "call {spins_on_may_goto};",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {regs_across_may_goto};",
            "exit;",
            spins_on_may_goto = sym spins_on_may_goto,
            regs_across_may_goto = sym regs_across_may_goto,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_calls_subprog_with_may_goto
extern "C" fn loop_calls_subprog_with_may_goto() {
    unsafe {
        core::arch::asm!(
            "1:",
            "call {spins_on_may_goto};",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "r0 = 1;",
            "exit;",
            spins_on_may_goto = sym spins_on_may_goto,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_60000
extern "C" fn loops_60000() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = 60000;",
            "1:",
            "may_goto 2f;",
            "r1 += -1;",
            "if r1 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_60000_times
extern "C" fn calls_60000_times() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r6 = 60000;",
            "1:",
            "call {loops_60000};",
            "may_goto 2f;",
            "r6 += -1;",
            "if r6 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            loops_60000 = sym loops_60000,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_levels_of_short_loops
extern "C" fn three_levels_of_short_loops() {
    unsafe {
        core::arch::asm!(
            "1:",
            "call {calls_60000_times};",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "r0 = 1;",
            "exit;",
            calls_60000_times = sym calls_60000_times,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_65534
extern "C" fn loops_65534() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = 65534;",
            "1:",
            "may_goto 2f;",
            "r1 += -1;",
            "if r1 != 0 goto 1b;",
            "2:",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_calls_subprog_with_65534_iterations
extern "C" fn loop_calls_subprog_with_65534_iterations() {
    unsafe {
        core::arch::asm!(
            "call 5;",
            "r6 = r0;",
            "1:",
            "call {loops_65534};",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "call 5;",
            "r0 -= r6;",
            "r1 = r0;",
            "r0 = 1;",
            "if r1 < 1000000000 goto +1;",
            "r0 = 0;",
            "exit;",
            loops_65534 = sym loops_65534,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
#[allow(improper_ctypes_definitions)]
// BPF_NAKED: returns_pair_after_may_goto
extern "C" fn returns_pair_after_may_goto() -> u128 {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r2 = 2;",
            "1:",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "exit;",
            options(noreturn)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_with_may_goto_returns_pair
extern "C" fn subprog_with_may_goto_returns_pair() {
    unsafe {
        core::arch::asm!(
            "call {returns_pair_after_may_goto};",
            "r0 += r2;",
            "exit;",
            returns_pair_after_may_goto = sym returns_pair_after_may_goto,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_goto_is_dead_code
extern "C" fn may_goto_is_dead_code() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r0 == 0 goto 2f;",
            "1:",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_may_goto
extern "C" fn dead_may_goto() {
    unsafe {
        core::arch::asm!(
            "call {may_goto_is_dead_code};",
            "exit;",
            may_goto_is_dead_code = sym may_goto_is_dead_code,
            options(nostack)
        );
    }
}

/*
 * may_goto uses a register that is dead. In live_r0_rN() R0 - RN are live at the may_goto and the
 * next one is not. The values come from memory, so the verifier doesn't know them. Return their sum
 * and the number of iterations. (The naked functions above and below read them.)
 */
#[no_mangle]
static mut vals: [u64; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
#[no_mangle]
static mut zero64: u64 = 0;

extern "C" {
    fn bpf_throw(cookie: u64);
}

// The C's `spin(); bpf_throw(0); return 0;`: spin()'s result is unused, as
// in the C (clang keeps the two clock reads and the loop).
#[no_mangle]
#[inline(never)]
extern "C" fn throws_after_spin() -> i32 {
    spin();
    unsafe { bpf_throw(0) };
    0
}

#[no_mangle]
#[inline(never)]
extern "C" fn exception_cb_loops(cookie: u64) -> i32 {
    counts_to_1000()
}

/* The exception callback belongs to the invocation that throws. */
#[btf_tag(decl_tag = "exception_callback:exception_cb_loops")]
#[link_section = "tc"]
#[no_mangle]
extern "C" fn throw_after_timeout(ctx: *mut c_void) -> i32 {
    throws_after_spin()
}

bpf_object!("GPL");
