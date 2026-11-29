// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_budget.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_budget.rs
// (include!d below): calls_loop, loop_cb, recursion_through_callback, sleeps_at_the_bottom, calls_what_sleeps, recursion_sleeps, recursion_sleeps_in_rcu_callback, loop_around_bpf_for.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_budget` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: loop_in_main loop_in_main_dead_exit loop_in_main_rcu loop_in_main_retval exit_of_loop_checks_null_rcu spins spins_caught loop_in_subprog loop_in_subprog_caught spins_caught3 pad_forgets spins_locked loop_in_subprog_locked sum_to recursion recursion_too_deep goes_down recursion_ends_in_the_middle has_large_frame recursion_with_large_frames sum_to_caught recursion_caught recursion_too_deep_caught calls_itself_twice recursion_tree recursion_tree_forever loop_calls_recursion_tree calls_itself_in_a_loop recursion_in_a_loop calls_loop loop_cb recursion_through_callback arms_itself callback_arms_itself sleeps_at_the_bottom calls_what_sleeps recursion_sleeps recursion_sleeps_in_rcu_callback may_goto_stays_in_loop jump_to_itself loop_with_two_entries loop_after_iter_is_drained loop_around_bpf_for insn_of_dropped_round guard_at_head_of_nested_loop nest_of_17_loops spins_and_makes guard_at_head_keeps_reg spins_and_makes_unset guard_at_head_unset_reg guard_at_head_unset_reg_caller spins_and_makes_slot guard_at_head_dead_slot spins_with_half_of_reg guard_at_head_half_of_reg spins_then_counts_to_anything guard_at_head_bound_of_next_loop spins_then_counts_on_stack guard_at_head_stack_pointer counted_or_not guard_in_counted_loop walked_or_not guard_in_walked_loop counts two_callers two_callers_counted_first counts_anything two_callers_two_passes looks unwinds_then_cannot loop_without_exit guard_keeps_r0 guard_all_regs_live spins_all_regs_live guard_all_regs_live_spins trips_of_period_two trip_dropped_in_the_middle zero_at_the_bottom trip_dropped_at_a_call may_goto_stays_in_the_loop ten_trips_that_differ __kfunc_btf_root

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    loop_in_main:
        __description("budget: a loop in the main prog ends it"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    loop_in_main_dead_exit:
        __description("budget: a loop in the main prog ends it, the last exit is dead code"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    loop_in_main_rcu:
        __description("budget: a loop in the main prog that holds something is left"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    loop_in_main_retval:
        __description("budget: a loop in the main prog that cannot return 0 is left"),
        __arch_x86_64,
        __arch_arm64,
        __success;
    exit_of_loop_checks_null_rcu:
        __description("budget: something is held and the code behind the loop counts on its exit"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("R0 invalid mem access 'map_value_or_null'");
    loop_in_subprog:
        __description("budget: a loop in a subprog is left when there is no unwind_goto"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("7");
    loop_in_subprog_caught:
        __description("budget: a loop in a subprog unwinds when there is unwind_goto"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("42");
    pad_forgets:
        __description("budget: the pad forgets what the caller holds"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("cannot be used inside bpf_rcu_read_lock-ed region");
    loop_in_subprog_locked:
        __description("budget: a loop in a subprog that holds something is left"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("7");
    recursion:
        __description("budget: recursion"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("55");
    recursion_too_deep:
        __description("budget: recursion that is too deep returns 0 when there is no unwind_goto"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    recursion_ends_in_the_middle:
        __description("budget: recursion ends in the middle of the kernel stack"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    recursion_with_large_frames:
        __description("budget: one frame of a recursive subprog counts in the depth of the stack"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("combined stack size of 2 calls is 2560. Too large");
    recursion_caught:
        __description("budget: recursion with unwind_goto"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("55");
    recursion_too_deep_caught:
        __description("budget: recursion that is too deep unwinds"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("42");
    recursion_tree:
        __description("budget: recursion that is not deep, 2^10 calls"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1024");
    recursion_tree_forever:
        __description("budget: recursion that is not deep, 2^60 calls"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    loop_calls_recursion_tree:
        __description("budget: a loop that calls a subprog that calls itself 2^60 times"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    recursion_in_a_loop:
        __description("budget: a subprog that calls itself in a loop that never ends"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    recursion_through_callback:
        __description("budget: recursion through a helper that calls a callback"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    callback_arms_itself:
        __description("budget: a callback that arms itself again is not a recursion"),
        __success,
        __xlated("..."),
        __xlated("exit"),
        __xlated("r1 = r3");
    recursion_sleeps:
        __description("budget: recursion in a sleepable prog can sleep"),
        __arch_x86_64,
        __arch_arm64,
        __success;
    recursion_sleeps_in_rcu_callback:
        __description("budget: recursion in a callback that runs under rcu_read_lock() cannot sleep"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("sleepable helper bpf_copy_from_user#148 in callback running under rcu_read_lock");
    may_goto_stays_in_loop:
        __description("budget: may_goto that doesn't leave the loop"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    jump_to_itself:
        __description("budget: a conditional jump to itself"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    loop_with_two_entries:
        __description("budget: a loop with two entries"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    loop_after_iter_is_drained:
        __description("budget: a loop that goes on when its iterator is drained"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("1");
    loop_around_bpf_for:
        __description("budget: the iterator of bpf_for() doesn't stop the loop around it"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    insn_of_dropped_round:
        __description("budget: an insn that is reached only before all is done again is dead code"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __xlated("..."),
        __xlated("if r6 < 0x3 goto pc-{{[0-9]+}}"),
        __xlated("r0 = 0"),
        __xlated("exit");
    guard_at_head_of_nested_loop:
        __description("budget: may_goto at the head of a loop leaves the loops around it too"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    nest_of_17_loops:
        __description("budget: a nest of 17 loops"),
        __failure,
        __msg("Too many nested loops at");
    guard_at_head_keeps_reg:
        __description("budget: may_goto at the head of a loop keeps a register that the loop sets"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("7");
    guard_at_head_unset_reg:
        __description("budget: may_goto at the head of a loop, a register that only the loop sets"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    guard_at_head_unset_reg_caller:
        __description("budget: may_goto at the head of a loop, the caller counts on what the loop sets"),
        __failure,
        __msg("R9 !read_ok");
    guard_at_head_dead_slot:
        __description("budget: may_goto at the header of a loop, a stack slot that the body writes"),
        __failure,
        __msg("invalid access to map value");
    guard_at_head_half_of_reg:
        __description("budget: may_goto at the head of a loop, one half of a register is live there"),
        __arch_x86_64,
        __arch_arm64,
        __flag("BPF_F_TEST_RND_HI32"),
        __success,
        __retval("0");
    guard_at_head_bound_of_next_loop:
        __description("budget: may_goto at the head of a loop, another bound for the next loop"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=5");
    guard_at_head_stack_pointer:
        __description("budget: may_goto at the head of a loop, another pointer to the stack"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("math between map_value pointer and register with unbounded min value");
    guard_in_counted_loop:
        __description("budget: may_goto that another state needs, the loop is counted"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=16 off=16 size=8");
    guard_in_walked_loop:
        __description("budget: may_goto that another state needs, constants decide the exit of the loop"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=16 off=16 size=8");
    two_callers:
        __description("budget: a subprog is called without a count, then with a count"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=16 off=16 size=8");
    two_callers_counted_first:
        __description("budget: a subprog is called with a count, then without a count"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=16 off=16 size=8");
    two_callers_two_passes:
        __description("budget: a subprog is called with a count, then without a count by a global subprog"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to map value, value_size=16 off=16 size=8");
    unwinds_then_cannot:
        __description("budget: a subprog finds out late that something is held"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("R0 invalid mem access 'map_value_or_null'");
    loop_without_exit:
        __description("budget: a loop without an exit"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("never exits");
    guard_keeps_r0:
        __description("budget: may_goto in front of a jump keeps R0"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("7");
    guard_all_regs_live:
        __description("budget: may_goto where all registers are live"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("36"),
        __xlated("..."),
        __xlated("*(u64 *)(r10 -8) = r0"),
        __xlated("r0 = 0x{{.*}}"),
        __xlated("r0 = &(void __percpu *)(r0)"),
        __xlated("r13 = *(u64 *)(r0 +0)"),
        __xlated("..."),
        __xlated("*(u64 *)(r0 +0) = r13"),
        __xlated("r0 = *(u64 *)(r10 -8)"),
        __xlated("if r1 != 0x0 goto pc-{{[0-9]+}}");
    guard_all_regs_live_spins:
        __description("budget: may_goto where all registers are live, out of budget"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("38");
    trips_of_period_two:
        __description("budget: every second trip leaves everything as it was"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("processed {{[0-9][0-9]}} insns");
    trip_dropped_in_the_middle:
        __description("budget: a trip is dropped in the middle of the loop"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("processed {{[0-9][0-9]}} insns");
    trip_dropped_at_a_call:
        __description("budget: a trip is dropped at a call that waits"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("processed {{[0-9][0-9]}} insns");
    may_goto_stays_in_the_loop:
        __description("budget: may_goto that stays in the loop doesn't stop it"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __retval("0");
    ten_trips_that_differ:
        __description("budget: ten trips that differ"),
        __success,
        __retval("10"),
        __log_level("2"),
        __msg("processed {{[0-9][0-9]}} insns"),
        __xlated("r8 += 1"),
        __xlated("r7 <<= 1"),
        __xlated("..."),
        __xlated("if r13 == 0x0 goto"),
        __xlated("..."),
        __xlated("if r7 != 0x400 goto pc-{{[0-9]+}}");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_timer {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct timer {
    t: bpf_timer,
}

bpf_map! {
    empty {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const i64,
    }
}

bpf_map! {
    timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const timer,
    }
}

bpf_map! {
    hash {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const i64,
    }
}

bpf_map! {
    pairs {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 2],
        key: *const i32,
        value: *const [i64; 2],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut zero: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lowest_r10: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut trips: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut sum: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut one: u64 = 1;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut many: u64 = 4294967296;

#[link_section = ".data.five_bytes"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut five_bytes: [i8; 5] = [0; 5];

#[no_mangle]
#[allow(non_upper_case_globals)]
static four: u64 = 4;

extern "C" {
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_main
extern "C" fn loop_in_main() {
    unsafe {
        core::arch::asm!(
            "r6 = {zero} ll;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            zero = sym zero,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_main_dead_exit
extern "C" fn loop_in_main_dead_exit() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "if r6 != 0 goto 2f;",
            "r6 = {zero} ll;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            "2:",
            "r0 = 2;",
            "exit;",
            zero = sym zero,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_main_rcu
extern "C" fn loop_in_main_rcu() {
    unsafe {
        core::arch::asm!(
            "r6 = {zero} ll;",
            "call {bpf_rcu_read_lock};",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 1;",
            "exit;",
            zero = sym zero,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            options(nostack)
        );
    }
}

#[link_section = "cgroup/recvmsg4"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_main_retval
extern "C" fn loop_in_main_retval() {
    unsafe {
        core::arch::asm!(
            "r6 = {zero} ll;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            zero = sym zero,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: exit_of_loop_checks_null_rcu
extern "C" fn exit_of_loop_checks_null_rcu() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "call {bpf_rcu_read_lock};",
            "1:",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {empty} ll;",
            "call 1;",
            "if r0 == 0 goto 1b;",
            "r6 = *(u64 *)(r0 + 0);",
            "call {bpf_rcu_read_unlock};",
            "r0 = r6;",
            "exit;",
            empty = sym empty,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins
extern "C" fn spins() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = {one} ll;",
            "1:",
            "r1 = *(u64 *)(r2 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 7;",
            "exit;",
            one = sym one,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_caught
extern "C" fn spins_caught() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = {one} ll;",
            "1:",
            "r1 = *(u64 *)(r2 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 7;",
            "exit;",
            one = sym one,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_subprog
extern "C" fn loop_in_subprog() {
    unsafe {
        core::arch::asm!(
            "call {spins};",
            "exit;",
            spins = sym spins,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_subprog_caught
extern "C" fn loop_in_subprog_caught() {
    unsafe {
        core::arch::asm!(
            "call {spins_caught};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            spins_caught = sym spins_caught,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_caught3
extern "C" fn spins_caught3() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = {zero} ll;",
            "1:",
            "r1 = *(u64 *)(r2 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 7;",
            "exit;",
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pad_forgets
extern "C" fn pad_forgets() {
    unsafe {
        core::arch::asm!(
            "call {bpf_rcu_read_lock};",
            "call {spins_caught3};",
            ".8byte 266469;",
            "r6 = r0;",
            "call {bpf_rcu_read_unlock};",
            "r0 = r6;",
            "exit;",
            "r0 = 42;",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            spins_caught3 = sym spins_caught3,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_locked
extern "C" fn spins_locked() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call {bpf_rcu_read_lock};",
            "r2 = {one} ll;",
            "1:",
            "r1 = *(u64 *)(r2 + 0);",
            "if r1 != 0 goto 1b;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 7;",
            "exit;",
            one = sym one,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_in_subprog_locked
extern "C" fn loop_in_subprog_locked() {
    unsafe {
        core::arch::asm!(
            "call {spins_locked};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            spins_locked = sym spins_locked,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_to
extern "C" fn sum_to() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "if r1 != 0 goto 1f;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r6 = r1;",
            "r1 += -1;",
            "call {sum_to};",
            "r0 += r6;",
            "exit;",
            sum_to = sym sum_to,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion
extern "C" fn recursion() {
    unsafe {
        core::arch::asm!(
            "r1 = 10;",
            "call {sum_to};",
            "exit;",
            sum_to = sym sum_to,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_too_deep
extern "C" fn recursion_too_deep() {
    unsafe {
        core::arch::asm!(
            "r1 = 1000;",
            "call {sum_to};",
            "r1 = r0;",
            "r0 = 0;",
            "if r1 <= 1000 goto +2;",
            "if r1 >= 500500 goto +1;",
            "r0 = 1;",
            "exit;",
            sum_to = sym sum_to,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: goes_down
extern "C" fn goes_down() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = {lowest_r10} ll;",
            "*(u64 *)(r2 + 0) = r10;",
            "call {goes_down};",
            "exit;",
            lowest_r10 = sym lowest_r10,
            goes_down = sym goes_down,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_ends_in_the_middle
extern "C" fn recursion_ends_in_the_middle() {
    unsafe {
        core::arch::asm!(
            "call {goes_down};",
            "r1 = {lowest_r10} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r1 += 64;",
            "r1 &= 8191;",
            "r0 = 1;",
            "if r1 < 256 goto +1;",
            "r0 = 0;",
            "exit;",
            lowest_r10 = sym lowest_r10,
            goes_down = sym goes_down,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: has_large_frame
extern "C" fn has_large_frame() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 1024) = r1;",
            "call {has_large_frame};",
            "exit;",
            has_large_frame = sym has_large_frame,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_with_large_frames
extern "C" fn recursion_with_large_frames() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 1536) = r1;",
            "call {has_large_frame};",
            "exit;",
            has_large_frame = sym has_large_frame,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: sum_to_caught
extern "C" fn sum_to_caught() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "if r1 != 0 goto 1f;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r6 = r1;",
            "r1 += -1;",
            "call {sum_to_caught};",
            ".8byte 135397;",
            "r0 += r6;",
            "exit;",
            "r0 = 0;",
            ".8byte 4245;",
            sum_to_caught = sym sum_to_caught,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_caught
extern "C" fn recursion_caught() {
    unsafe {
        core::arch::asm!(
            "r1 = 10;",
            "call {sum_to_caught};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            sum_to_caught = sym sum_to_caught,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_too_deep_caught
extern "C" fn recursion_too_deep_caught() {
    unsafe {
        core::arch::asm!(
            "r1 = 1000;",
            "call {sum_to_caught};",
            ".8byte 69861;",
            "exit;",
            "r0 = 42;",
            "exit;",
            sum_to_caught = sym sum_to_caught,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_itself_twice
extern "C" fn calls_itself_twice() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "if r1 != 0 goto 1f;",
            "r0 = 1;",
            "exit;",
            "1:",
            "r6 = r1;",
            "r1 += -1;",
            "call {calls_itself_twice};",
            "r7 = r0;",
            "r1 = r6;",
            "r1 += -1;",
            "call {calls_itself_twice};",
            "r0 += r7;",
            "exit;",
            calls_itself_twice = sym calls_itself_twice,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_tree
extern "C" fn recursion_tree() {
    unsafe {
        core::arch::asm!(
            "r1 = 10;",
            "call {calls_itself_twice};",
            "exit;",
            calls_itself_twice = sym calls_itself_twice,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_tree_forever
extern "C" fn recursion_tree_forever() {
    unsafe {
        core::arch::asm!(
            "r1 = 60;",
            "call {calls_itself_twice};",
            "r0 = 0;",
            "exit;",
            calls_itself_twice = sym calls_itself_twice,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_calls_recursion_tree
extern "C" fn loop_calls_recursion_tree() {
    unsafe {
        core::arch::asm!(
            "r8 = {one} ll;",
            "1:",
            "r1 = 60;",
            "call {calls_itself_twice};",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            one = sym one,
            calls_itself_twice = sym calls_itself_twice,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_itself_in_a_loop
extern "C" fn calls_itself_in_a_loop() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "1:",
            "call {calls_itself_in_a_loop};",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 0;",
            "exit;",
            one = sym one,
            calls_itself_in_a_loop = sym calls_itself_in_a_loop,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_in_a_loop
extern "C" fn recursion_in_a_loop() {
    unsafe {
        core::arch::asm!(
            "call {calls_itself_in_a_loop};",
            "r0 = 1;",
            "exit;",
            calls_itself_in_a_loop = sym calls_itself_in_a_loop,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: arms_itself
extern "C" fn arms_itself() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = r3;",
            "r2 = {arms_itself} ll;",
            "call 170;",
            "r0 = 0;",
            "exit;",
            arms_itself = sym arms_itself,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_arms_itself
extern "C" fn callback_arms_itself() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {timers} ll;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            "r1 = r0;",
            "r2 = {arms_itself} ll;",
            "call 170;",
            "1:",
            "r0 = 0;",
            "exit;",
            timers = sym timers,
            arms_itself = sym arms_itself,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_goto_stays_in_loop
extern "C" fn may_goto_stays_in_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "1:",
            ".8byte 4294901989;",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            one = sym one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump_to_itself
extern "C" fn jump_to_itself() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "r1 = *(u64 *)(r6 + 0);",
            "1:",
            "if r1 != 0 goto 1b;",
            "r0 = 1;",
            "exit;",
            one = sym one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_with_two_entries
extern "C" fn loop_with_two_entries() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 2f;",
            "1:",
            "r2 = *(u64 *)(r6 + 0);",
            "if r2 == 0 goto 3f;",
            "2:",
            "r3 = *(u64 *)(r6 + 0);",
            "if r3 != 0 goto 1b;",
            "3:",
            "r0 = 1;",
            "exit;",
            one = sym one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_after_iter_is_drained
extern "C" fn loop_after_iter_is_drained() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 0;",
            "r3 = 10;",
            "call {bpf_iter_num_new};",
            "r6 = {one} ll;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_next};",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_destroy};",
            "r0 = 1;",
            "exit;",
            one = sym one,
            bpf_iter_num_new = sym bpf_iter_num_new,
            bpf_iter_num_next = sym bpf_iter_num_next,
            bpf_iter_num_destroy = sym bpf_iter_num_destroy,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: insn_of_dropped_round
extern "C" fn insn_of_dropped_round() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r7 = 1;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 0;",
            "r3 = 10;",
            "call {bpf_iter_num_new};",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_next};",
            "if r0 != 0 goto 2b;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_destroy};",
            "r7 *= 3;",
            "r6 += 1;",
            "if r6 == 1 goto 1b;",
            "if r6 < 3 goto 1b;",
            "if r7 == 27 goto 3f;",
            "r1 = 0;",
            "*(u64 *)(r1 + 0) = r1;",
            "3:",
            "r0 = 0;",
            "exit;",
            bpf_iter_num_new = sym bpf_iter_num_new,
            bpf_iter_num_next = sym bpf_iter_num_next,
            bpf_iter_num_destroy = sym bpf_iter_num_destroy,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_of_nested_loop
extern "C" fn guard_at_head_of_nested_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "r9 = {zero} ll;",
            "r7 = 0;",
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 0;",
            "r3 = 2;",
            "call {bpf_iter_num_new};",
            "call {bpf_rcu_read_lock};",
            "r7 += 1;",
            "goto 1f;",
            "2:",
            "r7 += 1;",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 != 0 goto 4f;",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 != 0 goto 4f;",
            "1:",
            "r7 += 1;",
            "r1 = *(u64 *)(r6 + 0);",
            "5:",
            "if r1 == 0 goto 5b;",
            "3:",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 != 0 goto +0;",
            "4:",
            "r7 += 1;",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 == 0 goto 3b;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_next};",
            "if r0 == 0 goto 6f;",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 == 0 goto 2b;",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 4b;",
            "6:",
            "call {bpf_rcu_read_unlock};",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_destroy};",
            "r0 = 0;",
            "exit;",
            one = sym one,
            zero = sym zero,
            bpf_iter_num_new = sym bpf_iter_num_new,
            bpf_iter_num_next = sym bpf_iter_num_next,
            bpf_iter_num_destroy = sym bpf_iter_num_destroy,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nest_of_17_loops
extern "C" fn nest_of_17_loops() {
    unsafe {
        core::arch::asm!(
            "1:",
            "call 7;",
            "2:",
            "call 7;",
            "3:",
            "call 7;",
            "4:",
            "call 7;",
            "5:",
            "call 7;",
            "6:",
            "call 7;",
            "7:",
            "call 7;",
            "8:",
            "call 7;",
            "9:",
            "call 7;",
            "10:",
            "call 7;",
            "11:",
            "call 7;",
            "12:",
            "call 7;",
            "13:",
            "call 7;",
            "14:",
            "call 7;",
            "15:",
            "call 7;",
            "16:",
            "call 7;",
            "17:",
            "call 7;",
            "if r0 == 17 goto 17b;",
            "if r0 == 16 goto 16b;",
            "if r0 == 15 goto 15b;",
            "if r0 == 14 goto 14b;",
            "if r0 == 13 goto 13b;",
            "if r0 == 12 goto 12b;",
            "if r0 == 11 goto 11b;",
            "if r0 == 10 goto 10b;",
            "if r0 == 9 goto 9b;",
            "if r0 == 8 goto 8b;",
            "if r0 == 7 goto 7b;",
            "if r0 == 6 goto 6b;",
            "if r0 == 5 goto 5b;",
            "if r0 == 4 goto 4b;",
            "if r0 == 3 goto 3b;",
            "if r0 == 2 goto 2b;",
            "if r0 == 1 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_and_makes
extern "C" fn spins_and_makes() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {one} ll;",
            "r6 = 7;",
            "1:",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 == 1 goto 1b;",
            "r6 = 5;",
            "if r1 != 2 goto 1b;",
            "r0 = r6;",
            "exit;",
            one = sym one,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_keeps_reg
extern "C" fn guard_at_head_keeps_reg() {
    unsafe {
        core::arch::asm!(
            "call {spins_and_makes};",
            "exit;",
            spins_and_makes = sym spins_and_makes,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_and_makes_unset
extern "C" fn spins_and_makes_unset() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero} ll;",
            "1:",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 == 1 goto 1b;",
            "r6 = 5;",
            "if r1 != 2 goto 1b;",
            "r0 = r6;",
            "exit;",
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_unset_reg
extern "C" fn guard_at_head_unset_reg() {
    unsafe {
        core::arch::asm!(
            "call {spins_and_makes_unset};",
            "exit;",
            spins_and_makes_unset = sym spins_and_makes_unset,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_unset_reg_caller
extern "C" fn guard_at_head_unset_reg_caller() {
    unsafe {
        core::arch::asm!(
            "call {spins_and_makes_unset};",
            "if r0 == 5 goto 1f;",
            "r0 = r9;",
            "1:",
            "exit;",
            spins_and_makes_unset = sym spins_and_makes_unset,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_and_makes_slot
extern "C" fn spins_and_makes_slot() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero} ll;",
            "r7 = 1;",
            "*(u64 *)(r10 - 8) = r7;",
            "r7 = 0;",
            "1:",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 == 1 goto 1b;",
            "*(u64 *)(r10 - 8) = r7;",
            "if r1 != 2 goto 1b;",
            "r0 = *(u64 *)(r10 - 8);",
            "r0 <<= 12;",
            "r8 += r0;",
            "r0 = *(u64 *)(r8 + 0);",
            "exit;",
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_dead_slot
extern "C" fn guard_at_head_dead_slot() {
    unsafe {
        core::arch::asm!(
            "call {spins_and_makes_slot};",
            "exit;",
            spins_and_makes_slot = sym spins_and_makes_slot,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_with_half_of_reg
extern "C" fn spins_with_half_of_reg() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero} ll;",
            "r7 = *(u64 *)(r8 + 0);",
            "w7 &= 7;",
            "1:",
            "r1 = *(u64 *)(r8 + 0);",
            "if w1 == w7 goto 1b;",
            "r7 = 3;",
            "if r1 == 2 goto 2f;",
            "w7 = 5;",
            "goto 1b;",
            "2:",
            "r0 = r7;",
            "r0 >>= 32;",
            "exit;",
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_half_of_reg
extern "C" fn guard_at_head_half_of_reg() {
    unsafe {
        core::arch::asm!(
            "call {spins_with_half_of_reg};",
            "exit;",
            spins_with_half_of_reg = sym spins_with_half_of_reg,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_then_counts_to_anything
extern "C" fn spins_then_counts_to_anything() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero} ll;",
            "r7 = {one} ll;",
            "1:",
            "r2 = *(u64 *)(r7 + 0);",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 == 1 goto 1b;",
            "r7 = {four} ll;",
            "if r1 == 2 goto 2f;",
            "r7 = {one} ll;",
            "goto 1b;",
            "2:",
            "r6 = 0;",
            "3:",
            "r2 = *(u64 *)(r7 + 0);",
            "if r6 >= r2 goto 4f;",
            "r1 = {five_bytes} ll;",
            "r1 += r6;",
            "r3 = 1;",
            "*(u8 *)(r1 + 0) = r3;",
            "r6 += 1;",
            "goto 3b;",
            "4:",
            "r0 = r6;",
            "exit;",
            zero = sym zero,
            one = sym one,
            four = sym four,
            five_bytes = sym five_bytes,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_bound_of_next_loop
extern "C" fn guard_at_head_bound_of_next_loop() {
    unsafe {
        core::arch::asm!(
            "call {spins_then_counts_to_anything};",
            "exit;",
            spins_then_counts_to_anything = sym spins_then_counts_to_anything,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_then_counts_on_stack
extern "C" fn spins_then_counts_on_stack() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = {zero} ll;",
            "r3 = 0;",
            "*(u64 *)(r10 - 8) = r3;",
            "*(u64 *)(r10 - 16) = r3;",
            "r7 = r10;",
            "r7 += -16;",
            "1:",
            "r2 = *(u64 *)(r7 + 0);",
            "r1 = *(u64 *)(r8 + 0);",
            "if r1 == 1 goto 1b;",
            "r7 = r10;",
            "r7 += -8;",
            "if r1 == 2 goto 2f;",
            "r7 = r10;",
            "r7 += -16;",
            "goto 1b;",
            "2:",
            "r3 = 0;",
            "*(u64 *)(r10 - 16) = r3;",
            "3:",
            "r6 = *(u64 *)(r10 - 16);",
            "if r6 == 4 goto 4f;",
            "r1 = {five_bytes} ll;",
            "r1 += r6;",
            "r3 = 1;",
            "*(u8 *)(r1 + 0) = r3;",
            "r6 += 1;",
            "*(u64 *)(r10 - 16) = r6;",
            "r3 = *(u64 *)(r8 + 0);",
            "*(u64 *)(r7 + 0) = r3;",
            "goto 3b;",
            "4:",
            "r0 = r6;",
            "exit;",
            zero = sym zero,
            five_bytes = sym five_bytes,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_at_head_stack_pointer
extern "C" fn guard_at_head_stack_pointer() {
    unsafe {
        core::arch::asm!(
            "call {spins_then_counts_on_stack};",
            "exit;",
            spins_then_counts_on_stack = sym spins_then_counts_on_stack,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: counted_or_not
extern "C" fn counted_or_not() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {pairs} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = {zero} ll;",
            "r2 = *(u64 *)(r9 + 0);",
            "if r2 == 0 goto 3f;",
            "r7 = r0;",
            "r8 = 10;",
            "goto 4f;",
            "3:",
            "r7 = 0;",
            "r8 = *(u64 *)(r9 + 0);",
            "4:",
            "r6 = 0;",
            "1:",
            "r6 += 1;",
            "if r6 < r8 goto 1b;",
            "if r7 == 0 goto 9f;",
            "r2 = 10;",
            "r2 -= r6;",
            "r2 &= 1;",
            "r2 <<= 4;",
            "r7 += r2;",
            "r0 = *(u64 *)(r7 + 0);",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            pairs = sym pairs,
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_in_counted_loop
extern "C" fn guard_in_counted_loop() {
    unsafe {
        core::arch::asm!(
            "call {counted_or_not};",
            "exit;",
            counted_or_not = sym counted_or_not,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: walked_or_not
extern "C" fn walked_or_not() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {pairs} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r9 = {zero} ll;",
            "r2 = *(u64 *)(r9 + 0);",
            "if r2 == 0 goto 3f;",
            "r7 = r0;",
            "r8 = 16;",
            "goto 4f;",
            "3:",
            "r7 = 0;",
            "r8 = *(u64 *)(r9 + 0);",
            "4:",
            "r6 = 1;",
            "1:",
            "r6 <<= 1;",
            "if r6 < r8 goto 1b;",
            "r6 >>= 1;",
            "if r7 == 0 goto 9f;",
            "r2 = 8;",
            "r2 -= r6;",
            "r2 &= 1;",
            "r2 <<= 4;",
            "r7 += r2;",
            "r0 = *(u64 *)(r7 + 0);",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            pairs = sym pairs,
            zero = sym zero,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_in_walked_loop
extern "C" fn guard_in_walked_loop() {
    unsafe {
        core::arch::asm!(
            "call {walked_or_not};",
            "exit;",
            walked_or_not = sym walked_or_not,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: counts
extern "C" fn counts(_n: u64, _v: *mut c_void) -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "if r0 < r1 goto 1b;",
            "if r2 == 0 goto 2f;",
            "r3 = 10;",
            "r3 -= r0;",
            "r3 &= 1;",
            "r3 <<= 4;",
            "r2 += r3;",
            "r0 = *(u64 *)(r2 + 0);",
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
// BPF_NAKED: two_callers
extern "C" fn two_callers() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {pairs} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "r1 = {zero} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = 0;",
            "call {counts};",
            "r1 = 10;",
            "r2 = r6;",
            "call {counts};",
            "9:",
            "r0 = 0;",
            "exit;",
            pairs = sym pairs,
            zero = sym zero,
            counts = sym counts,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_callers_counted_first
extern "C" fn two_callers_counted_first() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {pairs} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "r1 = 10;",
            "r2 = r6;",
            "call {counts};",
            "r1 = {zero} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = 0;",
            "call {counts};",
            "9:",
            "r0 = 0;",
            "exit;",
            pairs = sym pairs,
            zero = sym zero,
            counts = sym counts,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: counts_anything
extern "C" fn counts_anything() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = {zero} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = 0;",
            "call {counts};",
            "r0 = 0;",
            "exit;",
            zero = sym zero,
            counts = sym counts,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_callers_two_passes
extern "C" fn two_callers_two_passes() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {pairs} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "r1 = 10;",
            "r2 = r6;",
            "call {counts};",
            "call {counts_anything};",
            "9:",
            "r0 = 0;",
            "exit;",
            pairs = sym pairs,
            counts = sym counts,
            counts_anything = sym counts_anything,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: looks
extern "C" fn looks(_x: u64) -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "if r6 == 0 goto 1f;",
            "call {bpf_rcu_read_lock};",
            "1:",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {empty} ll;",
            "call 1;",
            "if r0 == 0 goto 1b;",
            "if r6 == 0 goto 2f;",
            "call {bpf_rcu_read_unlock};",
            "r0 = 0;",
            "exit;",
            "2:",
            "r0 = *(u64 *)(r0 + 0);",
            "exit;",
            empty = sym empty,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwinds_then_cannot
extern "C" fn unwinds_then_cannot() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "call {looks};",
            ".8byte 332005;",
            "r1 = 1;",
            "call {looks};",
            ".8byte 135397;",
            "r0 = 0;",
            "exit;",
            "r0 = 42;",
            "exit;",
            looks = sym looks,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_without_exit
extern "C" fn loop_without_exit() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "1:",
            "r0 += 1;",
            "goto 1b;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_keeps_r0
extern "C" fn guard_keeps_r0() {
    unsafe {
        core::arch::asm!(
            "r6 = {zero} ll;",
            "r0 = 7;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 != 0 goto 1b;",
            "exit;",
            zero = sym zero,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_all_regs_live
extern "C" fn guard_all_regs_live() {
    unsafe {
        core::arch::asm!(
            "r9 = {zero} ll;",
            "r0 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "r6 = 6;",
            "r7 = 7;",
            "r8 = 8;",
            "1:",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r0 += r7;",
            "r0 += r8;",
            "r9 = *(u64 *)(r9 + 0);",
            "r0 += r9;",
            "exit;",
            zero = sym zero,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_all_regs_live
extern "C" fn spins_all_regs_live() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r9 = {one} ll;",
            "r0 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "r6 = 6;",
            "r7 = 7;",
            "r8 = 8;",
            "1:",
            "r1 = *(u64 *)(r9 + 0);",
            "if r1 != 0 goto 1b;",
            "r0 += r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r0 += r6;",
            "r0 += r7;",
            "r0 += r8;",
            "r9 = *(u64 *)(r9 + 0);",
            "r0 += r9;",
            "exit;",
            one = sym one,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: guard_all_regs_live_spins
extern "C" fn guard_all_regs_live_spins() {
    unsafe {
        core::arch::asm!(
            "call {spins_all_regs_live};",
            "exit;",
            spins_all_regs_live = sym spins_all_regs_live,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trips_of_period_two
extern "C" fn trips_of_period_two() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "r7 = 1;",
            "1:",
            "r7 ^= 3;",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 2f;",
            "if r7 != 7 goto 1b;",
            "2:",
            "r0 = 1;",
            "exit;",
            one = sym one,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trip_dropped_in_the_middle
extern "C" fn trip_dropped_in_the_middle() {
    unsafe {
        core::arch::asm!(
            "r6 = {one} ll;",
            "r7 = 0;",
            "1:",
            "if r7 == 7 goto 3f;",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 3f;",
            "if r1 == 2 goto 2f;",
            "r1 = 0;",
            "2:",
            "r7 = 5;",
            "goto 1b;",
            "3:",
            "r0 = 1;",
            "exit;",
            one = sym one,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_at_the_bottom
extern "C" fn zero_at_the_bottom(_n: u64) -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "if r1 == 0 goto 1f;",
            "r1 += -1;",
            "call {zero_at_the_bottom};",
            "exit;",
            "1:",
            "r1 = {zero} ll;",
            "r0 = *(u64 *)(r1 + 0);",
            "exit;",
            zero = sym zero,
            zero_at_the_bottom = sym zero_at_the_bottom,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: trip_dropped_at_a_call
extern "C" fn trip_dropped_at_a_call() {
    unsafe {
        core::arch::asm!(
            "r7 = 0;",
            "1:",
            "if r7 == 7 goto 2f;",
            "r1 = 3;",
            "call {zero_at_the_bottom};",
            "r7 = 5;",
            "if r0 == 0 goto 1b;",
            "2:",
            "r0 = 1;",
            "exit;",
            zero_at_the_bottom = sym zero_at_the_bottom,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_goto_stays_in_the_loop
extern "C" fn may_goto_stays_in_the_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = {zero} ll;",
            "r6 = *(u64 *)(r6 + 0);",
            "if r6 != 0 goto 4f;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 0;",
            "r3 = 2;",
            "call {bpf_iter_num_new};",
            "2:",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_next};",
            "if r0 != 0 goto 2b;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_destroy};",
            ".8byte 229;",
            "if r6 == 0 goto 1b;",
            "4:",
            "r0 = 1;",
            "exit;",
            zero = sym zero,
            bpf_iter_num_new = sym bpf_iter_num_new,
            bpf_iter_num_next = sym bpf_iter_num_next,
            bpf_iter_num_destroy = sym bpf_iter_num_destroy,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ten_trips_that_differ
extern "C" fn ten_trips_that_differ() {
    unsafe {
        core::arch::asm!(
            "r7 = 1;",
            "r8 = 0;",
            "1:",
            "r8 += 1;",
            "r7 <<= 1;",
            "if r7 != 1024 goto 1b;",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        bpf_iter_num_new(core::ptr::null_mut(), 0, 0);
        bpf_iter_num_next(core::ptr::null_mut());
        bpf_iter_num_destroy(core::ptr::null_mut());
    }
}

include!("hand/verifier_budget.rs");

bpf_object!("GPL");
