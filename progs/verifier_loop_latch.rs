// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_loop_latch.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_loop_latch.rs
// (include!d below): eight_frames, nine_frames.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_loop_latch` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: __kfunc_btf_root false_at_once false_in_second false_at_once_range false_at_once_range_bad ptr_up ptr_up_from_below behind behind_bad behind_moved behind_moved_bad moved_over moved_over_bad moved_far moved_far_bad behind_two behind_two_bad behind_both behind_both_bad far_up far_up_bad eight_frames nine_frames down_to_m1 down_to_m1_bad up_to_0 up_to_0_bad down_unsigned down_unsigned_bad down_unsigned64 down_unsigned_range down_unsigned_range_bad down_unsigned_wide_bound down_two_tests copy copy_bad copy_other_const copy_ahead copy_of_pointer copy_of_pointer_bad copy_same_value_number copy_down_from_range copy_down_from_range_bad copy_zext copy_zext_bad copy_of_tested_pointer copy_of_tested_pointer_scalar copy_range copy_other_range copy_behind copy_bounds_both copy_less copy_less_bad copy_more copy_more_bad copy_of_copy copy_of_no_copy flag flag_bad flag_behind flag_behind_bad flag_store flag_call flag_far more_work more_work_bad more_jump more_calls more_spill more_not_taken more_not_taken_bad more_jumps more_far more_far_bad more_even flag_const err err_signed size size_bit flag_call_r0 flag_set_again flag_changed flag_other_jump flag_set_behind flag_load err_near size_other_bit size_changed err_wide more_back_edge more_nested more_stale flag_two_ways

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    false_at_once:
        __description("latch: false at once, and another exit"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count");
    false_in_second:
        __description("latch: two iterations, and another exit"),
        __failure,
        __msg("invalid access to map value");
    false_at_once_range:
        __description("latch: false at once for all of a range"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count");
    false_at_once_range_bad:
        __description("latch: false at once for all of a range but one"),
        __failure,
        __msg("invalid access to map value");
    ptr_up:
        __description("latch: pointers"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 8{{$}}"),
        __not_msg("has no trip count");
    ptr_up_from_below:
        __description("latch: pointers, the first one is in front of the value"),
        __failure,
        __msg("invalid access to map value");
    behind:
        __description("latch: a store behind the jump that counts"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count");
    behind_bad:
        __description("latch: a store behind the jump that counts, one too many"),
        __failure,
        __msg("invalid access to map value");
    behind_moved:
        __description("latch: a store behind the jump that counts, the pointer has moved"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count");
    behind_moved_bad:
        __description("latch: a store behind the jump that counts, the pointer has moved too far"),
        __failure,
        __msg("invalid access to map value");
    moved_over:
        __description("latch: behind the jump that counts, a number has moved over S64_MAX"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count");
    moved_over_bad:
        __description("latch: behind the jump that counts, a number has moved over S64_MAX, too far"),
        __failure,
        __msg("invalid access to map value");
    moved_far:
        __description("latch: behind the jump that counts, a number has moved by S64_MAX"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 3{{$}}"),
        __not_msg("has no trip count");
    moved_far_bad:
        __description("latch: behind the jump that counts, a number has moved by S64_MAX, one too far"),
        __failure,
        __msg("invalid access to map value");
    behind_two:
        __description("latch: a store behind the jump that counts two back edges"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 5{{$}}"),
        __not_msg("has no trip count");
    behind_two_bad:
        __description("latch: a store behind the jump that counts two back edges, one too many"),
        __failure,
        __msg("invalid access to map value");
    behind_both:
        __description("latch: a store behind a jump that leaves on both edges"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 4{{$}}"),
        __not_msg("has no trip count");
    behind_both_bad:
        __description("latch: a store behind a jump that leaves on both edges, one too far"),
        __failure,
        __msg("invalid access to map value");
    far_up:
        __description("latch: behind five jumps that don't count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    far_up_bad:
        __description("latch: behind five jumps that don't count, one too many"),
        __failure,
        __msg("invalid access to map value");
    eight_frames:
        __description("latch: frames of a stack walker"),
        __success,
        __retval("256");
    nine_frames:
        __description("latch: frames of a stack walker, one too many"),
        __failure,
        __msg("invalid access to map value");
    down_to_m1:
        __description("latch: down to -1 in 32 bits"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    down_to_m1_bad:
        __description("latch: down to -1 in 32 bits, one too many"),
        __failure,
        __msg("invalid access to map value");
    up_to_0:
        __description("latch: up to 0 in 32 bits"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    up_to_0_bad:
        __description("latch: up to 0 in 32 bits, one too many"),
        __failure,
        __msg("invalid access to map value");
    down_unsigned:
        __description("latch: down, one unsigned test"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    down_unsigned_bad:
        __description("latch: down, one unsigned test, one too many"),
        __failure,
        __msg("invalid access to map value");
    down_unsigned64:
        __description("latch: down, one unsigned test, 64 bits"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    down_unsigned_range:
        __description("latch: down from a range, one unsigned test"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    down_unsigned_range_bad:
        __description("latch: down from a range, one unsigned test, one too many"),
        __failure,
        __msg("invalid access to map value");
    down_unsigned_wide_bound:
        __description("latch: down, a 64-bit test with a bound above 32 bits"),
        __failure;
    down_two_tests:
        __description("latch: down, an unsigned and a signed 64-bit test"),
        __failure,
        __msg("invalid access to map value");
    copy:
        __description("latch: a copy of the counter"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_bad:
        __description("latch: a copy of the counter, one too many"),
        __failure,
        __msg("invalid access to map value");
    copy_other_const:
        __description("latch: a copy of the counter, another number at the entry"),
        __failure,
        __msg("invalid access to map value");
    copy_ahead:
        __description("latch: a copy of the counter, one more at the entry"),
        __failure;
    copy_of_pointer:
        __description("latch: a copy of the pointer"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_of_pointer_bad:
        __description("latch: a copy of the pointer, one too many"),
        __failure,
        __msg("invalid access to map value");
    copy_same_value_number:
        __description("latch: a copy of the counter, equal by value number"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count");
    copy_down_from_range:
        __description("latch: a copy of the counter, down from a range"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_down_from_range_bad:
        __description("latch: a copy of the counter, down from a range, one too many"),
        __failure,
        __msg("invalid access to map value");
    copy_zext:
        __description("latch: a copy of the counter, zero extended"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_zext_bad:
        __description("latch: a copy of the counter, zero extended, from below 0"),
        __failure,
        __msg("value is outside of the allowed memory range");
    copy_of_tested_pointer:
        __description("latch: a copy of the pointer that the latch tests"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2047{{$}}"),
        __not_msg("has no trip count");
    copy_of_tested_pointer_scalar:
        __description("latch: a copy of the pointer that the latch tests, as a scalar"),
        __failure,
        __msg("math between map_value pointer and register with unbounded min value");
    copy_range:
        __description("latch: a copy of the counter, a range"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2{{$}}"),
        __not_msg("has no trip count");
    copy_other_range:
        __description("latch: a copy of the counter, another number of the same range at the entry"),
        __failure,
        __msg("invalid access to map value");
    copy_behind:
        __description("latch: a copy of the counter that is one behind"),
        __failure;
    copy_bounds_both:
        __description("latch: a copy of the counter, the jump bounds both"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2047{{$}}"),
        __not_msg("has no trip count");
    copy_less:
        __description("latch: a copy of the counter, one less behind the jump"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_less_bad:
        __description("latch: a copy of the counter, one less behind the jump, not equal"),
        __failure,
        __msg("invalid access to map value");
    copy_more:
        __description("latch: a copy of the counter, one more behind the jump"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2047{{$}}"),
        __not_msg("has no trip count");
    copy_more_bad:
        __description("latch: a copy of the counter, one more behind the jump, not equal"),
        __failure,
        __msg("invalid access to map value");
    copy_of_copy:
        __description("latch: a copy of a copy of the counter"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    copy_of_no_copy:
        __description("latch: a copy of what is no copy of the counter"),
        __failure,
        __msg("invalid access to map value");
    flag:
        __description("latch: a flag"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    flag_bad:
        __description("latch: a flag, one too many"),
        __failure,
        __msg("invalid access to map value");
    flag_behind:
        __description("latch: a flag, a store behind the jump that counts"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    flag_behind_bad:
        __description("latch: a flag, a store behind the jump that counts, one too far"),
        __failure,
        __msg("invalid access to map value");
    flag_store:
        __description("latch: a flag, a store behind it"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    flag_call:
        __description("latch: a flag, a call behind it"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    flag_far:
        __description("latch: a flag that is set in front of another jump"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_work:
        __description("latch: more: work"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_work_bad:
        __description("latch: more: work, one too many"),
        __failure,
        __msg("invalid access to map value");
    more_jump:
        __description("latch: more: work with a jump in it"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_calls:
        __description("latch: more: work with calls in it"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_spill:
        __description("latch: more: the counter is spilled"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_not_taken:
        __description("latch: more: the edge that is not taken leaves"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_not_taken_bad:
        __description("latch: more: the edge that is not taken leaves, one too many"),
        __failure,
        __msg("invalid access to map value");
    more_jumps:
        __description("latch: more: work with 40 jumps in it"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_far:
        __description("latch: more: behind five jumps that don't count"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    more_far_bad:
        __description("latch: more: behind five jumps that don't count, one too many"),
        __failure,
        __msg("invalid access to map value");
    more_even:
        __description("latch: more: the flag is 0 or 2 where two paths meet"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2047{{$}}"),
        __not_msg("has no trip count");
    flag_const:
        __description("latch: a flag, a jump on the way out knows a constant"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    err:
        __description("latch: an error code"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    err_signed:
        __description("latch: an error code, a signed test"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    size:
        __description("latch: a size"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    size_bit:
        __description("latch: a bit of a size"),
        __success,
        __log_level("2"),
        __not_msg("has no trip count"),
        __msg("has trip count 2048{{$}}"),
        __not_msg("has no trip count");
    flag_call_r0:
        __description("latch: a flag that a call overwrites"),
        __failure;
    flag_set_again:
        __description("latch: a flag that is set again"),
        __failure;
    flag_changed:
        __description("latch: a flag that is changed"),
        __failure;
    flag_other_jump:
        __description("latch: a flag that is set again on one path"),
        __failure;
    flag_set_behind:
        __description("latch: a flag that is set again behind the jump that counts"),
        __failure;
    flag_load:
        __description("latch: a flag that a load overwrites"),
        __failure;
    err_near:
        __description("latch: the one number of its range that goes on"),
        __failure;
    size_other_bit:
        __description("latch: a bit that not all numbers of the range have"),
        __failure;
    size_changed:
        __description("latch: a size that is changed"),
        __failure;
    err_wide:
        __description("latch: an error code of 64 bits, a 64-bit test"),
        __failure;
    more_back_edge:
        __description("latch: more: a back edge that doesn't test the flag"),
        __failure;
    more_nested:
        __description("latch: more: the way out leads through a nested loop"),
        __failure;
    more_stale:
        __description("latch: more: a flag that is a constant without may_goto"),
        __failure;
    flag_two_ways:
        __description("latch: a flag, another way to the jump that counts"),
        __failure;
}

bpf_map! {
    map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const [i8; 2048],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut word: u64 = 0;

extern "C" {
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: false_at_once
extern "C" fn false_at_once() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 7;",
            "r6 += 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if r8 >= r7 goto 9f;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: false_in_second
extern "C" fn false_in_second() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 6;",
            "r6 += 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if r8 >= r7 goto 9f;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: false_at_once_range
extern "C" fn false_at_once_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = r7;",
            "r8 &= 3;",
            "r8 += 7;",
            "r6 += 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if r8 >= r7 goto 9f;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: false_at_once_range_bad
extern "C" fn false_at_once_range_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = r7;",
            "r8 &= 3;",
            "r8 += 6;",
            "r6 += 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if r8 >= r7 goto 9f;",
            "r8 += 1;",
            "if r8 < 8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_up
extern "C" fn ptr_up() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = r6;",
            "r9 = r6;",
            "r9 += 8;",
            "r6 += 2040;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "r1 = r8;",
            "r1 += 0;",
            "if r1 < r9 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_up_from_below
extern "C" fn ptr_up_from_below() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = r6;",
            "r9 = r6;",
            "r9 += 7;",
            "r6 += 2040;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "r1 = r8;",
            "r1 += -2;",
            "if r1 < r9 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind
extern "C" fn behind() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 4 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_bad
extern "C" fn behind_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 5 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_moved
extern "C" fn behind_moved() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2043;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r9 += 1;",
            "if w8 == 4 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_moved_bad
extern "C" fn behind_moved_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r9 += 1;",
            "if w8 == 4 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moved_over
extern "C" fn moved_over() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r5 = r6;",
            "r9 = 0x7fffffffffffffcd ll;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = 100 ll;",
            "r9 += r3;",
            "if w8 == 2 goto 9f;",
            "r2 = r9;",
            "r3 = 0x8000000000000031 ll;",
            "r2 -= r3;",
            "r2 += r5;",
            "*(u8 *)(r2 + 2044) = r1;",
            "r3 = -97 ll;",
            "r9 += r3;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moved_over_bad
extern "C" fn moved_over_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r5 = r6;",
            "r9 = 0x7fffffffffffffcd ll;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = 100 ll;",
            "r9 += r3;",
            "if w8 == 2 goto 9f;",
            "r2 = r9;",
            "r3 = 0x8000000000000031 ll;",
            "r2 -= r3;",
            "r2 += r5;",
            "*(u8 *)(r2 + 2045) = r1;",
            "r3 = -97 ll;",
            "r9 += r3;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moved_far
extern "C" fn moved_far() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r5 = r6;",
            "r9 = -5;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = 0x7fffffffffffffff ll;",
            "r9 += r3;",
            "if w8 == 2 goto 9f;",
            "r2 = r9;",
            "r3 = 0x7ffffffffffffffa ll;",
            "r2 -= r3;",
            "r2 += r5;",
            "*(u8 *)(r2 + 2044) = r1;",
            "r3 = 0x8000000000000004 ll;",
            "r9 += r3;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: moved_far_bad
extern "C" fn moved_far_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r5 = r6;",
            "r9 = -5;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = 0x7fffffffffffffff ll;",
            "r9 += r3;",
            "if w8 == 2 goto 9f;",
            "r2 = r9;",
            "r3 = 0x7ffffffffffffffa ll;",
            "r2 -= r3;",
            "r2 += r5;",
            "*(u8 *)(r2 + 2045) = r1;",
            "r3 = 0x8000000000000004 ll;",
            "r9 += r3;",
            "w8 += 1;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_two
extern "C" fn behind_two() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 4 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "w8 += 1;",
            "if r7 == 7 goto 1b;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_two_bad
extern "C" fn behind_two_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 5 goto 9f;",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "w8 += 1;",
            "if r7 == 7 goto 1b;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_both
extern "C" fn behind_both() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2043;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r9 += 1;",
            "w8 += 1;",
            "call 7;",
            "if r0 == 0 goto 2f;",
            "if w8 >= 2 goto 3f;",
            "goto 9f;",
            "3:",
            "*(u8 *)(r9 + 0) = r0;",
            "w2 = 1;",
            "if r7 == 3 goto 4f;",
            "w2 = 3;",
            "4:",
            "if w2 == 0 goto 1b;",
            "goto 9f;",
            "2:",
            "if w8 < 4 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: behind_both_bad
extern "C" fn behind_both_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "r9 = r6;",
            "r9 += 2044;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r9 += 1;",
            "w8 += 1;",
            "call 7;",
            "if r0 == 0 goto 2f;",
            "if w8 >= 2 goto 3f;",
            "goto 9f;",
            "3:",
            "*(u8 *)(r9 + 0) = r0;",
            "w2 = 1;",
            "if r7 == 3 goto 4f;",
            "w2 = 3;",
            "4:",
            "if w2 == 0 goto 1b;",
            "goto 9f;",
            "2:",
            "if w8 < 4 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_up
extern "C" fn far_up() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 2047 goto 9f;",
            "w8 += 1;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_up_bad
extern "C" fn far_up_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if w8 == 2048 goto 9f;",
            "w8 += 1;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_to_m1
extern "C" fn down_to_m1() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if w8 != -1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_to_m1_bad
extern "C" fn down_to_m1_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if w8 != -1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: up_to_0
extern "C" fn up_to_0() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "if w8 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: up_to_0_bad
extern "C" fn up_to_0_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2049;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "if w8 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned
extern "C" fn down_unsigned() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if w8 < 2048 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned_bad
extern "C" fn down_unsigned_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if w8 < 2049 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned64
extern "C" fn down_unsigned64() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += -1;",
            "if r8 <= 2047 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned_range
extern "C" fn down_unsigned_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "if r7 > 2047 goto 9f;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w7 += -1;",
            "if w7 < 2048 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned_range_bad
extern "C" fn down_unsigned_range_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "if r7 > 2048 goto 9f;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w7 += -1;",
            "if w7 < 2049 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_unsigned_wide_bound
extern "C" fn down_unsigned_wide_bound() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 2047;",
            "r9 = 0x100000800 ll;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if r8 < r9 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_two_tests
extern "C" fn down_two_tests() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 4;",
            "r6 += 2043;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += -1;",
            "if r8 < 5 goto 2f;",
            "if r8 s>= 5 goto 1b;",
            "goto 9f;",
            "2:",
            "if r8 < 5 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy
extern "C" fn copy() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 0;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2046 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_bad
extern "C" fn copy_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 0;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2047 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_other_const
extern "C" fn copy_other_const() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 2047;",
            "r9 = 0;",
            "r6 += 2047;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2046 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_ahead
extern "C" fn copy_ahead() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 0;",
            "r9 = 1;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2047 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_pointer
extern "C" fn copy_of_pointer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "*(u8 *)(r5 + 0) = r1;",
            "r5 = r6;",
            "r8 += 1;",
            "if r8 < 2048 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_pointer_bad
extern "C" fn copy_of_pointer_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "*(u8 *)(r5 + 1) = r1;",
            "r5 = r6;",
            "r8 += 1;",
            "if r8 < 2048 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_same_value_number
extern "C" fn copy_same_value_number() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r7;",
            "r8 &= 1;",
            "r8 += 2045;",
            "r9 = r7;",
            "r9 &= 1;",
            "r9 += 2045;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2045 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "r5 += r8;",
            "*(u8 *)(r5 + 0) = r1;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_down_from_range
extern "C" fn copy_down_from_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "if r7 > 2048 goto 9f;",
            "if r7 == 0 goto 9f;",
            "r5 = r6;",
            "r8 = r7;",
            "r9 = r7;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += -1;",
            "r2 = r5;",
            "r2 += r9;",
            "*(u8 *)(r2 - 1) = r1;",
            "r9 = r8;",
            "if r8 > 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_down_from_range_bad
extern "C" fn copy_down_from_range_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "if r7 > 2048 goto 9f;",
            "if r7 == 0 goto 9f;",
            "r5 = r6;",
            "r8 = r7;",
            "r9 = r7;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += -1;",
            "r2 = r5;",
            "r2 += r9;",
            "*(u8 *)(r2 + 0) = r1;",
            "r9 = r8;",
            "if r8 > 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_zext
extern "C" fn copy_zext() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "if r7 > 2048 goto 9f;",
            "if r7 == 0 goto 9f;",
            "r5 = r6;",
            "r8 = r7;",
            "r9 = r7;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w9 = w9;",
            "r8 += -1;",
            "r2 = r5;",
            "r2 += r9;",
            "*(u8 *)(r2 - 1) = r1;",
            "r9 = r8;",
            "if r8 > 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_zext_bad
extern "C" fn copy_zext_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r7;",
            "r8 &= 255;",
            "r8 += -1000;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w9 = w9;",
            "if r8 s> 1000 goto 9f;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 + 1000) = r1;",
            "r8 += 1;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_tested_pointer
extern "C" fn copy_of_tested_pointer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r6;",
            "r8 += 2047;",
            "r7 &= 1023;",
            "r6 += r7;",
            "r9 = r6;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "*(u8 *)(r9 + 1) = r1;",
            "r9 = r6;",
            "if r6 < r8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_tested_pointer_scalar
extern "C" fn copy_of_tested_pointer_scalar() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r6;",
            "r8 += 2047;",
            "r7 &= 1023;",
            "r6 += r7;",
            "r9 = r6;",
            "r9 = le64 r9;",
            "if r9 == 0 goto 9f;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 + 0) = r1;",
            "r9 = r6;",
            "r9 = le64 r9;",
            "if r6 < r8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_range
extern "C" fn copy_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r7;",
            "r8 &= 1;",
            "r8 += 2045;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2045 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "r5 += r8;",
            "*(u8 *)(r5 + 0) = r1;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_other_range
extern "C" fn copy_other_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = r7;",
            "r8 &= 1;",
            "r8 += 2045;",
            "r9 = r7;",
            "r9 >>= 1;",
            "r9 &= 1;",
            "r9 += 2045;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2045 goto 8f;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "r5 += r8;",
            "*(u8 *)(r5 + 0) = r1;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_behind
extern "C" fn copy_behind() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 0;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2046 goto 9f;",
            "r9 = r8;",
            "r9 += -1;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_bounds_both
extern "C" fn copy_bounds_both() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "if r7 > 2047 goto 9f;",
            "r8 = r7;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "if r9 > 2046 goto 8f;",
            "r8 += 1;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "8:",
            "r5 += r8;",
            "*(u8 *)(r5 + 0) = r1;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_less
extern "C" fn copy_less() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2046 goto 9f;",
            "if r8 < 2 goto 2f;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 + 0) = r1;",
            "2:",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_less_bad
extern "C" fn copy_less_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += 1;",
            "if r9 > 2046 goto 9f;",
            "if r8 < 2 goto 2f;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 - 2) = r1;",
            "2:",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_more
extern "C" fn copy_more() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 2047;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += -1;",
            "if r9 s< 2 goto 9f;",
            "if r8 > 2045 goto 2f;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 + 0) = r1;",
            "2:",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_more_bad
extern "C" fn copy_more_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 2047;",
            "r9 = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 += -1;",
            "if r9 s< 2 goto 9f;",
            "if r8 > 2045 goto 2f;",
            "r4 = r5;",
            "r4 += r9;",
            "*(u8 *)(r4 + 2) = r1;",
            "2:",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_copy
extern "C" fn copy_of_copy() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "r9 = 0;",
            "r4 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = r4;",
            "r4 = r9;",
            "r8 += 1;",
            "if r8 > 2047 goto 9f;",
            "r3 = r4;",
            "r3 &= 4095;",
            "r3 += r5;",
            "*(u8 *)(r3 + 0) = r1;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: copy_of_no_copy
extern "C" fn copy_of_no_copy() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r5 = r6;",
            "r8 = 0;",
            "r9 = r7;",
            "r9 &= 4095;",
            "r4 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r3 = r4;",
            "r4 = r9;",
            "r8 += 1;",
            "if r8 > 2047 goto 9f;",
            "r3 = r4;",
            "r3 &= 4095;",
            "r3 += r5;",
            "*(u8 *)(r3 + 0) = r1;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r3 = 0;",
            "r9 = r8;",
            "if r7 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag
extern "C" fn flag() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "r3 = r6;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_bad
extern "C" fn flag_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2049;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "r3 = r6;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_behind
extern "C" fn flag_behind() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "r9 = r6;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_behind_bad
extern "C" fn flag_behind_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "r9 = r6;",
            "r9 += 1;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "*(u8 *)(r9 + 0) = r1;",
            "r9 += 1;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_store
extern "C" fn flag_store() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "*(u32 *)(r10 - 4) = r8;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_call
extern "C" fn flag_call() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 1;",
            "if w8 == 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "if w9 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_far
extern "C" fn flag_far() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if r7 != 0 goto 3f;",
            "r3 = r6;",
            "3:",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_work
extern "C" fn more_work() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_work_bad
extern "C" fn more_work_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2048 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_jump
extern "C" fn more_jump() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_calls
extern "C" fn more_calls() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "call 7;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_spill
extern "C" fn more_spill() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "r8 = 0;",
            "*(u64 *)(r10 - 16) = r8;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "r8 = *(u64 *)(r10 - 16);",
            "w8 += 1;",
            "w9 = 0;",
            "*(u64 *)(r10 - 16) = r8;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "w8 = w0;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "call 7;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_not_taken
extern "C" fn more_not_taken() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "if w8 < 2048 goto 4f;",
            "w9 = 0;",
            "goto 2f;",
            "4:",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_not_taken_bad
extern "C" fn more_not_taken_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "if w8 < 2049 goto 4f;",
            "w9 = 0;",
            "goto 2f;",
            "4:",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_jumps
extern "C" fn more_jumps() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "if r7 > 5 goto 4f;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "4:",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_far
extern "C" fn more_far() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_far_bad
extern "C" fn more_far_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2048 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "call 7;",
            "if r0 == 0 goto 9f;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_even
extern "C" fn more_even() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "if r7 > 5 goto 4f;",
            "w9 += 2;",
            "4:",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_const
extern "C" fn flag_const() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "w3 = 0;",
            "if w2 != 0 goto 3f;",
            "goto 1b;",
            "3:",
            "if w3 == 2 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: err
extern "C" fn err() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = -7;",
            "if w8 > 2047 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 == 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: err_signed
extern "C" fn err_signed() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = -7;",
            "if w8 > 2047 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 s>= 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size
extern "C" fn size() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 128;",
            "if w8 > 2047 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 <= 63 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_bit
extern "C" fn size_bit() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 130;",
            "if w8 > 2047 goto 2f;",
            "w9 = 0;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 & 128 goto 9f;",
            "goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_call_r0
extern "C" fn flag_call_r0() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w0 = 1;",
            "if w8 == 0 goto 2f;",
            "w0 = 0;",
            "2:",
            "call 7;",
            "if w0 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_set_again
extern "C" fn flag_set_again() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "w2 = 0;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_changed
extern "C" fn flag_changed() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "w2 &= w7;",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_other_jump
extern "C" fn flag_other_jump() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "if r7 != 0 goto 4f;",
            "w2 = 0;",
            "4:",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_set_behind
extern "C" fn flag_set_behind() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w3 = 0;",
            "if w8 > 2047 goto 2f;",
            "w3 = 5;",
            "goto 3f;",
            "2:",
            "w3 = 2;",
            "3:",
            "if w3 == 0 goto 9f;",
            "if w8 <= w7 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_load
extern "C" fn flag_load() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 1;",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "r2 = *(u8 *)(r10 - 4);",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: err_near
extern "C" fn err_near() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 101;",
            "if w8 > 2047 goto 2f;",
            "w9 = w7;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 == 101 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_other_bit
extern "C" fn size_other_bit() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 130;",
            "if w8 > 2047 goto 2f;",
            "w9 = w7;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "if w9 & 2 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: size_changed
extern "C" fn size_changed() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 128;",
            "if w8 > 2047 goto 2f;",
            "w9 = w7;",
            "2:",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "r1 = *(u8 *)(r10 - 4);",
            "r1 += 1;",
            "*(u8 *)(r10 - 4) = r1;",
            "r1 = r6;",
            "w9 &= 1;",
            "if w9 <= 63 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: err_wide
extern "C" fn err_wide() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "if w8 > 2047 goto 3f;",
            "r9 = r7;",
            "r9 <<= 32;",
            "r9 s>>= 32;",
            "goto 2f;",
            "3:",
            "r9 = -7;",
            "2:",
            "if r9 s< 0 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_back_edge
extern "C" fn more_back_edge() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "if w7 != 0 goto 2f;",
            "w9 = 0;",
            "2:",
            "call 7;",
            "if w0 == 3 goto 5f;",
            "w9 &= 1;",
            "if w9 != 0 goto 1b;",
            "goto 9f;",
            "5:",
            "if w8 == 2048 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_nested
extern "C" fn more_nested() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = 0;",
            "call {bpf_rcu_read_lock};",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w9 = 0;",
            "if w8 > 2047 goto 2f;",
            "w9 = 1;",
            "2:",
            "if w9 == 5 goto 4f;",
            "if w9 != 0 goto 3f;",
            "if w9 == 0 goto 8f;",
            "3:",
            "goto 2b;",
            "4:",
            "if w8 <= w7 goto 1b;",
            "8:",
            "call {bpf_rcu_read_unlock};",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_stale
extern "C" fn more_stale() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "call {bpf_rcu_read_lock};",
            "call 7;",
            "w4 = w0;",
            "w8 = 0;",
            "w9 = 0;",
            "5:",
            "if w4 == 0 goto 6f;",
            "w9 = 0;",
            "if w4 == 1 goto 7f;",
            "w9 = 1;",
            "goto 5b;",
            "6:",
            "w9 = 1;",
            "goto 5b;",
            "7:",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w5 = w9;",
            "w8 += 1;",
            "if w8 > 2047 goto 2f;",
            "w5 = 1;",
            "2:",
            "if w8 > w7 goto 8f;",
            "if w5 != 0 goto 1b;",
            "8:",
            "call {bpf_rcu_read_unlock};",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_two_ways
extern "C" fn flag_two_ways() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "if r0 == 0 goto 9f;",
            "r6 = r0;",
            "call 7;",
            "w7 = w0;",
            "w8 = -2048;",
            "1:",
            "r1 = 0;",
            "*(u8 *)(r6 + 0) = r1;",
            "r6 += 1;",
            "w8 += 1;",
            "w2 = 0;",
            "if r7 != 0 goto 3f;",
            "w2 = 1;",
            "3:",
            "if w8 == 0 goto 2f;",
            "w2 = 0;",
            "2:",
            "if w2 != 1 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

include!("hand/verifier_loop_latch.rs");

bpf_object!("GPL");
