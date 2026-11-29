// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_calls_in_a_row.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_calls_in_a_row.rs
// (include!d below): use, many_sites_gap, inc, inc_two_times.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_calls_in_a_row` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: use many_sites_gap inc inc_two_times four_at_0_to_3 four_at_10_to_13 arg_is_linked arg_is_linked_bad three_kinds three_calls_wait three_calls_wait_bad_1 three_calls_in_a_row three_calls_in_a_row_bad_2

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    many_sites_gap:
        __description("20 calls in a row, a number that a jump tests"),
        __success;
    inc_two_times:
        __description("x = inc(x), two times in a row"),
        __success,
        __retval("2");
    arg_is_linked:
        __description("the argument is linked to a register of the caller"),
        __success;
    arg_is_linked_bad:
        __description("the argument is linked to a register of the caller, out of bounds"),
        __failure,
        __msg("invalid access to map value, value_size=4 off=10 size=1");
    three_calls_wait:
        __description("three calls wait, their states meet in two steps"),
        __success,
        __retval("10");
    three_calls_wait_bad_1:
        __description("three calls wait, their states meet in two steps, the first one gets 7"),
        __failure,
        __msg("invalid access to map value, value_size=4 off=7 size=1");
    three_calls_in_a_row:
        __description("three calls in a row, their states meet in two steps"),
        __success,
        __retval("35");
    three_calls_in_a_row_bad_2:
        __description("three calls in a row, the second one gets 6"),
        __failure,
        __msg("invalid access to map value, value_size=4 off=6 size=1");
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut sel: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut arr: [i8; 64] = [0; 64];

#[link_section = ".data.four"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut four: [i8; 4] = [10, 11, 12, 13];

#[no_mangle]
#[inline(never)]
// BPF_NAKED: four_at_0_to_3
extern "C" fn four_at_0_to_3() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r2 = r1;",
            "r2 += 4;",
            "r0 = 0;",
            "if r1 < 6 goto 1f;",
            "if r1 > 9 goto 1f;",
            "r3 = {four} ll;",
            "r3 += r2;",
            "r0 = *(u8 *)(r3 - 10);",
            "1:",
            "exit;",
            four = sym four,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: four_at_10_to_13
extern "C" fn four_at_10_to_13() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r2 = r1;",
            "r2 += 4;",
            "r0 = 0;",
            "if r1 < 6 goto 1f;",
            "if r1 > 9 goto 1f;",
            "r3 = {four} ll;",
            "r3 += r2;",
            "r0 = *(u8 *)(r3 + 0);",
            "1:",
            "exit;",
            four = sym four,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arg_is_linked
extern "C" fn arg_is_linked() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = r6;",
            "r1 += 10;",
            "call {four_at_0_to_3};",
            "r0 += r6;",
            "exit;",
            four_at_0_to_3 = sym four_at_0_to_3,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arg_is_linked_bad
extern "C" fn arg_is_linked_bad() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = r6;",
            "r1 += 10;",
            "call {four_at_10_to_13};",
            "r0 += r6;",
            "exit;",
            four_at_10_to_13 = sym four_at_10_to_13,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_kinds
extern "C" fn three_kinds() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 == 5 goto 2f;",
            "if r1 == 3 goto 1f;",
            "r2 += 1;",
            "1:",
            "r2 += 2;",
            "2:",
            "r0 = r2;",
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
// BPF_NAKED: three_calls_wait
extern "C" fn three_calls_wait() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "if r6 == 1 goto 1f;",
            "if r6 == 3 goto 3f;",
            "r1 = 5;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "1:",
            "r1 = 1;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "3:",
            "r1 = 3;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            four = sym four,
            three_kinds = sym three_kinds,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_calls_wait_bad_1
extern "C" fn three_calls_wait_bad_1() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "if r6 == 1 goto 1f;",
            "if r6 == 3 goto 3f;",
            "r1 = 5;",
            "r2 = 0;",
            "call {three_kinds};",
            "exit;",
            "1:",
            "r1 = 1;",
            "r2 = 4;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "3:",
            "r1 = 3;",
            "r2 = 0;",
            "call {three_kinds};",
            "exit;",
            four = sym four,
            three_kinds = sym three_kinds,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_calls_in_a_row
extern "C" fn three_calls_in_a_row() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r1 = 1;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += r0;",
            "r1 = 3;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += r0;",
            "r1 = 5;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += r0;",
            "r0 = r6;",
            "exit;",
            four = sym four,
            three_kinds = sym three_kinds,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_calls_in_a_row_bad_2
extern "C" fn three_calls_in_a_row_bad_2() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "r1 = 1;",
            "r2 = 0;",
            "call {three_kinds};",
            "r1 = 3;",
            "r2 = 4;",
            "call {three_kinds};",
            "r1 = {four} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "r6 += r0;",
            "r1 = 5;",
            "r2 = 0;",
            "call {three_kinds};",
            "r0 = r6;",
            "exit;",
            four = sym four,
            three_kinds = sym three_kinds,
            options(nostack)
        );
    }
}

include!("hand/verifier_calls_in_a_row.rs");

bpf_object!("GPL");
