// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_loop_as_is.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_loop_as_is.rs
// (include!d below): inner_loop_stops_at_8.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_loop_as_is` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: two_passes bits_one_by_one unsigned_bound_moves stops_at_0 sum_two_passes sum_two_passes_bad sum_forms sum32_two_passes sum_below_max sum_below_max_nested sum_past_u32_max sum_past_s32_min largest stops_at_8 stops_at_8_bad slot_stops_at_8 counted_stops_at_8 counted_stops_at_8_bad inner_loop_stops_at_8 two_entries two_entries_bad count count_and_write two_calls two_calls_bad down_by_8 down_by_12 nothing two_walks_at_once two_walks_at_once_bad

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    two_passes:
        __description("as is: the state that ends a walk is joined with the one before"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    bits_one_by_one:
        __description("as is: known bits are not lost one by one"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    unsigned_bound_moves:
        __description("as is: a range moves and its signed bounds do not"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    stops_at_0:
        __description("as is: a number that falls stops at 0"),
        __success,
        __retval("0");
    sum_two_passes:
        __description("as is: a sum is any number at once"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    sum_two_passes_bad:
        __description("as is: a sum is any number at once, and no index"),
        __failure,
        __msg("R7 max value is outside of the allowed memory range");
    sum_forms:
        __description("as is: a sum has many forms"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    sum32_two_passes:
        __description("as is: a sum in 32 bits is any number of 32 bits at once"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    sum_below_max:
        __description("as is: a sum that a jump compares with a register is not forgotten"),
        __success,
        __retval("0");
    sum_below_max_nested:
        __description("as is: a sum that a jump of a nested loop compares with a register is not forgotten"),
        __success,
        __retval("0");
    sum_past_u32_max:
        __description("as is: a sum that gets past U32_MAX is any number"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    sum_past_s32_min:
        __description("as is: a sum that gets past S32_MIN is any number"),
        __success,
        __retval("0"),
        __log_level("1"),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    largest:
        __description("as is: the largest of numbers up to S64_MAX is not negative"),
        __success,
        __retval("0");
    stops_at_8:
        __description("as is: a jump of the loop stops a number at 8"),
        __success,
        __retval("0");
    stops_at_8_bad:
        __description("as is: a jump of the loop stops a number at 8, one byte too far"),
        __failure,
        __msg("invalid access to map value, value_size=72 off=72 size=1");
    slot_stops_at_8:
        __description("as is: a jump of the loop stops a number in a stack slot at 8"),
        __success,
        __retval("0");
    counted_stops_at_8:
        __description("as is: a jump of a counted loop stops a number at 8"),
        __success,
        __retval("0"),
        __xlated("..."),
        __xlated("r8 += 1"),
        __xlated("if r8 < 0x186a0 goto pc-{{[0-9]+}}");
    counted_stops_at_8_bad:
        __description("as is: a jump of a counted loop stops a number at 8, one byte too far"),
        __failure,
        __msg("invalid access to map value, value_size=72 off=72 size=1");
    inner_loop_stops_at_8:
        __description("as is: a jump of the inner loop stops a number at 8"),
        __success,
        __retval("0");
    two_entries:
        __description("as is: what comes around a loop is for the state that it comes from"),
        __success,
        __retval("0");
    two_entries_bad:
        __description("as is: what comes around a loop is for the state that it comes from, the loop writes"),
        __failure,
        __msg("R5 !read_ok");
    two_calls:
        __description("as is: what a callback comes back with is for the state that it comes from"),
        __success,
        __retval("0");
    two_calls_bad:
        __description("as is: what a callback comes back with is for the state that it comes from, it writes"),
        __failure,
        __msg("R5 !read_ok");
    down_by_8:
        __description("as is: down by 8 bytes, left at -8"),
        __success,
        __retval("0");
    down_by_12:
        __description("as is: down by 12 bytes, left at -8"),
        __failure,
        __msg("min value is negative");
    two_walks_at_once:
        __description("as is: two walks begin at the same time"),
        __success,
        __retval("0");
    two_walks_at_once_bad:
        __description("as is: two walks begin at the same time, the register is not set"),
        __failure,
        __msg("R6 !read_ok");
}

bpf_map! {
    map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const [u64; 9],
    }
}

extern "C" {
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_passes
extern "C" fn two_passes() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "1:",
            "r6 += 3;",
            "r1 = *(u32 *)(r7 + 0);",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 8);",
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
// BPF_NAKED: bits_one_by_one
extern "C" fn bits_one_by_one() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = *(u64 *)(r7 + 0);",
            "r6 &= 1;",
            "r6 <<= 62;",
            "r8 = 1;",
            "r8 <<= 62;",
            "1:",
            "r1 = r6;",
            "r1 >>= 1;",
            "r6 |= r1;",
            "if r6 > r8 goto 9f;",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 != 0 goto 1b;",
            "r6 >>= 60;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: unsigned_bound_moves
extern "C" fn unsigned_bound_moves() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = *(u64 *)(r7 + 0);",
            "if r6 < 1000000 goto 9f;",
            "1:",
            "if r6 == 0 goto 2f;",
            "r1 = *(u64 *)(r7 + 16);",
            "if r1 != 0 goto 2f;",
            "r6 += -1;",
            "2:",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 != 0 goto 1b;",
            "r6 &= 7;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: stops_at_0
extern "C" fn stops_at_0() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 3;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 3f;",
            "if r1 == 1 goto 2f;",
            "if r7 == 0 goto 2f;",
            "r7 += -1;",
            "2:",
            "goto 1b;",
            "3:",
            "r7 &= 63;",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 68);",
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
// BPF_NAKED: sum_two_passes
extern "C" fn sum_two_passes() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 196837;",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 += r1;",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_two_passes_bad
extern "C" fn sum_two_passes_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 196837;",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 += r1;",
            "if r1 != 0 goto 1b;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_forms
extern "C" fn sum_forms() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 524517;",
            "r1 = *(u8 *)(r7 + 0);",
            "r2 = r1;",
            "r2 += r6;",
            "r6 = r2;",
            "r6 += r1;",
            "if r1 == 3 goto +1;",
            "r9 -= r1;",
            "if r1 != 0 goto 1b;",
            "r6 += r9;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum32_two_passes
extern "C" fn sum32_two_passes() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 196837;",
            "r1 = *(u8 *)(r7 + 0);",
            "w6 += w1;",
            "if r1 != 0 goto 1b;",
            "if w6 > 63 goto 9f;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_below_max
extern "C" fn sum_below_max() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 458981;",
            "if r6 s>= r8 goto 9f;",
            "r2 = r7;",
            "r2 += r6;",
            "r0 = *(u8 *)(r2 + 0);",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 += r1;",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_below_max_nested
extern "C" fn sum_below_max_nested() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 524517;",
            "2:",
            "if r6 s>= r8 goto 9f;",
            "r2 = r7;",
            "r2 += r6;",
            "r0 = *(u8 *)(r2 + 0);",
            "if r0 != 0 goto 2b;",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 += r1;",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_past_u32_max
extern "C" fn sum_past_u32_max() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 262373;",
            "if r6 == 77 goto +0;",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 += r1;",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: sum_past_s32_min
extern "C" fn sum_past_s32_min() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 262373;",
            "if r6 == 77 goto +0;",
            "r1 = *(u8 *)(r7 + 0);",
            "r6 -= r1;",
            "if r1 != 0 goto 1b;",
            "r6 &= 63;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: largest
extern "C" fn largest() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r9 = 0;",
            "r8 = *(u64 *)(r7 + 8);",
            "if r8 s> 64 goto 9f;",
            "1:",
            ".8byte 393445;",
            "r2 = *(u64 *)(r7 + 8);",
            "r2 >>= 1;",
            "if r2 <= r6 goto +1;",
            "r6 = r2;",
            "r1 = *(u8 *)(r7 + 0);",
            "if r1 != 0 goto 1b;",
            "if r6 s> 63 goto 9f;",
            "r7 += r6;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: stops_at_8
extern "C" fn stops_at_8() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 0;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 3f;",
            "if r1 == 1 goto 2f;",
            "if r7 >= 8 goto 2f;",
            "r7 += 1;",
            "2:",
            "goto 1b;",
            "3:",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 63);",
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
// BPF_NAKED: stops_at_8_bad
extern "C" fn stops_at_8_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 0;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 3f;",
            "if r1 == 1 goto 2f;",
            "if r7 >= 8 goto 2f;",
            "r7 += 1;",
            "2:",
            "goto 1b;",
            "3:",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 64);",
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
// BPF_NAKED: slot_stops_at_8
extern "C" fn slot_stops_at_8() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 0;",
            "*(u32 *)(r10 - 16) = r7;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 0 goto 3f;",
            "if r1 == 1 goto 2f;",
            "r7 = *(u32 *)(r10 - 16);",
            "if r7 >= 8 goto 2f;",
            "r7 += 1;",
            "*(u32 *)(r10 - 16) = r7;",
            "2:",
            "goto 1b;",
            "3:",
            "r7 = *(u32 *)(r10 - 16);",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 63);",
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
// BPF_NAKED: counted_stops_at_8
extern "C" fn counted_stops_at_8() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 1 goto 2f;",
            "if r7 >= 8 goto 2f;",
            "r7 += 1;",
            "2:",
            "r8 += 1;",
            "if r8 < 100000 goto 1b;",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 63);",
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
// BPF_NAKED: counted_stops_at_8_bad
extern "C" fn counted_stops_at_8_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r6 = r0;",
            "if r0 == 0 goto 9f;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = *(u64 *)(r6 + 0);",
            "if r1 == 1 goto 2f;",
            "if r7 >= 8 goto 2f;",
            "r7 += 1;",
            "2:",
            "r8 += 1;",
            "if r8 < 100000 goto 1b;",
            "r6 += r7;",
            "r0 = *(u8 *)(r6 + 64);",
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
// BPF_NAKED: two_entries
extern "C" fn two_entries() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r8 = 0;",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 == 0 goto 1f;",
            "r6 = 8;",
            "1:",
            ".8byte 262373;",
            "r8 += 3;",
            "r1 = r8;",
            "r1 = *(u64 *)(r7 + 0);",
            "if r1 != 0 goto 1b;",
            "if r6 == 0 goto 2f;",
            "if r6 == 8 goto 2f;",
            "r0 = r5;",
            "2:",
            "r8 &= 7;",
            "r7 += r8;",
            "r0 = *(u8 *)(r7 + 0);",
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
// BPF_NAKED: two_entries_bad
extern "C" fn two_entries_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = 0;",
            "r8 = 0;",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 == 0 goto 1f;",
            "r6 = 8;",
            "1:",
            ".8byte 262373;",
            "r8 += 3;",
            "r6 = r8;",
            "r1 = *(u64 *)(r7 + 0);",
            "if r1 != 0 goto 1b;",
            "if r6 == 0 goto 2f;",
            "if r6 == 8 goto 2f;",
            "r0 = r5;",
            "2:",
            "r8 &= 7;",
            "r7 += r8;",
            "r0 = *(u8 *)(r7 + 0);",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: count
extern "C" fn count() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u64 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r2 + 0) = r1;",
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
// BPF_NAKED: count_and_write
extern "C" fn count_and_write() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u64 *)(r2 + 0);",
            "r1 += 1;",
            "*(u64 *)(r2 + 0) = r1;",
            "*(u64 *)(r2 + 8) = r1;",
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
// BPF_NAKED: two_calls
extern "C" fn two_calls() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 == 0 goto 1f;",
            "r1 = 8;",
            "*(u64 *)(r10 - 8) = r1;",
            "1:",
            "r1 = 100;",
            "r2 = {count} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "r6 = *(u64 *)(r10 - 8);",
            "if r6 == 0 goto 9f;",
            "if r6 == 8 goto 9f;",
            "r0 = r5;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            count = sym count,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_calls_bad
extern "C" fn two_calls_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = *(u64 *)(r7 + 8);",
            "if r1 == 0 goto 1f;",
            "r1 = 8;",
            "*(u64 *)(r10 - 8) = r1;",
            "1:",
            "r1 = 100;",
            "r2 = {count_and_write} ll;",
            "r3 = r10;",
            "r3 += -16;",
            "r4 = 0;",
            "call 181;",
            "r6 = *(u64 *)(r10 - 8);",
            "if r6 == 0 goto 9f;",
            "if r6 == 8 goto 9f;",
            "r0 = r5;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            count_and_write = sym count_and_write,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: down_by_8
extern "C" fn down_by_8() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = *(u32 *)(r7 + 64);",
            "if r6 > 7 goto 9f;",
            "r6 <<= 3;",
            "1:",
            "r2 = r7;",
            "r2 += r6;",
            "r0 = *(u64 *)(r2 + 0);",
            "r6 += -8;",
            "if r6 != -8 goto 1b;",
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
// BPF_NAKED: down_by_12
extern "C" fn down_by_12() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r7 = r0;",
            "if r0 == 0 goto 9f;",
            "r6 = *(u32 *)(r7 + 64);",
            "if r6 > 7 goto 9f;",
            "r6 <<= 3;",
            "1:",
            "r2 = r7;",
            "r2 += r6;",
            "r0 = *(u64 *)(r2 + 0);",
            "r6 += -12;",
            "if r6 != -8 goto 1b;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: nothing
extern "C" fn nothing() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_walks_at_once
extern "C" fn two_walks_at_once() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r8 = r0;",
            "if r0 == 0 goto 9f;",
            "r9 = 0;",
            "r1 = *(u32 *)(r8 + 0);",
            "if r1 != 0 goto 1f;",
            "r7 = 0;",
            "goto 2f;",
            "1:",
            "r6 = 7;",
            "r7 = 1;",
            "2:",
            "call {nothing};",
            "3:",
            "r1 = *(u32 *)(r8 + 0);",
            "if r1 == 3 goto +1;",
            "r9 += 1;",
            "if r9 > 7 goto 4f;",
            "if r1 == 1 goto 3b;",
            "if r1 != 2 goto 3b;",
            "4:",
            "if r7 == 0 goto 9f;",
            "r0 = r6;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            nothing = sym nothing,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_walks_at_once_bad
extern "C" fn two_walks_at_once_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {map} ll;",
            "call 1;",
            "r8 = r0;",
            "if r0 == 0 goto 9f;",
            "r9 = 0;",
            "r1 = *(u32 *)(r8 + 0);",
            "if r1 != 0 goto 1f;",
            "r7 = 0;",
            "goto 2f;",
            "1:",
            "r6 = 7;",
            "r7 = 1;",
            "2:",
            "call {nothing};",
            "3:",
            "r1 = *(u32 *)(r8 + 0);",
            "if r1 == 3 goto +1;",
            "r9 += 1;",
            "if r9 > 7 goto 4f;",
            "if r1 == 1 goto 3b;",
            "if r1 != 2 goto 3b;",
            "4:",
            "if r7 != 0 goto 9f;",
            "r0 = r6;",
            "exit;",
            "9:",
            "r0 = 0;",
            "exit;",
            map = sym map,
            nothing = sym nothing,
            options(nostack)
        );
    }
}

include!("hand/verifier_loop_as_is.rs");

bpf_object!("GPL");
