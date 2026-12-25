// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_loop_need.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_loop_need.rs
// (include!d below): call_in_a_long_loop.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_loop_need` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: stored_only jump jump_too_large value_offset value_at_plus_9 value_offset_argument times_27 value_offset_returned zero_and_times_27 value_offset_returned_in_r2 times_27_there stored_for_the_caller stack_offset times_9 stack_offset_returned constant_argument arena_address base_of_a_load pointer deep_slot iterator_slot set_in_the_first_iteration read_in_the_first_iteration loaded_with_flag loaded_with_wrong_flag index_from_rodata index_from_rodata_too_large leftover_in_a_slot call_in_a_long_loop __kfunc_btf_root

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    stored_only:
        __description("need: a number that is only stored is not followed"),
        __success,
        __log_level("2"),
        __not_msg(")=2 loop_stack="),
        __msg("processed {{[0-9]?[0-9]?[0-9]}} insns");
    jump:
        __description("need: a jump looks at the number"),
        __success;
    jump_too_large:
        __description("need: a jump looks at the number, which is too large"),
        __failure,
        __msg("invalid read from stack");
    value_offset:
        __description("need: the number is an offset in a map value that holds numbers"),
        __success;
    value_offset_argument:
        __description("need: the number is an offset in a map value in a function"),
        __success;
    value_offset_returned:
        __description("need: what a function returns is an offset in a map value"),
        __success;
    value_offset_returned_in_r2:
        __description("need: the second half of what a function returns is an offset in a map value"),
        __success,
        __load_if_JITed;
    stored_for_the_caller:
        __description("need: a function stores the number in the stack of its caller"),
        __success;
    stack_offset:
        __description("need: the number is an offset in the stack"),
        __success;
    stack_offset_returned:
        __description("need: what a function returns is an offset in the stack"),
        __success;
    constant_argument:
        __description("need: the number is part of a size that has to be a constant"),
        __success;
    arena_address:
        __description("need: an address in arena is not followed"),
        __success,
        __log_level("2"),
        __not_msg(")=2 loop_stack=");
    base_of_a_load:
        __description("need: the base of a load is 0 in the first iteration"),
        __success;
    pointer:
        __description("need: a pointer that moves is followed"),
        __success;
    deep_slot:
        __description("need: a jump looks at a slot below fp-512"),
        __success,
        __load_if_large_stack;
    iterator_slot:
        __description("need: a slot that holds an iterator is followed"),
        __success;
    set_in_the_first_iteration:
        __description("need: what is not set at the entry is set from the second iteration on"),
        __success,
        __log_level("2"),
        __not_msg(")=2 loop_stack="),
        __msg("processed {{[0-9][0-9]}} insns");
    read_in_the_first_iteration:
        __description("need: what is not set at the entry is read in the first iteration"),
        __failure,
        __msg("R8 !read_ok");
    loaded_with_flag:
        __description("need: a short loop is walked for the flag that goes with what it loads"),
        __success;
    loaded_with_wrong_flag:
        __description("need: the flag is set for a number that is too large"),
        __failure,
        __msg("invalid access to map value");
    index_from_rodata:
        __description("need: a short loop is walked for the numbers that it loads from .rodata"),
        __success;
    index_from_rodata_too_large:
        __description("need: a number from .rodata is too large"),
        __failure,
        __msg("invalid access to map value");
    leftover_in_a_slot:
        __description("need: no walk for what the loop loads if nothing looks at it"),
        __success,
        __log_level("2"),
        __not_msg(")=2 loop_stack="),
        __msg("processed {{[0-9][0-9]}} insns");
    call_in_a_long_loop:
        __description("need: a long loop carries what a call returns"),
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct pair {
    lo: u64,
    hi: u64,
}

bpf_map! {
    ringbuf {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 4096],
    }
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 1],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut vals: [u64; 8] = [0; 8];

#[no_mangle]
#[allow(non_upper_case_globals)]
static in_vals: [u8; 4] = [8, 16, 56, 255];

#[no_mangle]
#[allow(non_upper_case_globals)]
static past_vals: [u8; 4] = [8, 16, 57, 0];

extern "C" {
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stored_only
extern "C" fn stored_only() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 1000 goto 1b;",
            "*(u64 *)(r10 - 8) = r6;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump
extern "C" fn jump() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 5 goto 1b;",
            "if r6 <= 486 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump_too_large
extern "C" fn jump_too_large() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 5 goto 1b;",
            "if r6 <= 485 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: value_offset
extern "C" fn value_offset() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r1 = {vals} ll;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 9);",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: value_at_plus_9
extern "C" fn value_at_plus_9() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r2 = r1;",
            "r1 = {vals} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 9);",
            "exit;",
            vals = sym vals,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: value_offset_argument
extern "C" fn value_offset_argument() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r1 = r6;",
            "call {value_at_plus_9};",
            "r0 = 0;",
            "exit;",
            value_at_plus_9 = sym value_at_plus_9,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: times_27
extern "C" fn times_27() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r0 = r6;",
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
// BPF_NAKED: value_offset_returned
extern "C" fn value_offset_returned() {
    unsafe {
        core::arch::asm!(
            "call {times_27};",
            "r1 = {vals} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 9);",
            "exit;",
            vals = sym vals,
            times_27 = sym times_27,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_and_times_27
extern "C" fn zero_and_times_27() -> pair {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r0 = 0;",
            "r2 = r6;",
            "exit;",
            options(nostack, noreturn)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: value_offset_returned_in_r2
extern "C" fn value_offset_returned_in_r2() {
    unsafe {
        core::arch::asm!(
            "call {zero_and_times_27};",
            "r1 = {vals} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 9);",
            "exit;",
            vals = sym vals,
            zero_and_times_27 = sym zero_and_times_27,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: times_27_there
extern "C" fn times_27_there() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r8 = r1;",
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "*(u64 *)(r8 + 0) = r6;",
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
// BPF_NAKED: stored_for_the_caller
extern "C" fn stored_for_the_caller() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "call {times_27_there};",
            "r2 = *(u64 *)(r10 - 8);",
            "r1 = {vals} ll;",
            "r1 += r2;",
            "r0 = *(u8 *)(r1 + 9);",
            "exit;",
            vals = sym vals,
            times_27_there = sym times_27_there,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_offset
extern "C" fn stack_offset() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "*(u64 *)(r10 - 8) = r7;",
            "*(u64 *)(r10 - 16) = r7;",
            "*(u64 *)(r10 - 24) = r7;",
            "r6 = -r6;",
            "r1 = r10;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: times_9
extern "C" fn times_9() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "r0 = r6;",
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
// BPF_NAKED: stack_offset_returned
extern "C" fn stack_offset_returned() {
    unsafe {
        core::arch::asm!(
            "call {times_9};",
            "*(u64 *)(r10 - 8) = r0;",
            "*(u64 *)(r10 - 16) = r0;",
            "*(u64 *)(r10 - 24) = r0;",
            "r0 = -r0;",
            "r1 = r10;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            times_9 = sym times_9,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: constant_argument
extern "C" fn constant_argument() {
    unsafe {
        core::arch::asm!(
            "r6 = 1;",
            "r7 = 0;",
            "1:",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 2 goto 1b;",
            "r1 = {ringbuf} ll;",
            "r2 = 7;",
            "r2 += r6;",
            "r3 = 0;",
            "call 131;",
            "if r0 == 0 goto +3;",
            "r1 = r0;",
            "r2 = 0;",
            "call 133;",
            "r0 = 0;",
            "exit;",
            ringbuf = sym ringbuf,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arena_address
extern "C" fn arena_address() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r6 = 1;",
            "r7 = 0;",
            "1:",
            "r1 = addr_space_cast(r6, 0x0, 0x1);",
            "r0 = *(u64 *)(r1 + 0);",
            "r6 *= 3;",
            "r7 += 1;",
            "if r7 < 1000 goto 1b;",
            "r0 = 0;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: base_of_a_load
extern "C" fn base_of_a_load() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "r7 = 0;",
            "r8 = 0;",
            "r9 = 0;",
            "1:",
            "if r9 == 0 goto 2f;",
            "r0 = *(u64 *)(r8 + 0);",
            "2:",
            "r8 = r6;",
            "r9 = 1;",
            "r7 += 1;",
            "if r7 < 3 goto 1b;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer
extern "C" fn pointer() {
    unsafe {
        core::arch::asm!(
            "r8 = {vals} ll;",
            "r7 = 0;",
            "1:",
            "r1 = r7;",
            "r1 &= 1;",
            "r1 <<= 3;",
            "r8 += r1;",
            "r7 += 1;",
            "if r7 < 14 goto 1b;",
            "r0 = *(u64 *)(r8 + 0);",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: deep_slot
extern "C" fn deep_slot() {
    unsafe {
        core::arch::asm!(
            "r6 = 2;",
            "*(u64 *)(r10 - 520) = r6;",
            "r7 = 0;",
            "1:",
            "r6 = *(u64 *)(r10 - 520);",
            "r6 *= 3;",
            "*(u64 *)(r10 - 520) = r6;",
            "r7 += 1;",
            "if r7 < 5 goto 1b;",
            "r6 = *(u64 *)(r10 - 520);",
            "if r6 == 486 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: iterator_slot
extern "C" fn iterator_slot() {
    unsafe {
        core::arch::asm!(
            "r1 = r10;",
            "r1 += -8;",
            "r2 = 0;",
            "r3 = 3;",
            "call {bpf_iter_num_new};",
            "r7 = 0;",
            "1:",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_next};",
            "r7 += 1;",
            "if r7 < 5 goto 1b;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_iter_num_destroy};",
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
// BPF_NAKED: set_in_the_first_iteration
extern "C" fn set_in_the_first_iteration() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r7 = 0;",
            "r9 = 0;",
            "1:",
            "if r7 == 0 goto 2f;",
            "r9 += r8;",
            "2:",
            "r8 = r6;",
            "r8 ^= r7;",
            "r8 *= 3;",
            "r7 += 1;",
            "if r7 < 40 goto 1b;",
            "*(u64 *)(r10 - 8) = r9;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: read_in_the_first_iteration
extern "C" fn read_in_the_first_iteration() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r7 = 0;",
            "r9 = 0;",
            "1:",
            "if r7 == 1 goto 2f;",
            "r9 += r8;",
            "2:",
            "r8 = r6;",
            "r8 ^= r7;",
            "r8 *= 3;",
            "r7 += 1;",
            "if r7 < 40 goto 1b;",
            "*(u64 *)(r10 - 8) = r9;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loaded_with_flag
extern "C" fn loaded_with_flag() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "r7 = 0;",
            "r8 = 0;",
            "r9 = 0;",
            "1:",
            "if r9 == 0 goto 2f;",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 0);",
            "2:",
            "r8 = *(u64 *)(r6 + 0);",
            "r9 = 0;",
            "if r8 > 63 goto 3f;",
            "r9 = 1;",
            "3:",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loaded_with_wrong_flag
extern "C" fn loaded_with_wrong_flag() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "r7 = 0;",
            "r8 = 0;",
            "r9 = 0;",
            "1:",
            "if r9 == 0 goto 2f;",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 0);",
            "2:",
            "r8 = *(u64 *)(r6 + 0);",
            "r9 = 0;",
            "if r8 > 64 goto 3f;",
            "r9 = 1;",
            "3:",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_from_rodata
extern "C" fn index_from_rodata() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u64 *)(r1 + 0);",
            "r1 = {in_vals} ll;",
            "r1 += r7;",
            "r8 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            in_vals = sym in_vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_from_rodata_too_large
extern "C" fn index_from_rodata_too_large() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "r7 = 0;",
            "r8 = 0;",
            "1:",
            "r1 = r6;",
            "r1 += r8;",
            "r0 = *(u64 *)(r1 + 0);",
            "r1 = {past_vals} ll;",
            "r1 += r7;",
            "r8 = *(u8 *)(r1 + 0);",
            "r7 += 1;",
            "if r7 < 4 goto 1b;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
            past_vals = sym past_vals,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: leftover_in_a_slot
extern "C" fn leftover_in_a_slot() {
    unsafe {
        core::arch::asm!(
            "r6 = {vals} ll;",
            "*(u64 *)(r10 - 8) = r6;",
            "r7 = 0;",
            "1:",
            "if r7 >= 40 goto 2f;",
            "r1 = *(u64 *)(r6 + 0);",
            "*(u64 *)(r10 - 8) = r1;",
            "r7 += 1;",
            "goto 1b;",
            "2:",
            "r1 = *(u64 *)(r10 - 8);",
            "*(u64 *)(r6 + 0) = r1;",
            "r0 = 0;",
            "exit;",
            vals = sym vals,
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
        bpf_iter_num_new(core::ptr::null_mut(), 0, 0);
        bpf_iter_num_next(core::ptr::null_mut());
        bpf_iter_num_destroy(core::ptr::null_mut());
    }
}

include!("hand/verifier_loop_need.rs");

bpf_object!("GPL");
