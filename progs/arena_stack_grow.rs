// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_stack_grow.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/arena_stack_grow.rs
// (include!d below): is_freed, wait_for_worker.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_stack_grow` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: small_cb small inner_cb outer_cb big after_free is_freed wait_for_worker

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object};
use core::ffi::c_void;

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 4096],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut frame: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut nest: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut freed: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut waited: i32 = 0;

#[no_mangle]
#[inline(never)]
// BPF_NAKED: small_cb
extern "C" fn small_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: small
extern "C" fn small() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 1;",
            "r2 = {small_cb} ll;",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "r0 = 0;",
            "exit;",
            small_cb = sym small_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: inner_cb
extern "C" fn inner_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 12883856506;",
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
// BPF_NAKED: outer_cb
extern "C" fn outer_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 17592186047495;",
            ".8byte 8321502330;",
            "r1 = 1;",
            "r2 = {inner_cb} ll;",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            ".8byte 4026581369;",
            "r2 = {frame} ll;",
            "*(u64 *)(r2 + 0) = r1;",
            "r0 = 0;",
            "exit;",
            frame = sym frame,
            inner_cb = sym inner_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: big
extern "C" fn big() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = {nest} ll;",
            "r1 = *(u32 *)(r1 + 0);",
            "if r1 == 0 goto 1f;",
            "r1 = 1;",
            "r2 = {outer_cb} ll;",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "1:",
            "r0 = 0;",
            "exit;",
            nest = sym nest,
            outer_cb = sym outer_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "fexit/arena_free_worker"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: after_free
extern "C" fn after_free() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = {freed} ll;",
            "r2 = 1;",
            "*(u32 *)(r1 + 0) = r2;",
            "r0 = 0;",
            "exit;",
            freed = sym freed,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/arena_stack_grow.rs");

bpf_object!("GPL");
