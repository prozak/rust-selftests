// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/pro_epilogue_arena_stack.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/pro_epilogue_arena_stack.rs
// (include!d below): syscall_prologue, syscall_epilogue, syscall_pro_epilogue, syscall_prologue_no_stack, syscall_epilogue_no_stack.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py pro_epilogue_arena_stack` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: subprog test_pro_epilogue test_prologue test_epilogue syscall_prologue syscall_epilogue syscall_pro_epilogue syscall_prologue_no_stack syscall_epilogue_no_stack

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    test_pro_epilogue:
        __success,
        __xlated("0: r6 = *(u64 *)(r1 +0)"),
        __xlated("1: r7 = *(u64 *)(r6 +0)"),
        __xlated("2: r7 += 1000"),
        __xlated("3: *(u64 *)(r6 +0) = r7"),
        __xlated("4: *(u64 *)(r10 -8) = r1"),
        __xlated("5: r2 = "),
        __xlated("7: r2 = &(void __percpu *)(r2)"),
        __xlated("..."),
        __xlated("w12 = w0"),
        __xlated("r1 = r6"),
        __xlated("if r0 != 0x0 goto pc+"),
        __xlated("r0 = 0"),
        __xlated("r1 = *(u64 *)(r10 -8)"),
        __xlated("r1 = *(u64 *)(r1 +0)"),
        __xlated("r6 = *(u64 *)(r1 +0)"),
        __xlated("r6 += 10000"),
        __xlated("*(u64 *)(r1 +0) = r6"),
        __xlated("r0 = r6"),
        __xlated("r0 *= 2"),
        __xlated("exit"),
        __xlated("..."),
        __xlated("w12 += 16"),
        __xlated("*(u64 *)(r12 -8) = 10"),
        __xlated("..."),
        __xlated("call pc+"),
        __xlated("w12 += -16"),
        __xlated("if w12 & 0x10 goto pc+5"),
        __xlated("..."),
        __xlated("*(u64 *)(r2 +0) = 0"),
        __xlated("gotol pc-"),
        __xlated("..."),
        __xlated("r0 = r6"),
        __xlated("gotol pc-");
    test_prologue:
        __success;
    test_epilogue:
        __success;
    syscall_prologue:
        __retval("1001");
    syscall_epilogue:
        __retval("20002");
    syscall_pro_epilogue:
        __retval("22022");
    syscall_prologue_no_stack:
        __retval("1000");
    syscall_epilogue_no_stack:
        __retval("20000");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
/// The C's struct_ops map value: the kernel's struct of this name.
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
struct bpf_testmod_st_ops {
    test_prologue: extern "C" fn() -> i32,
    test_epilogue: extern "C" fn() -> i32,
    test_pro_epilogue: extern "C" fn() -> i32,
    owner: *const c_void,
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 1],
    }
}

#[link_section = ".struct_ops.link"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pro_epilogue_arena_stack: bpf_testmod_st_ops = bpf_testmod_st_ops { test_prologue: test_prologue, test_epilogue: test_epilogue, test_pro_epilogue: test_pro_epilogue, owner: core::ptr::null() };

extern "C" {
    fn bpf_kfunc_st_ops_test_prologue(a0: *mut c_void) -> i32;
    fn bpf_kfunc_st_ops_test_epilogue(a0: *mut c_void) -> i32;
    fn bpf_kfunc_st_ops_test_pro_epilogue(a0: *mut c_void) -> i32;
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog
extern "C" fn subprog(_args: *mut c_void) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 206158433287;",
            ".8byte 8589413498;",
            ".8byte 4294492281;",
            "r2 = *(u64 *)(r1 +0);",
            "r0 += r2;",
            "*(u64 *)(r1 +0) = r0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "struct_ops/test_pro_epilogue"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: test_pro_epilogue
extern "C" fn test_pro_epilogue() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 47244119162;",
            "r1 = *(u64 *)(r1 +0);",
            "r2 = *(u64 *)(r1 +0);",
            ".8byte 4294493049;",
            "r2 += r3;",
            "*(u64 *)(r1 +0) = r2;",
            "call {subprog};",
            "exit;",
            subprog = sym subprog,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "struct_ops/test_prologue"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: test_prologue
extern "C" fn test_prologue() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u64 *)(r1 +0);",
            "call {subprog};",
            "exit;",
            subprog = sym subprog,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "struct_ops/test_epilogue"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: test_epilogue
extern "C" fn test_epilogue() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = *(u64 *)(r1 +0);",
            "call {subprog};",
            "exit;",
            subprog = sym subprog,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/pro_epilogue_arena_stack.rs");

bpf_object!("GPL");
