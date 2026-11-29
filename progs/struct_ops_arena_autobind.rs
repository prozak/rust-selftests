// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/struct_ops_arena_autobind.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/struct_ops_arena_autobind.rs
// (include!d below): test_arena_cb, unrelated, trigger.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py struct_ops_arena_autobind` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: test_arena_cb unrelated trigger

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object};
use core::ffi::c_void;

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
/// The C's struct_ops map value: the kernel's struct of this name.
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
struct bpf_testmod_ops3 {
    test_1: *const c_void,
    test_2: *const c_void,
    test_arena: extern "C" fn(*mut u64) -> i32,
    test_arena_nullable: *const c_void,
    test_arena_stack: *const c_void,
    test_arena_multislot: *const c_void,
    test_arena_member: *const c_void,
    test_nullable: *const c_void,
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
static mut testmod_arena_autobind: bpf_testmod_ops3 = bpf_testmod_ops3 { test_1: core::ptr::null(), test_2: core::ptr::null(), test_arena: test_arena_cb, test_arena_nullable: core::ptr::null(), test_arena_stack: core::ptr::null(), test_arena_multislot: core::ptr::null(), test_arena_member: core::ptr::null(), test_nullable: core::ptr::null() };

extern "C" {
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
    fn bpf_testmod_ops3_call_test_arena(a0: *mut c_void) -> i32;
    fn bpf_arena_free_pages(a0: *mut c_void, a1: *mut c_void, a2: u32);
}

include!("hand/struct_ops_arena_autobind.rs");

bpf_object!("GPL");
