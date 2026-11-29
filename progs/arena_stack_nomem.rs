// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_stack_nomem.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/arena_stack_nomem.rs
// (include!d below): take_page.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_stack_nomem` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: take_page returns_1

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object};
use core::ffi::c_void;

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 1],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut runs: i32 = 0;

extern "C" {
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_1
extern "C" fn returns_1() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = {runs} ll;",
            "r0 = 1;",
            "*(u32 *)(r1 + 0) = r0;",
            "exit;",
            runs = sym runs,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/arena_stack_nomem.rs");

bpf_object!("GPL");
