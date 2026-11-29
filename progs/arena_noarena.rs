// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_noarena.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/arena_noarena.rs
// (include!d below): arena_arg_no_arena.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_noarena` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: arena_arg_no_arena r12_no_arena

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    arena_arg_no_arena:
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("arena pointer requires a program with an associated arena");
    r12_no_arena:
        __arch_x86_64,
        __arch_arm64,
        __description("arena stack: no arena"),
        __failure,
        __msg("R12 can only be used in a program that has an associated arena");
}

extern "C" {
    fn bpf_kfunc_arena_arg_test(a0: *mut c_void) -> u64;
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: r12_no_arena
extern "C" fn r12_no_arena() {
    unsafe {
        core::arch::asm!(
            ".8byte 0xc1bf;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/arena_noarena.rs");

bpf_object!("GPL");
