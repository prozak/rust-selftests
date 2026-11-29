// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_hmul_arena.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_hmul_arena` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: uhmul64_arena_ptr shmul64_arena_ptr

use bpf_rs_core::{bpf_map, bpf_object, test_tags};

test_tags! {
    uhmul64_arena_ptr:
        __description("UHMUL64 with arena pointer dst"),
        __failure,
        __msg("UHMUL/SHMUL with arena pointers are not supported"),
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed;
    shmul64_arena_ptr:
        __description("SHMUL64 with arena pointer src"),
        __failure,
        __msg("UHMUL/SHMUL with arena pointers are not supported"),
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed;
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 1],
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_arena_ptr
extern "C" fn uhmul64_arena_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r0 = 1;",
            "r0 = addr_space_cast(r0, 0, 1);",
            ".8byte 8590000167;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shmul64_arena_ptr
extern "C" fn shmul64_arena_ptr() {
    unsafe {
        core::arch::asm!(
            "r1 = {arena} ll;",
            "r1 = 1;",
            "r1 = addr_space_cast(r1, 0, 1);",
            "r0 = 2;",
            ".8byte 135215;",
            "exit;",
            arena = sym arena,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
