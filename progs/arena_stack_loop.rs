// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_stack_loop.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_stack_loop` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: returns_7 loop nop_loop gotox_loop

use bpf_rs_core::{bpf_map, bpf_object};

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 8],
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_7
extern "C" fn returns_7() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 34359217274;",
            ".8byte 4294492281;",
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
// BPF_NAKED: loop
extern "C" fn r#loop() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "1:",
            "if r1 == 0 goto 2f;",
            "r1 = 0;",
            "goto 1b;",
            "2:",
            "call {returns_7};",
            "exit;",
            returns_7 = sym returns_7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: nop_loop
extern "C" fn nop_loop() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "goto +0;",
            "1:",
            "if r1 == 0 goto 2f;",
            "r1 = 0;",
            "goto 1b;",
            "2:",
            "call {returns_7};",
            "exit;",
            returns_7 = sym returns_7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotox_loop
extern "C" fn gotox_loop() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".pushsection .jumptables,\"\",@progbits;",
            "jt_0:",
            ".quad first_0 - tc;",
            ".size jt_0, 8;",
            ".global jt_0;",
            ".popsection;",
            "first_0:",
            "if r1 == 0 goto 2f;",
            "r1 = 0;",
            "r2 = jt_0 ll;",
            "r2 = *(u64 *)(r2 + 0);",
            ".8byte 525;",
            "2:",
            "call {returns_7};",
            "exit;",
            returns_7 = sym returns_7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

bpf_object!("GPL");
