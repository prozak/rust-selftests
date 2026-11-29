// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_callx_dead_cb.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_callx_dead_cb` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: live_func dead_cb loop_with_dead_callback

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    loop_with_dead_callback:
        __success,
        __retval("3");
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: live_func
extern "C" fn live_func() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 3;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: dead_cb
extern "C" fn dead_cb() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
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
// BPF_NAKED: loop_with_dead_callback
extern "C" fn loop_with_dead_callback() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "funcs_0:",
            ".quad {live_func};",
            ".quad {dead_cb};",
            ".type funcs_0, @object;",
            ".size funcs_0, .-funcs_0;",
            ".popsection;",
            "r6 = funcs_0 ll;",
            "r1 = 0;",
            "r2 = *(u64 *)(r6 + 8);",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "r2 = *(u64 *)(r6 + 0);",
            "callx r2;",
            "exit;",
            live_func = sym live_func,
            dead_cb = sym dead_cb,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
