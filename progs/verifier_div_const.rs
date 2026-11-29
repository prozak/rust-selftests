// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_div_const.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_div_const` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: udiv_shifted udiv udiv_add umod umod_kept sdiv sdiv_add sdiv_sub smod_kept

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    udiv_shifted:
        __description("udiv by 1000000000 shifts the dividend first"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r0 >>= 9"),
        __xlated("2: r13 = 0x44b82fa09b5a53"),
        __xlated("4: r0 uh*= r13"),
        __xlated("5: r0 >>= 11"),
        __xlated("6: exit");
    udiv:
        __description("udiv by 1000000"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x431bde82d7b634db"),
        __xlated("3: r0 uh*= r13"),
        __xlated("4: r0 >>= 18"),
        __xlated("5: exit");
    udiv_add:
        __description("udiv by 7 takes the add sequence"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x2492492492492493"),
        __xlated("3: r13 uh*= r0"),
        __xlated("4: r0 -= r13"),
        __xlated("5: r0 >>= 1"),
        __xlated("6: r0 += r13"),
        __xlated("7: r0 >>= 2"),
        __xlated("8: exit");
    umod:
        __description("umod by 1000000"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x431bde82d7b634db"),
        __xlated("3: r13 uh*= r0"),
        __xlated("4: r13 >>= 18"),
        __xlated("5: r13 *= 1000000"),
        __xlated("6: r0 -= r13"),
        __xlated("7: exit");
    umod_kept:
        __description("umod by 1000 keeps the division"),
        __success,
        __xlated("..."),
        __xlated("1: r0 %= 1000"),
        __xlated("2: exit");
    sdiv:
        __description("sdiv by 10"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x6666666666666667"),
        __xlated("3: r13 sh*= r0"),
        __xlated("4: r13 s>>= 2"),
        __xlated("5: r0 = r13"),
        __xlated("6: r0 >>= 63"),
        __xlated("7: r0 += r13"),
        __xlated("8: exit");
    sdiv_add:
        __description("sdiv by 2 adds the dividend"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x8000000000000001"),
        __xlated("3: r13 sh*= r0"),
        __xlated("4: r13 += r0"),
        __xlated("5: r0 = r13"),
        __xlated("6: r0 >>= 63"),
        __xlated("7: r0 += r13"),
        __xlated("8: exit");
    sdiv_sub:
        __description("sdiv by -3 subtracts the dividend"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __load_if_JITed,
        __xlated("..."),
        __xlated("1: r13 = 0x5555555555555555"),
        __xlated("3: r13 sh*= r0"),
        __xlated("4: r13 -= r0"),
        __xlated("5: r13 s>>= 1"),
        __xlated("6: r0 = r13"),
        __xlated("7: r0 >>= 63"),
        __xlated("8: r0 += r13"),
        __xlated("9: exit");
    smod_kept:
        __description("smod by 10 keeps the division"),
        __success,
        __xlated("..."),
        __xlated("1: r0 s%= 10"),
        __xlated("2: exit");
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: udiv_shifted
extern "C" fn udiv_shifted() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 /= 1000000000;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: udiv
extern "C" fn udiv() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 /= 1000000;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: udiv_add
extern "C" fn udiv_add() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 /= 7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: umod
extern "C" fn umod() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 %= 1000000;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: umod_kept
extern "C" fn umod_kept() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 %= 1000;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sdiv
extern "C" fn sdiv() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 s/= 10;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sdiv_add
extern "C" fn sdiv_add() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 s/= 2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sdiv_sub
extern "C" fn sdiv_sub() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 s/= -3;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: smod_kept
extern "C" fn smod_kept() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 s%= 10;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
