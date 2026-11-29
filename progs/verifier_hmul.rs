// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_hmul.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_hmul` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: uhmul64_max_reg uhmul64_pow2_reg uhmul64_r3_dst uhmul64_pow2_imm uhmul64_neg_imm shmul64_max_reg shmul64_min_neg2_reg shmul64_neg_imm shmul64_min_imm

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    uhmul64_max_reg:
        __description("UHMUL64, U64_MAX * U64_MAX, register source"),
        __success,
        __success_unpriv,
        __retval("0");
    uhmul64_pow2_reg:
        __description("UHMUL64, (1ULL << 63) * 2, register source"),
        __success,
        __success_unpriv,
        __retval("0");
    uhmul64_r3_dst:
        __description("UHMUL64, (1ULL << 63) * 2, R3 destination"),
        __success,
        __success_unpriv,
        __retval("0");
    uhmul64_pow2_imm:
        __description("UHMUL64, (1ULL << 63) * 2, immediate source"),
        __success,
        __success_unpriv,
        __retval("0");
    uhmul64_neg_imm:
        __description("UHMUL64, (1ULL << 63) * -2, immediate source"),
        __success,
        __success_unpriv,
        __retval("0");
    shmul64_max_reg:
        __description("SHMUL64, INT64_MAX * INT64_MAX, register source"),
        __success,
        __success_unpriv,
        __retval("0");
    shmul64_min_neg2_reg:
        __description("SHMUL64, INT64_MIN * -2, register source"),
        __success,
        __success_unpriv,
        __retval("0");
    shmul64_neg_imm:
        __description("SHMUL64, 1 * -2, immediate source"),
        __success,
        __success_unpriv,
        __retval("0");
    shmul64_min_imm:
        __description("SHMUL64, INT64_MIN * 2, immediate source"),
        __success,
        __success_unpriv,
        __retval("0");
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_max_reg
extern "C" fn uhmul64_max_reg() {
    unsafe {
        core::arch::asm!(
            "r0 = -1;",
            "r1 = -1;",
            ".8byte 69679;",
            "r2 = -2;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_pow2_reg
extern "C" fn uhmul64_pow2_reg() {
    unsafe {
        core::arch::asm!(
            "r0 = 2;",
            "r1 = -9223372036854775808 ll;",
            ".8byte 65839;",
            "r0 = r1;",
            "r2 = 1;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_r3_dst
extern "C" fn uhmul64_r3_dst() {
    unsafe {
        core::arch::asm!(
            "r3 = -9223372036854775808 ll;",
            "r0 = 2;",
            ".8byte 66351;",
            "r2 = 1;",
            "r3 ^= r2;",
            "r2 = r3;",
            "r2 >>= 32;",
            "w3 |= w2;",
            "r0 = r3;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_pow2_imm
extern "C" fn uhmul64_pow2_imm() {
    unsafe {
        core::arch::asm!(
            "r0 = -9223372036854775808 ll;",
            ".8byte 8590000167;",
            "r2 = 1;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: uhmul64_neg_imm
extern "C" fn uhmul64_neg_imm() {
    unsafe {
        core::arch::asm!(
            "r0 = -9223372036854775808 ll;",
            ".8byte -8589869017;",
            "r2 = 9223372036854775807 ll;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shmul64_max_reg
extern "C" fn shmul64_max_reg() {
    unsafe {
        core::arch::asm!(
            "r0 = 9223372036854775807 ll;",
            "r1 = 9223372036854775807 ll;",
            ".8byte 135215;",
            "r2 = 4611686018427387903 ll;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shmul64_min_neg2_reg
extern "C" fn shmul64_min_neg2_reg() {
    unsafe {
        core::arch::asm!(
            "r0 = -9223372036854775808 ll;",
            "r1 = -2;",
            ".8byte 135215;",
            "r2 = 1;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shmul64_neg_imm
extern "C" fn shmul64_neg_imm() {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            ".8byte -8589803481;",
            "r2 = -1;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shmul64_min_imm
extern "C" fn shmul64_min_imm() {
    unsafe {
        core::arch::asm!(
            "r0 = -9223372036854775808 ll;",
            ".8byte 8590065703;",
            "r2 = -1;",
            "r0 ^= r2;",
            "r2 = r0;",
            "r2 >>= 32;",
            "w0 |= w2;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
