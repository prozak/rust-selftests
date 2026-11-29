// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_alu_range.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_alu_range` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: rsh rsh_max lsh lsh32_max lsh_overflow lsh32_overflow arsh arsh_max div div32_min div_by_zero mod mod_max mod_same mod32_by_zero not_known rsh_64

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    rsh:
        __description("alu range: [128, 255] >> [2, 5]"),
        __success,
        __log_level("2"),
        __msg("r7 >>= r6 {{.*}} R7=scalar(smin=umin=smin32=umin32=4,smax=umax=smax32=umax32=63,var_off=(0x0; 0x3f))"),
        __msg("w8 >>= w6 {{.*}} R8=scalar(smin=umin=smin32=umin32=4,smax=umax=smax32=umax32=63,var_off=(0x0; 0x3f))");
    rsh_max:
        __description("alu range: 255 >> 2 is 63"),
        __failure,
        __msg("invalid read from stack");
    lsh:
        __description("alu range: [3, 10] << [1, 4]"),
        __success,
        __log_level("2"),
        __msg("r7 <<= r6 {{.*}} R7=scalar(smin=umin=smin32=umin32=6,smax=umax=smax32=umax32=160,var_off=(0x0; 0xfe))"),
        __msg("w8 <<= w6 {{.*}} R8=scalar(smin=umin=smin32=umin32=6,smax=umax=smax32=umax32=160,var_off=(0x0; 0xfe))");
    lsh32_max:
        __description("alu range: 10 << 4 is 160, 32 bits"),
        __failure,
        __msg("invalid read from stack");
    lsh_overflow:
        __description("alu range: 4 << 62 is 0"),
        __failure,
        __msg("invalid read from stack");
    lsh32_overflow:
        __description("alu range: 4 << 30 is 0, 32 bits"),
        __failure,
        __msg("invalid read from stack");
    arsh:
        __description("alu range: [-128, -65] s>> [2, 5], [-128, 127] s>> [2, 5]"),
        __success,
        __log_level("2"),
        __msg("r7 s>>= r6 {{.*}} R7=scalar(smin=smin32=-32,smax=smax32=-3,"),
        __msg("w8 s>>= w6 {{.*}} R8=scalar(smin=0,smax=umax=0xffffffff,smin32=-32,smax32=31,");
    arsh_max:
        __description("alu range: -65 s>> 5 is -3"),
        __failure,
        __msg("invalid read from stack");
    div:
        __description("alu range: [128, 255] / [2, 5], [128, 255] / [0, 3]"),
        __success,
        __log_level("2"),
        __msg("r7 /= r6 {{.*}} R7=scalar(smin=umin=smin32=umin32=25,smax=umax=smax32=umax32=127,var_off=(0x0; 0x7f))"),
        __msg("w8 /= w6 {{.*}} R8=scalar(smin=umin=smin32=umin32=25,smax=umax=smax32=umax32=127,var_off=(0x0; 0x7f))"),
        __msg("r9 /= r6 {{.*}} R9=scalar(smin=smin32=0,smax=umax=smax32=umax32=255,var_off=(0x0; 0xff))");
    div32_min:
        __description("alu range: 128 / 5 is 25, 32 bits"),
        __failure,
        __msg("invalid read from stack");
    div_by_zero:
        __description("alu range: x / 0 is 0"),
        __failure,
        __msg("invalid read from stack");
    mod:
        __description("alu range: [128, 255] % [2, 5], [128, 255] % [256, 259], [128, 255] % [0, 3]"),
        __success,
        __log_level("2"),
        __msg("r7 %= r6 {{.*}} R7=scalar(smin=smin32=0,smax=umax=smax32=umax32=4,var_off=(0x0; 0x7))"),
        __msg("w8 %= w6 {{.*}} R8=scalar(smin=smin32=0,smax=umax=smax32=umax32=4,var_off=(0x0; 0x7))"),
        __msg("r9 %= r6 {{.*}} R9=scalar(smin=umin=smin32=umin32=128,smax=umax=smax32=umax32=255,var_off=(0x80; 0x7f))"),
        __msg("w9 %= w6 {{.*}} R9=scalar(smin=smin32=0,smax=umax=smax32=umax32=255,var_off=(0x0; 0xff))");
    mod_max:
        __description("alu range: 129 % 5 is 4"),
        __failure,
        __msg("invalid read from stack");
    mod_same:
        __description("alu range: 255 % 255 is 0"),
        __failure,
        __msg("invalid read from stack");
    mod32_by_zero:
        __description("alu range: x % 0 is x, 32 bits"),
        __failure,
        __msg("invalid read from stack");
    not_known:
        __description("alu range: not known: a count of 64 or 32, a signed division"),
        __success,
        __log_level("2"),
        __msg("r7 >>= r6 {{.*}} R7=scalar()"),
        __msg("w8 >>= w6 {{.*}} R8=scalar()"),
        __msg("r7 s/= r6 {{.*}} R7=scalar()"),
        __msg("w8 s%= w6 {{.*}} R8=scalar()");
    rsh_64:
        __description("alu range: x >> 64 is x"),
        __failure,
        __msg("invalid read from stack");
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh
extern "C" fn rsh() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 >>= r6;",
            "w8 >>= w6;",
            "if r7 >= 4 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if r7 <= 63 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 >= 4 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 <= 63 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh_max
extern "C" fn rsh_max() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 >>= r6;",
            "if r7 <= 62 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh
extern "C" fn lsh() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 1;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 7;",
            "r7 += 3;",
            "r8 = r7;",
            "r7 <<= r6;",
            "w8 <<= w6;",
            "if r7 >= 6 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if r7 <= 160 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 >= 6 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 <= 160 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh32_max
extern "C" fn lsh32_max() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 1;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 7;",
            "r7 += 3;",
            "r8 = r7;",
            "w7 <<= w6;",
            "if w7 <= 159 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh_overflow
extern "C" fn lsh_overflow() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 59;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 1;",
            "r7 += 4;",
            "r8 = r7;",
            "r7 <<= r6;",
            "if r7 != 0 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: lsh32_overflow
extern "C" fn lsh32_overflow() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 27;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 1;",
            "r7 += 4;",
            "r8 = r7;",
            "w7 <<= w6;",
            "if w7 != 0 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh
extern "C" fn arsh() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 63;",
            "r7 += -128;",
            "r8 = r7;",
            "r7 s>>= r6;",
            "if r7 s>= -32 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if r7 s<= -3 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "call 7;",
            "r8 = r0;",
            "r8 &= 255;",
            "r8 += -128;",
            "w8 s>>= w6;",
            "if w8 s>= -32 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 s<= 31 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: arsh_max
extern "C" fn arsh_max() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 63;",
            "r7 += -128;",
            "r8 = r7;",
            "r7 s>>= r6;",
            "if r7 s<= -4 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: div
extern "C" fn div() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r9 = r7;",
            "r7 /= r6;",
            "w8 /= w6;",
            "if r7 >= 25 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if r7 <= 127 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 >= 25 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 <= 127 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r6 += -2;",
            "r9 /= r6;",
            "if r9 <= 255 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: div32_min
extern "C" fn div32_min() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "w7 /= w6;",
            "if w7 >= 26 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: div_by_zero
extern "C" fn div_by_zero() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 /= r6;",
            "if r7 >= 42 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod
extern "C" fn r#mod() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r9 = r7;",
            "r7 %= r6;",
            "w8 %= w6;",
            "if r7 <= 4 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if w8 <= 4 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r6 += 254;",
            "r9 %= r6;",
            "if r9 >= 128 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "if r9 <= 255 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r6 += -256;",
            "w9 %= w6;",
            "if w9 <= 255 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod_max
extern "C" fn mod_max() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 2;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 %= r6;",
            "if r7 <= 3 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod_same
extern "C" fn mod_same() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 255;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 %= r6;",
            "if r7 >= 128 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mod32_by_zero
extern "C" fn mod32_by_zero() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 3;",
            "r6 += 0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "w7 %= w6;",
            "if w7 <= 2 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: not_known
extern "C" fn not_known() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 63;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 >>= r6;",
            "r6 += -32;",
            "w8 >>= w6;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 s/= r6;",
            "w8 s%= w6;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: rsh_64
extern "C" fn rsh_64() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "r6 += 63;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 127;",
            "r7 += 128;",
            "r8 = r7;",
            "r7 >>= r6;",
            "if r7 == 0 goto +1;",
            "r0 = *(u64 *)(r10 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
