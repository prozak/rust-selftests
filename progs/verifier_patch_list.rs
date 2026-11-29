// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_patch_list.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_patch_list` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: patch_list_forward patch_list_backward patch_list_may_goto patch_list_far_jump_taken patch_list_far_jump_not_taken patch_list_far_jump_over_far_jump patch_list_far_loop patch_list_far_guard_func patch_list_far_guard patch_list_far_guard_bad_func patch_list_far_guard_bad patch_list_indirect patch_list_may_goto_gotol patch_list_ctx_behind_removed patch_list_loop_at_start patch_list_insert_in_front patch_list_never_called patch_list_nop_add1 patch_list_call_over_removed patch_list_may_goto_over_nop patch_list_goto_over_nop patch_list_goto_over_nop_and_insn patch_list_second_patch_jump

use bpf_rs_core::{bpf_object, test_tags};

test_tags! {
    patch_list_forward:
        __description("patch list: forward jumps to and over patched insns"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __xlated("0: call"),
        __xlated("1: r1 = r0"),
        __xlated("2: r0 = 7"),
        __xlated("3: if r1 > 0x5 goto pc+1"),
        __xlated("4: r0 = 9"),
        __xlated("5: if r1 != 0x0 goto pc+2"),
        __xlated("6: w0 ^= w0"),
        __xlated("7: goto pc+1"),
        __xlated("8: r0 /= r1"),
        __xlated("9: if r0 > 0x3 goto pc+4"),
        __xlated("10: if r1 != 0x0 goto pc+2"),
        __xlated("11: w0 ^= w0"),
        __xlated("12: goto pc+1"),
        __xlated("13: r0 /= r1"),
        __xlated("14: exit");
    patch_list_backward:
        __description("patch list: backward jump to a patched insn"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __xlated("0: call"),
        __xlated("1: r1 = r0"),
        __xlated("2: r2 = 0"),
        __xlated("3: if r1 != 0x0 goto pc+2"),
        __xlated("4: w0 ^= w0"),
        __xlated("5: goto pc+1"),
        __xlated("6: r0 /= r1"),
        __xlated("7: r2 += 1"),
        __xlated("8: if r2 < 0x3 goto pc-6"),
        __xlated("9: exit");
    patch_list_may_goto:
        __description("patch list: may_goto between patched insns"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __xlated("0: r0 = "),
        __xlated("2: r0 = &(void __percpu *)(r0)"),
        __xlated("3: *(u64 *)(r0 +0) = 65535"),
        __xlated("..."),
        __xlated("6: call"),
        __xlated("7: r1 = r0"),
        __xlated("8: if r1 != 0x0 goto pc+2"),
        __xlated("9: w0 ^= w0"),
        __xlated("10: goto pc+1"),
        __xlated("11: r0 /= r1"),
        __xlated("12: r2 = "),
        __xlated("14: r2 = &(void __percpu *)(r2)"),
        __xlated("15: r13 = *(u64 *)(r2 +0)"),
        __xlated("16: if r13 == 0x0 goto pc+9"),
        __xlated("..."),
        __xlated("22: if r1 != 0x0 goto pc+2"),
        __xlated("23: w0 ^= w0"),
        __xlated("24: goto pc+1"),
        __xlated("25: r0 /= r1"),
        __xlated("26: exit");
    patch_list_far_jump_taken:
        __description("patch list: far jump, taken"),
        __success,
        __retval("1"),
        __arch_x86_64,
        __arch_arm64,
        __xlated("3: if r6 == 0x0 goto pc+1"),
        __xlated("4: goto pc+1"),
        __xlated("5: gotol pc+32801");
    patch_list_far_jump_not_taken:
        __description("patch list: far jump, not taken"),
        __success,
        __retval("2");
    patch_list_far_jump_over_far_jump:
        __description("patch list: far jump over a far jump"),
        __success,
        __retval("1"),
        __arch_x86_64,
        __arch_arm64,
        __xlated("3: if r6 == 0x0 goto pc+1"),
        __xlated("4: goto pc+1"),
        __xlated("5: gotol pc+32768"),
        __xlated("6: if r6 == 0x1 goto pc+1"),
        __xlated("7: goto pc+1"),
        __xlated("8: gotol pc+32768");
    patch_list_far_loop:
        __description("patch list: far goto, far jump back, far may_goto"),
        __success,
        __retval("3");
    patch_list_far_guard:
        __success,
        __retval("9");
    patch_list_far_guard_bad:
        __failure,
        __msg("invalid access to map value");
    patch_list_indirect:
        __description("patch list: indirect jump to a patched insn"),
        __success,
        __retval("7"),
        __load_if_JITed;
    patch_list_may_goto_gotol:
        __description("patch list: backward may_goto expanded to gotol"),
        __arch_x86_64,
        __arch_arm64,
        __success,
        __xlated("12: if r6 != 0x0 goto pc-3"),
        __xlated("..."),
        __xlated("32783: if r13 == 0x0 goto pc+1"),
        __xlated("32784: goto pc+1"),
        __xlated("32785: gotol pc-32774");
    patch_list_ctx_behind_removed:
        __description("patch list: ctx access behind removed insns"),
        __success,
        __retval("50");
    patch_list_insert_in_front:
        __description("patch list: call of and jump to an insn with insns inserted in front"),
        __arch_x86_64,
        __arch_s390x,
        __arch_arm64,
        __arch_riscv64,
        __arch_loongarch,
        __success,
        __xlated("23: call pc+7"),
        __xlated("..."),
        __xlated("30: exit"),
        __xlated("31: r0 = "),
        __xlated("33: r0 = &(void __percpu *)(r0)"),
        __xlated("34: r0 = *(u64 *)(r0 +0)"),
        __xlated("35: if r0 != 0x0 goto pc+2"),
        __xlated("36: r0 = 1"),
        __xlated("37: exit"),
        __xlated("38: r1 += -1"),
        __xlated("..."),
        __xlated("49: if r1 != 0x0 goto pc-12"),
        __xlated("50: r0 = 0"),
        __xlated("51: exit");
    patch_list_call_over_removed:
        __description("patch list: call over removed and patched insns"),
        __success,
        __retval("11");
    patch_list_may_goto_over_nop:
        __description("patch list: may_goto over a nop"),
        __success,
        __xlated("0: r0 = 1"),
        __xlated("1: exit");
    patch_list_goto_over_nop:
        __description("patch list: goto over a nop"),
        __success,
        __xlated("0: r0 = *(u64 *)(r1 +0)"),
        __xlated("1: if r0 == 0x0 goto pc+0"),
        __xlated("2: r0 = 1"),
        __xlated("3: exit");
    patch_list_goto_over_nop_and_insn:
        __description("patch list: goto over a nop and an insn"),
        __success,
        __xlated("0: r0 = *(u64 *)(r1 +0)"),
        __xlated("1: if r0 == 0x0 goto pc+1"),
        __xlated("2: goto pc+1"),
        __xlated("3: r0 = 1"),
        __xlated("4: exit");
    patch_list_second_patch_jump:
        __description("patch list: second patch with a jump behind a barrier"),
        __success,
        __success_unpriv,
        __caps_unpriv("39"),
        __xlated_unpriv("nospec"),
        __xlated_unpriv("r0 = *(u64 *)(r2 +{{[0-9]+}})"),
        __xlated_unpriv("if r0 == 0x0 goto pc+1"),
        __xlated_unpriv("r0 = *(u32 *)(r0 +{{[0-9]+}})"),
        __xlated_unpriv("exit");
}

#[link_section = ".data.far"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut far_data: [i8; 8] = [0, 0, 0, 0, 0, 0, 0, 9];

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_forward
extern "C" fn patch_list_forward() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r0 = 7;",
            "if r1 > 5 goto l0_0;",
            "r0 = 9;",
            "l0_0:",
            "r0 /= r1;",
            "if r0 > 3 goto l1_0;",
            "r0 /= r1;",
            "l1_0:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_backward
extern "C" fn patch_list_backward() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r2 = 0;",
            "l0_1:",
            "r0 /= r1;",
            "r2 += 1;",
            "if r2 < 3 goto l0_1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_may_goto
extern "C" fn patch_list_may_goto() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r0 /= r1;",
            ".8byte 65765;",
            "r0 /= r1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_jump_taken
extern "C" fn patch_list_far_jump_taken() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 8);",
            "r7 = 1;",
            "r0 = 1;",
            "if r6 == 0 goto 0f;",
            ".rept 8200;",
            "r7 /= r6;",
            ".endr;",
            "r0 = 2;",
            "0:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_jump_not_taken
extern "C" fn patch_list_far_jump_not_taken() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r7 = 1;",
            "r0 = 1;",
            "if r6 == 0 goto 0f;",
            ".rept 8200;",
            "r7 /= r6;",
            ".endr;",
            "r0 = 2;",
            "0:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_jump_over_far_jump
extern "C" fn patch_list_far_jump_over_far_jump() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 8);",
            "r7 = 1;",
            "r0 = 1;",
            "if r6 == 0 goto 0f;",
            "if r6 == 1 goto 1f;",
            ".rept 8191;",
            "r7 /= r6;",
            ".endr;",
            "r0 = 2;",
            "0:",
            "r7 = 0;",
            "r0 = 1;",
            "exit;",
            "1:",
            "r0 = 3;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_loop
extern "C" fn patch_list_far_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r7 = 1;",
            "r0 = 0;",
            "goto 1f;",
            "0:",
            ".8byte 537526501;",
            ".rept 8200;",
            "r7 /= r6;",
            ".endr;",
            "r0 += 1;",
            "1:",
            "if r0 < 3 goto 0b;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_guard_func
extern "C" fn patch_list_far_guard_func() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "0:",
            "call 7;",
            "if r0 != 1 goto +1;",
            "goto 0b;",
            ".rept 33000;",
            "r3 = 0;",
            ".endr;",
            "if r0 != 2 goto +1;",
            ".8byte -141755395604474;",
            "r1 = {far_data} ll;",
            "r0 = *(u8 *)(r1 + 7);",
            "exit;",
            far_data = sym far_data,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_guard
extern "C" fn patch_list_far_guard() {
    unsafe {
        core::arch::asm!(
            "call {patch_list_far_guard_func};",
            "exit;",
            patch_list_far_guard_func = sym patch_list_far_guard_func,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_guard_bad_func
extern "C" fn patch_list_far_guard_bad_func() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "0:",
            "call 7;",
            "if r0 != 1 goto +1;",
            "goto 0b;",
            ".rept 33000;",
            "r3 = 0;",
            ".endr;",
            "if r0 != 2 goto +1;",
            ".8byte -141755395604474;",
            "r1 = {far_data} ll;",
            "r0 = *(u8 *)(r1 + 8);",
            "exit;",
            far_data = sym far_data,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_far_guard_bad
extern "C" fn patch_list_far_guard_bad() {
    unsafe {
        core::arch::asm!(
            "call {patch_list_far_guard_bad_func};",
            "exit;",
            patch_list_far_guard_bad_func = sym patch_list_far_guard_bad_func,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_indirect
extern "C" fn patch_list_indirect() {
    unsafe {
        core::arch::asm!(
            ".pushsection .jumptables,\"\",@progbits;",
            "jt0_2:",
            ".quad l1_2 - socket;",
            ".quad l0_2 - socket;",
            ".size jt0_2, 16;",
            ".global jt0_2;",
            ".popsection;",
            "r2 = *(u32 *)(r1 + 8);",
            "r2 &= 8;",
            "r3 = jt0_2 ll;",
            "r3 += r2;",
            "r3 = *(u64 *)(r3 + 0);",
            "r0 = 255;",
            ".8byte 781;",
            "l0_2:",
            "r0 /= r2;",
            "exit;",
            "l1_2:",
            "r0 = *(u32 *)(r1 + 4);",
            "r0 += 7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_may_goto_gotol
extern "C" fn patch_list_may_goto_gotol() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r6 = 0;",
            "goto 0f;",
            "1:",
            "r0 = 0;",
            "exit;",
            "0:",
            "if r6 != 0 goto 1b;",
            ".rept 8191;",
            "r0 /= r1;",
            ".endr;",
            "r2 = 0;",
            "r6 = 1;",
            ".8byte 3757900005;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_ctx_behind_removed
extern "C" fn patch_list_ctx_behind_removed() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "if r0 == 0 goto l0_3;",
            "r0 = 1;",
            "r0 = 2;",
            "l0_3:",
            "goto +0;",
            "r0 = *(u32 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_loop_at_start
extern "C" fn patch_list_loop_at_start() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "l0_4:",
            "r1 += -1;",
            ".8byte 65765;",
            "if r1 != 0 goto l0_4;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_insert_in_front
extern "C" fn patch_list_insert_in_front() {
    unsafe {
        core::arch::asm!(
            "r1 = 3;",
            "r2 = {patch_list_loop_at_start} ll;",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "exit;",
            patch_list_loop_at_start = sym patch_list_loop_at_start,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_never_called
extern "C" fn patch_list_never_called() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = 100;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_nop_add1
extern "C" fn patch_list_nop_add1() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "goto +0;",
            "r0 = r1;",
            "r0 += 1;",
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
// BPF_NAKED: patch_list_call_over_removed
extern "C" fn patch_list_call_over_removed() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "if r1 == 1 goto l0_5;",
            "call {patch_list_never_called};",
            "l0_5:",
            "goto +0;",
            "r2 = 2;",
            "r0 = 12;",
            "r0 /= r2;",
            "r6 = r0;",
            "r1 = 4;",
            "call {patch_list_nop_add1};",
            "r0 += r6;",
            "exit;",
            patch_list_never_called = sym patch_list_never_called,
            patch_list_nop_add1 = sym patch_list_nop_add1,
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_may_goto_over_nop
extern "C" fn patch_list_may_goto_over_nop() {
    unsafe {
        core::arch::asm!(
            ".8byte 65765;",
            "goto +0;",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_goto_over_nop
extern "C" fn patch_list_goto_over_nop() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 0);",
            "if r0 == 0 goto l0_6;",
            "goto l1_6;",
            "l0_6:",
            "goto +0;",
            "l1_6:",
            "r0 = 1;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_goto_over_nop_and_insn
extern "C" fn patch_list_goto_over_nop_and_insn() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 0);",
            "if r0 == 0 goto l0_7;",
            "goto l1_7;",
            "l0_7:",
            "goto +0;",
            "r0 = 1;",
            "l1_7:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: patch_list_second_patch_jump
extern "C" fn patch_list_second_patch_jump() {
    unsafe {
        core::arch::asm!(
            "r8 = 0;",
            "r8 ^= r8;",
            "r9 = 0;",
            "r9 ^= r9;",
            "r0 = 0;",
            "r2 = r1;",
            "if r8 != 0 goto l1_8;",
            "goto l2_8;",
            "l1_8:",
            "if r9 == 0 goto l3_8;",
            "r2 = r0;",
            "l2_8:",
            "r0 = *(u32 *)(r2 + 40);",
            "goto l4_8;",
            "l3_8:",
            "r0 = 0;",
            "l4_8:",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
