// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_jumps_ahead.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_jumps_ahead` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: ret_and_register ret_does_not_tell two_numbers same_way ret_and_range flag_next_block flag_next_block_bad flag_for_no flag_twice flag_twice_bad flag_moves flag_too_far flag_not_tested flag_1_and_2 flag_add set_in_a_loop many_flags_gap ret_exits rets_33_4_times array_of_nulls one_of_two flag_and_retval __kfunc_btf_root flag_and_cookie flag_and_bad_cookie extended_copy index_or_minus_1 caller_looks shape_unset

use bpf_rs_core::{bpf_map, bpf_object, test_tags};

test_tags! {
    ret_and_register:
        __description("jumps ahead: a register is set when ret is 0"),
        __success,
        __retval("0");
    ret_does_not_tell:
        __description("jumps ahead: a register is not set and ret doesn't tell"),
        __failure,
        __msg("R8 !read_ok");
    two_numbers:
        __description("jumps ahead: two numbers that go together"),
        __success;
    same_way:
        __description("jumps ahead: states that go the same way are joined"),
        __success,
        __log_level("2"),
        __msg("from 4 to 7: joined"),
        __msg("7: R6=scalar({{.*}}smin32=-135,smax32=-134{{.*}}) R10=fp0"),
        __msg("from 6 to 7: R6=0 R8=0 R10=fp0");
    ret_and_range:
        __description("jumps ahead: ret vouches for the range of another number"),
        __success;
    flag_next_block:
        __description("jumps ahead: a flag, another jump, the test of the flag"),
        __success;
    flag_next_block_bad:
        __description("jumps ahead: a flag that says too much"),
        __failure,
        __msg("invalid variable-offset read from stack R1");
    flag_for_no:
        __description("jumps ahead: a flag that is 1 for no"),
        __success;
    flag_twice:
        __description("jumps ahead: a flag is tested twice"),
        __success;
    flag_twice_bad:
        __description("jumps ahead: the other value of a flag that is tested twice"),
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
    flag_moves:
        __description("jumps ahead: a flag is spilled, filled, copied and extended"),
        __success;
    flag_too_far:
        __description("jumps ahead: the test of a flag is too far"),
        __success,
        __log_level("2"),
        __msg("from 8 to 10: joined");
    flag_not_tested:
        __description("jumps ahead: the jump tests another register than the flag"),
        __success,
        __log_level("2"),
        __msg("from 8 to 10: joined");
    flag_1_and_2:
        __description("jumps ahead: 1 and 2 are no flag"),
        __success,
        __log_level("2"),
        __msg("from 8 to 10: joined");
    flag_add:
        __description("set or not: a register is set when a flag is 1, flag + 4 is tested"),
        __success;
    set_in_a_loop:
        __description("set or not: a loop sets a register and a flag"),
        __success;
    many_flags_gap:
        __description("jumps ahead: 20 flags that leave a gap"),
        __success;
    rets_33_4_times:
        __description("jumps ahead: one of 33 numbers out of a function, 4 times"),
        __success;
    array_of_nulls:
        __description("0 or not: an array on the stack that a loop goes through"),
        __success,
        __log_level("4"),
        __msg("max_states_per_insn {{[0-9]}} total_states");
    one_of_two:
        __description("0 or not: one of two things is there"),
        __success;
    flag_and_retval:
        __description("jumps ahead: a flag goes together with what bpf_set_retval() takes"),
        __success;
    flag_and_cookie:
        __description("jumps ahead: a flag goes together with what bpf_throw() takes"),
        __success,
        __arch_x86_64,
        __arch_arm64,
        __arch_s390x;
    flag_and_bad_cookie:
        __description("jumps ahead: a flag goes together with what bpf_throw() does not take"),
        __failure,
        __msg("At program exit the register R1 has smin=1 smax=1 should have been in [-4095, 0]"),
        __arch_x86_64,
        __arch_arm64,
        __arch_s390x;
    extended_copy:
        __description("jumps ahead: the jump looks at a copy that two shifts extend"),
        __success;
    caller_looks:
        __description("jumps ahead: the caller looks at what the function returns"),
        __success;
    shape_unset:
        __description("shape: nothing in a register stands for a pointer"),
        __success,
        __log_level("2"),
        __msg("processed 76 insns");
}

bpf_map! {
    shape_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const [i8; 48],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut buf: [i8; 8] = [0; 8];

extern "C" {
    fn bpf_throw(a0: u64);
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ret_and_register
extern "C" fn ret_and_register() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = -2;",
            "if r0 == 0 goto 1f;",
            "r8 = 0;",
            "w6 = 0;",
            "1:",
            "w7 = 0;",
            "if w6 s< 0 goto 2f;",
            "r0 = r8;",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ret_does_not_tell
extern "C" fn ret_does_not_tell() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = 1;",
            "if r0 == 0 goto 1f;",
            "r8 = 0;",
            "w6 = 0;",
            "1:",
            "w7 = 0;",
            "if w6 s< 0 goto 2f;",
            "r0 = r8;",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_numbers
extern "C" fn two_numbers() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = 0;",
            "if w0 s> -1 goto 1f;",
            "w6 = -155;",
            "1:",
            "w7 = 0;",
            "if w0 s< 0 goto 2f;",
            "r0 = 0;",
            "exit;",
            "2:",
            "if w6 s< 0 goto 3f;",
            "r0 = r8;",
            "3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: same_way
extern "C" fn same_way() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = -134;",
            "if r0 == 1 goto 1f;",
            "w6 = -135;",
            "if r0 == 2 goto 1f;",
            "r8 = 0;",
            "w6 = 0;",
            "1:",
            "w7 = 0;",
            "if w6 s< 0 goto 2f;",
            "r0 = r8;",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ret_and_range
extern "C" fn ret_and_range() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "w6 = 0;",
            "if r7 < 8 goto 1f;",
            "w6 = -22;",
            "1:",
            "w8 = 0;",
            "if w6 s< 0 goto 2f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_next_block
extern "C" fn flag_next_block() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if r0 != 7 goto +1;",
            "r0 = 0;",
            "w6 &= 1;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_next_block_bad
extern "C" fn flag_next_block_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 8 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if r0 != 7 goto +1;",
            "r0 = 0;",
            "w6 &= 1;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_for_no
extern "C" fn flag_for_no() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 1;",
            "if r7 > 7 goto +3;",
            "w6 = 0;",
            "if r0 == 2 goto +1;",
            "w6 = 1;",
            "if r0 != 7 goto +1;",
            "r0 = 0;",
            "w6 &= 1;",
            "if w6 != 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_twice
extern "C" fn flag_twice() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "r0 = 0;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_twice_bad
extern "C" fn flag_twice_bad() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "w6 ^= 1;",
            "if w6 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_moves
extern "C" fn flag_moves() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "*(u64 *)(r10 - 16) = r6;",
            "r1 = *(u64 *)(r10 - 16);",
            "r2 = r1;",
            "r2 <<= 32;",
            "r2 >>= 32;",
            "if r2 == 0 goto +4;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r7;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_too_far
extern "C" fn flag_too_far() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if r0 != 7 goto +2;",
            "r0 = 0;",
            "goto +1;",
            "r0 = 1;",
            "if w6 == 0 goto +1;",
            "r0 = 2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_not_tested
extern "C" fn flag_not_tested() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 0;",
            "if r7 > 7 goto +3;",
            "w6 = 1;",
            "if r0 == 2 goto +1;",
            "w6 = 0;",
            "if r0 == 1 goto +1;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_1_and_2
extern "C" fn flag_1_and_2() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "call 7;",
            "r7 = r0;",
            "call 7;",
            "w6 = 1;",
            "if r7 > 7 goto +3;",
            "w6 = 2;",
            "if r0 == 2 goto +1;",
            "w6 = 1;",
            "if w6 == 1 goto +1;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_add
extern "C" fn flag_add() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = 0;",
            "if r0 == 0 goto 1f;",
            "r8 = 0;",
            "r6 = 1;",
            "1:",
            "r1 = r6;",
            "r1 += 4;",
            "if r1 != 5 goto 2f;",
            "r0 = r8;",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: set_in_a_loop
extern "C" fn set_in_a_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "1:",
            ".8byte 393445;",
            "if r6 == 0 goto 2f;",
            "r8 = r7;",
            "2:",
            "call 7;",
            "r7 = r0;",
            "r6 = 1;",
            "goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: many_flags_gap
extern "C" fn many_flags_gap() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 8) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 16) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 24) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 32) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 40) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 48) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 56) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 64) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 72) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 80) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 88) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 96) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 104) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 112) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 120) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 128) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 136) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 144) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 152) = r1;",
            "call 7;",
            "r1 = 0;",
            "if r0 == 0 goto +1;",
            "r1 = 5;",
            "*(u64*)(r10 - 160) = r1;",
            "r1 = *(u64*)(r10 - 8);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 16);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 24);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 32);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 40);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 48);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 56);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 64);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 72);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 80);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 88);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 96);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 104);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 112);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 120);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 128);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 136);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 144);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 152);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r1 = *(u64*)(r10 - 160);",
            "if r1 == 0 goto +1;",
            "r6 += 1;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: ret_exits
extern "C" fn ret_exits() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "if r1 != 0 goto +2;",
            "r0 = 0;",
            "exit;",
            "if r1 != 1 goto +2;",
            "r0 = 3;",
            "exit;",
            "if r1 != 2 goto +2;",
            "r0 = 6;",
            "exit;",
            "if r1 != 3 goto +2;",
            "r0 = 9;",
            "exit;",
            "if r1 != 4 goto +2;",
            "r0 = 12;",
            "exit;",
            "if r1 != 5 goto +2;",
            "r0 = 15;",
            "exit;",
            "if r1 != 6 goto +2;",
            "r0 = 18;",
            "exit;",
            "if r1 != 7 goto +2;",
            "r0 = 21;",
            "exit;",
            "if r1 != 8 goto +2;",
            "r0 = 24;",
            "exit;",
            "if r1 != 9 goto +2;",
            "r0 = 27;",
            "exit;",
            "if r1 != 10 goto +2;",
            "r0 = 30;",
            "exit;",
            "if r1 != 11 goto +2;",
            "r0 = 33;",
            "exit;",
            "if r1 != 12 goto +2;",
            "r0 = 36;",
            "exit;",
            "if r1 != 13 goto +2;",
            "r0 = 39;",
            "exit;",
            "if r1 != 14 goto +2;",
            "r0 = 42;",
            "exit;",
            "if r1 != 15 goto +2;",
            "r0 = 45;",
            "exit;",
            "if r1 != 16 goto +2;",
            "r0 = 48;",
            "exit;",
            "if r1 != 17 goto +2;",
            "r0 = 51;",
            "exit;",
            "if r1 != 18 goto +2;",
            "r0 = 54;",
            "exit;",
            "if r1 != 19 goto +2;",
            "r0 = 57;",
            "exit;",
            "if r1 != 20 goto +2;",
            "r0 = 60;",
            "exit;",
            "if r1 != 21 goto +2;",
            "r0 = 63;",
            "exit;",
            "if r1 != 22 goto +2;",
            "r0 = 66;",
            "exit;",
            "if r1 != 23 goto +2;",
            "r0 = 69;",
            "exit;",
            "if r1 != 24 goto +2;",
            "r0 = 72;",
            "exit;",
            "if r1 != 25 goto +2;",
            "r0 = 75;",
            "exit;",
            "if r1 != 26 goto +2;",
            "r0 = 78;",
            "exit;",
            "if r1 != 27 goto +2;",
            "r0 = 81;",
            "exit;",
            "if r1 != 28 goto +2;",
            "r0 = 84;",
            "exit;",
            "if r1 != 29 goto +2;",
            "r0 = 87;",
            "exit;",
            "if r1 != 30 goto +2;",
            "r0 = 90;",
            "exit;",
            "if r1 != 31 goto +2;",
            "r0 = 93;",
            "exit;",
            "r0 = 99;",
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
// BPF_NAKED: rets_33_4_times
extern "C" fn rets_33_4_times() {
    unsafe {
        core::arch::asm!(
            "call {ret_exits};",
            "r6 = r0;",
            "call {ret_exits};",
            "r7 = r0;",
            "call {ret_exits};",
            "r8 = r0;",
            "call {ret_exits};",
            "r9 = r0;",
            "r0 = 0;",
            "if r6 != 3 goto +1;",
            "r0 += 1;",
            "if r7 != 6 goto +1;",
            "r0 += 1;",
            "if r8 != 9 goto +1;",
            "r0 += 1;",
            "if r9 != 12 goto +1;",
            "r0 += 1;",
            "exit;",
            ret_exits = sym ret_exits,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: array_of_nulls
extern "C" fn array_of_nulls() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 8) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 16) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 24) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 32) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 40) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 48) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 56) = r0;",
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 64) = r0;",
            "r8 = r10;",
            "r8 += -64;",
            "r7 = 0;",
            "1:",
            "r1 = *(u64*)(r8 + 0);",
            "if r1 == 0 goto 2f;",
            "r6 += 1;",
            "2:",
            "r8 += 8;",
            "r7 += 1;",
            "if r7 < 8 goto 1b;",
            "r0 = r6;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: one_of_two
extern "C" fn one_of_two() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 <<= 32;",
            "r7 = r0;",
            "call 7;",
            "r0 |= r7;",
            "*(u64*)(r10 - 8) = r0;",
            "r6 = r0;",
            "r7 = 0;",
            "call 7;",
            "if r0 == 0 goto 1f;",
            "r7 = r6;",
            "r6 = 0;",
            "1:",
            "r0 = 0;",
            "if r6 == 0 goto 2f;",
            "if r7 == 0 goto 2f;",
            "r0 = r9;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "cgroup/connect4"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_and_retval
extern "C" fn flag_and_retval() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w8 = 0;",
            "w1 = 1;",
            "if r0 == 0 goto 1f;",
            "w8 = 1;",
            "w1 = -113;",
            "1:",
            "w0 = 1;",
            "if w8 == 0 goto 2f;",
            "call 187;",
            "w0 = 0;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_throw(0);
    }
}

#[link_section = "lsm/file_permission"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_and_cookie
extern "C" fn flag_and_cookie() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w8 = 0;",
            "r9 = 1;",
            "if r0 == 0 goto 1f;",
            "w8 = 1;",
            "r9 = -13;",
            "1:",
            "call 7;",
            "if r0 == 0 goto +1;",
            "r7 = r0;",
            "call 7;",
            "if r0 == 0 goto +1;",
            "r7 = r0;",
            "if w8 == 0 goto 2f;",
            "r1 = r9;",
            "call {bpf_throw};",
            "2:",
            "r0 = 0;",
            "exit;",
            bpf_throw = sym bpf_throw,
            options(nostack)
        );
    }
}

#[link_section = "lsm/file_permission"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: flag_and_bad_cookie
extern "C" fn flag_and_bad_cookie() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w8 = 1;",
            "r9 = 1;",
            "if r0 == 0 goto 1f;",
            "w8 = 0;",
            "r9 = -13;",
            "1:",
            "call 7;",
            "if r0 == 0 goto +1;",
            "r7 = r0;",
            "call 7;",
            "if r0 == 0 goto +1;",
            "r7 = r0;",
            "if w8 == 0 goto 2f;",
            "r1 = r9;",
            "call {bpf_throw};",
            "2:",
            "r0 = 0;",
            "exit;",
            bpf_throw = sym bpf_throw,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: extended_copy
extern "C" fn extended_copy() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r8 = 0;",
            "if r0 == 0 goto 1f;",
            "r8 = 5;",
            "1:",
            "r7 = r8;",
            "r7 <<= 32;",
            "r7 >>= 32;",
            "if r7 == 0 goto 2f;",
            "r8 += -5;",
            "r1 = {buf} ll;",
            "r1 += r8;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "2:",
            "r0 = 0;",
            "exit;",
            buf = sym buf,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: index_or_minus_1
extern "C" fn index_or_minus_1() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r0 = 0xffffffff ll;",
            "if r1 > 7 goto 1f;",
            "r0 = r1;",
            "1:",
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
// BPF_NAKED: caller_looks
extern "C" fn caller_looks() {
    unsafe {
        core::arch::asm!(
            "call {index_or_minus_1};",
            "r0 <<= 32;",
            "r1 = r0;",
            "r1 >>= 32;",
            "r2 = 0xffffffff ll;",
            "if r1 == r2 goto 1f;",
            "r0 s>>= 32;",
            "r1 = {buf} ll;",
            "r1 += r0;",
            "r0 = *(u8 *)(r1 + 0);",
            "exit;",
            "1:",
            "r0 = 0;",
            "exit;",
            buf = sym buf,
            index_or_minus_1 = sym index_or_minus_1,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: shape_unset
extern "C" fn shape_unset() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            ".irp off,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128;",
            "*(u64 *)(r10 - \\off) = r1;",
            ".endr;",
            "call 7;",
            "r6 = r0;",
            "call 7;",
            "r7 = r0;",
            "r7 &= 1;",
            ".irp off,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128;",
            "r9 = r10;",
            "r9 += -\\off;",
            "if r6 == \\off goto 1f;",
            ".endr;",
            "r8 = r10;",
            "1:",
            "if r7 < 2 goto +1;",
            "r0 = *(u64 *)(r8 - 8);",
            "r0 = *(u64 *)(r9 + 0);",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

bpf_object!("GPL");
