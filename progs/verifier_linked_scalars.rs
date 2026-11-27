// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_linked_scalars.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_linked_scalars.rs
// (include!d below): alu32_negative_offset, spurious_precision_marks.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_linked_scalars` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: scalars sync_linked_regs_preserves_id scalars_neg scalars_neg_sub scalars_neg_alu32_add scalars_neg_alu32_sub scalars_pos scalars_sub_neg_imm scalars_double_add scalars_sync_delta_overflow scalars_sync_delta_overflow_large_range scalars_alu32_big_offset scalars_alu32_basic scalars_alu32_wrap scalars_alu32_zext_linked_reg scalars_alu32_alu64_cross_type scalars_alu32_alu64_regsafe_pruning alu32_negative_offset dummy_calls spurious_precision_marks scalars_self_add_clears_id scalars_self_add_alu32_clears_id scalars_stale_delta_from_cleared_id scalars_stale_delta_from_cleared_id_alu32 add_const_base_id_pruning atomic_keeps_src atomic_keeps_r0 fetch_keeps_r0 cmpxchg_keeps_src fetch_writes_src xchg_writes_src cmpxchg_writes_r0 atomic_keeps_counter and_clears_no_bit and32_clears_no_bit and_clears_a_bit and_reg_may_clear_a_bit and32_of_wide and_mask_comes_first_far and_low_bits and_rounds_down and_cuts_in_the_middle and_rounds_down_far stride_low32 stride_low32_both stride_low32_next_block stride_times_2 stride_neg stride_shift stride_exact_shift stride_mask_low16 stride_fill32 stride_low32_far stride_shift_far

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    scalars:
        __description("scalars: find linked scalars"),
        __failure,
        __msg("invalid unbounded variable-offset write to stack R3");
    sync_linked_regs_preserves_id:
        __success;
    scalars_neg:
        __success;
    scalars_neg_sub:
        __success;
    scalars_neg_alu32_add:
        __success;
    scalars_neg_alu32_sub:
        __success;
    scalars_pos:
        __success;
    scalars_sub_neg_imm:
        __success;
    scalars_double_add:
        __success;
    scalars_sync_delta_overflow:
        __success;
    scalars_sync_delta_overflow_large_range:
        __success;
    scalars_alu32_big_offset:
        __success;
    scalars_alu32_basic:
        __failure,
        __msg("div by zero");
    scalars_alu32_wrap:
        __success;
    scalars_alu32_zext_linked_reg:
        __success;
    scalars_alu32_alu64_cross_type:
        __failure,
        __msg("div by zero");
    scalars_alu32_alu64_regsafe_pruning:
        __failure,
        __msg("div by zero"),
        __flag("BPF_F_TEST_STATE_FREQ");
    alu32_negative_offset:
        __success;
    spurious_precision_marks:
        __success,
        __flag("BPF_F_TEST_STATE_FREQ");
    scalars_self_add_clears_id:
        __failure,
        __msg("div by zero");
    scalars_self_add_alu32_clears_id:
        __failure,
        __msg("div by zero");
    scalars_stale_delta_from_cleared_id:
        __failure,
        __msg("div by zero");
    scalars_stale_delta_from_cleared_id_alu32:
        __failure,
        __msg("div by zero");
    add_const_base_id_pruning:
        __description("linked scalars: add_const base_id must be consistent for pruning"),
        __failure,
        __msg("invalid variable-offset"),
        __flag("BPF_F_TEST_STATE_FREQ");
    atomic_keeps_src:
        __success;
    atomic_keeps_r0:
        __success;
    fetch_keeps_r0:
        __success;
    cmpxchg_keeps_src:
        __success;
    fetch_writes_src:
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
    xchg_writes_src:
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
    cmpxchg_writes_r0:
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
    atomic_keeps_counter:
        __success,
        __log_level("2"),
        __msg("has trip count 100000"),
        __not_msg("pass 1");
    and_clears_no_bit:
        __success;
    and32_clears_no_bit:
        __success;
    and_clears_a_bit:
        __failure,
        __msg("invalid variable-offset read from stack");
    and_reg_may_clear_a_bit:
        __failure,
        __msg("invalid variable-offset read from stack");
    and32_of_wide:
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
    and_mask_comes_first_far:
        __failure,
        __msg("invalid variable-offset read from stack");
    and_low_bits:
        __success;
    and_rounds_down:
        __success;
    and_cuts_in_the_middle:
        __failure,
        __msg("invalid variable-offset read from stack");
    and_rounds_down_far:
        __failure,
        __msg("invalid variable-offset read from stack");
    stride_low32:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_low32_both:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_low32_next_block:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_times_2:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_neg:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_shift:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_exact_shift:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_mask_low16:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_fill32:
        __success,
        __log_level("2"),
        __not_msg("pass 1");
    stride_low32_far:
        __failure,
        __msg("invalid read from stack R1 off=0");
    stride_shift_far:
        __failure,
        __msg("invalid read from stack R1 off=0");
}

extern "C" {
    fn bpf_iter_num_new(a0: *mut c_void, a1: i32, a2: i32) -> i32;
    fn bpf_iter_num_next(a0: *mut c_void) -> *mut c_void;
    fn bpf_iter_num_destroy(a0: *mut c_void);
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars
extern "C" fn scalars() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "r1 = 0x80000001 ll;",
            "r1 /= 1;",
            "r2 = r1;",
            "r4 = r1;",
            "w2 += 0x7FFFFFFF;",
            "w4 += 0;",
            "if r2 == 0 goto l0_0;",
            "exit;",
            "l0_0:",
            "r4 >>= 63;",
            "r3 = 1;",
            "r3 -= r4;",
            "r3 *= 0x7FFFFFFF;",
            "r3 += r10;",
            "*(u8*)(r3 - 1) = r0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sync_linked_regs_preserves_id
extern "C" fn sync_linked_regs_preserves_id() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 += 4;",
            "if r1 < 10 goto l0_1;",
            "r2 = r0;",
            "if r1 < 14 goto l0_1;",
            "if r0 >= 10 goto l0_1;",
            "r0 /= 0;",
            "l0_1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_neg
extern "C" fn scalars_neg() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 += -4;",
            "if r1 s< 0 goto l0_2;",
            "if r0 != 0 goto l0_2;",
            "r0 /= 0;",
            "l0_2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_neg_sub
extern "C" fn scalars_neg_sub() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 -= 4;",
            "if r1 s< 0 goto l0_3;",
            "if r0 != 0 goto l0_3;",
            "r0 /= 0;",
            "l0_3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_neg_alu32_add
extern "C" fn scalars_neg_alu32_add() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 &= 0xff;",
            "w1 = w0;",
            "w1 += -4;",
            "if w1 s< 0 goto l0_4;",
            "if w0 != 0 goto l0_4;",
            "r0 /= 0;",
            "l0_4:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_neg_alu32_sub
extern "C" fn scalars_neg_alu32_sub() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 &= 0xff;",
            "w1 = w0;",
            "w1 -= 4;",
            "if w1 s< 0 goto l0_5;",
            "if w0 != 0 goto l0_5;",
            "r0 /= 0;",
            "l0_5:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_pos
extern "C" fn scalars_pos() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 += 4;",
            "if r1 < 6 goto l0_6;",
            "if r0 != 0 goto l0_6;",
            "r0 /= 0;",
            "l0_6:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_sub_neg_imm
extern "C" fn scalars_sub_neg_imm() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 -= -4;",
            "if r1 < 6 goto l0_7;",
            "if r0 != 0 goto l0_7;",
            "r0 /= 0;",
            "l0_7:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_double_add
extern "C" fn scalars_double_add() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r1 += 2;",
            "r1 += 2;",
            "if r1 < 6 goto l0_8;",
            "if r0 != 0 goto l0_8;",
            "r0 /= 0;",
            "l0_8:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_sync_delta_overflow
extern "C" fn scalars_sync_delta_overflow() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r2 = r0;",
            "r1 += -2147483648;",
            "r2 += 1;",
            "if r2 s< 100 goto l0_9;",
            "if r1 s< 0 goto l0_9;",
            "r0 /= 0;",
            "l0_9:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_sync_delta_overflow_large_range
extern "C" fn scalars_sync_delta_overflow_large_range() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 &= 0xff;",
            "r1 = r0;",
            "r2 = r0;",
            "r1 += 2147483647;",
            "r2 += -1;",
            "if r2 s< 0 goto l0_10;",
            "if r1 s>= 0 goto l0_10;",
            "r0 /= 0;",
            "l0_10:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_big_offset
extern "C" fn scalars_alu32_big_offset() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 &= 0xff;",
            "w1 = w0;",
            "w1 += 0x7FFFFFFF;",
            "if w1 s>= 0 goto l0_11;",
            "if w0 != 0 goto l0_11;",
            "r0 /= 0;",
            "l0_11:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_basic
extern "C" fn scalars_alu32_basic() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "w1 += 1;",
            "if r1 > 10 goto 1f;",
            "r0 >>= 32;",
            "if r0 == 0 goto 1f;",
            "r0 /= 0;",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_wrap
extern "C" fn scalars_alu32_wrap() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w0 |= 0xffffff00;",
            "r1 = r0;",
            "w1 += 0x100;",
            "if r1 > 0x80 goto l0_12;",
            "r2 = r0;",
            "r2 >>= 32;",
            "if r2 == 0 goto l0_12;",
            "r0 /= 0;",
            "l0_12:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_zext_linked_reg
extern "C" fn scalars_alu32_zext_linked_reg() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = w0;",
            "r7 = r6;",
            "w7 += 1;",
            "r8 = 0xFFFFffff ll;",
            "if r6 < r8 goto l0_13;",
            "r7 >>= 32;",
            "if r7 == 0 goto l0_13;",
            "r0 /= 0;",
            "l0_13:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_alu64_cross_type
extern "C" fn scalars_alu32_alu64_cross_type() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = w0;",
            "r7 = r6;",
            "w7 += 1;",
            "r8 = r6;",
            "r8 += 2;",
            "r9 = 0xFFFFffff ll;",
            "if r7 < r9 goto l0_14;",
            "if r8 > 0 goto l1_14;",
            "goto l0_14;",
            "l1_14:",
            "r0 /= 0;",
            "l0_14:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_alu32_alu64_regsafe_pruning
extern "C" fn scalars_alu32_alu64_regsafe_pruning() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = w0;",
            "r7 = r6;",
            "call 7;",
            "if r0 > 0 goto l_pathb_15;",
            "w7 += 1;",
            "goto l_merge_15;",
            "l_pathb_15:",
            "r7 += 1;",
            "l_merge_15:",
            "r9 = 0xFFFFffff ll;",
            "if r6 < r9 goto l0_15;",
            "r7 >>= 32;",
            "if r7 == 0 goto l0_15;",
            "r0 /= 0;",
            "l0_15:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

// dummy_calls: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn dummy_calls() {
    unsafe {
        bpf_iter_num_new(core::ptr::null_mut(), 0, 0);
        bpf_iter_num_next(core::ptr::null_mut());
        bpf_iter_num_destroy(core::ptr::null_mut());
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_self_add_clears_id
extern "C" fn scalars_self_add_clears_id() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r7 = r6;",
            "call 7;",
            "r8 = r0;",
            "r9 = r8;",
            "if r7 != 1 goto l_exit_16;",
            "r6 += r6;",
            "if r7 == r9 goto l_exit_16;",
            "if r6 == 3 goto l_exit_16;",
            "r0 /= 0;",
            "l_exit_16:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_self_add_alu32_clears_id
extern "C" fn scalars_self_add_alu32_clears_id() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = w0;",
            "w7 = w6;",
            "call 7;",
            "w8 = w0;",
            "w9 = w8;",
            "if w7 != 1 goto l_exit_17;",
            "w6 += w6;",
            "if w7 == w9 goto l_exit_17;",
            "if w6 == 3 goto l_exit_17;",
            "r0 /= 0;",
            "l_exit_17:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_stale_delta_from_cleared_id
extern "C" fn scalars_stale_delta_from_cleared_id() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r6 += 5;",
            "r6 ^= 0;",
            "r8 = r6;",
            "r8 += 3;",
            "r9 = r6;",
            "if r9 != 10 goto l_exit_18;",
            "if r8 == 8 goto l_exit_18;",
            "r0 /= 0;",
            "l_exit_18:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: scalars_stale_delta_from_cleared_id_alu32
extern "C" fn scalars_stale_delta_from_cleared_id_alu32() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "w6 = w0;",
            "w6 += 5;",
            "w6 ^= 0;",
            "w8 = w6;",
            "w8 += 3;",
            "w9 = w6;",
            "if w9 != 10 goto l_exit_19;",
            "if w8 == 8 goto l_exit_19;",
            "r0 /= 0;",
            "l_exit_19:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: add_const_base_id_pruning
extern "C" fn add_const_base_id_pruning() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64*)(r10 - 16) = r1;",
            "call 7;",
            "r6 = r0;",
            "r6 &= 1;",
            "if r6 < 1 goto l_false_20;",
            "goto l_true_20;",
            "l_false_20:",
            "call 7;",
            "r2 = r0;",
            "r2 &= 0xff;",
            "r4 = r0;",
            "r4 >>= 8;",
            "r4 &= 0xff;",
            "r3 = r2;",
            "r3 += 10;",
            "r6 = 0;",
            "goto l_merge_20;",
            "l_true_20:",
            "call 7;",
            "r2 = r0;",
            "r2 &= 0xff;",
            "r4 = r0;",
            "r4 >>= 8;",
            "r4 &= 0xff;",
            "r3 = r4;",
            "r3 += 10;",
            "r6 = 0;",
            "l_merge_20:",
            "if r2 >= 6 goto l_exit_20;",
            "r3 -= 10;",
            "r9 = r10;",
            "r9 += -16;",
            "r9 += r3;",
            "*(u8*)(r9 + 0) = r6;",
            "l_exit_20:",
            "r4 = r4;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic_keeps_src
extern "C" fn atomic_keeps_src() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = r6;",
            "lock *(u64 *)(r10 - 16) += r7;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic_keeps_r0
extern "C" fn atomic_keeps_r0() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = 1;",
            "lock *(u64 *)(r10 - 16) += r7;",
            "if r0 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: fetch_keeps_r0
extern "C" fn fetch_keeps_r0() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = 1;",
            "r7 = atomic_fetch_add((u64 *)(r10 - 16), r7);",
            "if r0 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cmpxchg_keeps_src
extern "C" fn cmpxchg_keeps_src() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = r6;",
            "r0 = cmpxchg_64(r10 - 16, r0, r7);",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: fetch_writes_src
extern "C" fn fetch_writes_src() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = r6;",
            "r7 = atomic_fetch_add((u64 *)(r10 - 16), r7);",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: xchg_writes_src
extern "C" fn xchg_writes_src() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = r6;",
            "r7 = xchg_64(r10 - 16, r7);",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: cmpxchg_writes_r0
extern "C" fn cmpxchg_writes_r0() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = 1;",
            "r0 = cmpxchg_64(r10 - 16, r0, r7);",
            "if r0 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic_keeps_counter
extern "C" fn atomic_keeps_counter() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "1:",
            "r3 = r1;",
            "r3 >>= 14;",
            "r3 += r10;",
            "r0 = *(u8 *)(r3 - 8);",
            "lock *(u64 *)(r10 - 16) += r1;",
            "r1 += 1;",
            "r2 += 1;",
            "if r2 < 100000 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_clears_no_bit
extern "C" fn and_clears_no_bit() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xc6;",
            "r7 = r6;",
            "r7 &= 0x1c6;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and32_clears_no_bit
extern "C" fn and32_clears_no_bit() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xc6;",
            "r7 = r6;",
            "w7 &= 0x1c6;",
            "if w7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_clears_a_bit
extern "C" fn and_clears_a_bit() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xc6;",
            "r7 = r6;",
            "r7 &= 0x146;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_reg_may_clear_a_bit
extern "C" fn and_reg_may_clear_a_bit() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xc6;",
            "r7 = r6;",
            "r8 = r0;",
            "r8 |= 0x46;",
            "r7 &= r8;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and32_of_wide
extern "C" fn and32_of_wide() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 <<= 8;",
            "r7 = r6;",
            "w7 &= -256;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_mask_comes_first_far
extern "C" fn and_mask_comes_first_far() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xc6;",
            "r7 = 0x146;",
            "r7 &= r6;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_low_bits
extern "C" fn and_low_bits() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 <<= 2;",
            "r7 = r6;",
            "r6 &= 0xfffc;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_rounds_down
extern "C" fn and_rounds_down() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xff;",
            "r7 = r6;",
            "r6 &= 0xfc;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_cuts_in_the_middle
extern "C" fn and_cuts_in_the_middle() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r7 = r6;",
            "r7 &= 0xff;",
            "r6 = r7;",
            "r7 &= 0xef;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: and_rounds_down_far
extern "C" fn and_rounds_down_far() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 16) = r1;",
            "r6 &= 0xff;",
            "r7 = r6;",
            "r7 &= 0xf0;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_low32
extern "C" fn stride_low32() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "w6 = w7;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_low32_both
extern "C" fn stride_low32_both() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "w6 = w7;",
            "if w7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_low32_next_block
extern "C" fn stride_low32_next_block() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "w6 = w7;",
            "call 7;",
            "if r0 > 5 goto 3f;",
            "r9 = 1;",
            "3:",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_times_2
extern "C" fn stride_times_2() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = r7;",
            "r6 <<= 1;",
            "if r7 > 3 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_neg
extern "C" fn stride_neg() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = 7;",
            "r6 -= r7;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_shift
extern "C" fn stride_shift() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = r7;",
            "r6 >>= 3;",
            "if r7 > 63 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_exact_shift
extern "C" fn stride_exact_shift() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = r7;",
            "r6 >>= 2;",
            "if r7 > 31 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_mask_low16
extern "C" fn stride_mask_low16() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = r7;",
            "r6 &= 0xfffc;",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_fill32
extern "C" fn stride_fill32() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "*(u64 *)(r10 - 16) = r7;",
            "r6 = *(u32 *)(r10 - 16);",
            "if r7 > 7 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_low32_far
extern "C" fn stride_low32_far() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "w6 = w7;",
            "if r7 > 8 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "raw_tp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stride_shift_far
extern "C" fn stride_shift_far() {
    unsafe {
        core::arch::asm!(
            "r7 = 8;",
            "r8 = 0;",
            "*(u64 *)(r10 - 8) = r8;",
            "2:",
            ".8byte 196837;",
            "r7 += 4;",
            "r8 += 8;",
            "goto 2b;",
            "r6 = r7;",
            "r6 >>= 3;",
            "if r7 > 64 goto 1f;",
            "r1 = r10;",
            "r1 += -8;",
            "r1 += r6;",
            "r0 = *(u8 *)(r1 + 0);",
            "1:",
            "r0 = r8;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/verifier_linked_scalars.rs");

bpf_object!("GPL");
