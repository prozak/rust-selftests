// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_stack_arg.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_stack_arg.rs
// (include!d below): subprog_6args, subprog_7args, subprog_deref_arg6, global_loads_6th.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_stack_arg` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: takes_5_says_7 less_than_prototype subprog_6args subprog_7args subprog_deref_arg6 stack_arg_6args stack_arg_two_subprogs stack_arg_read_uninitialized takes_6th_says_1 more_than_prototype more_than_prototype_no_store global_loads_6th global_more_than_prototype stack_arg_gap_at_minus8 stack_arg_pruning_type_mismatch stack_arg_release_ref stack_arg_stale_pkt_ptr stack_arg_null_propagation_fail stack_arg_missing_store_one_branch stack_arg_shared_store stores_same_on_one_path incoming_for_outgoing_same sixth_plus_4 stack_arg_is_linked sixth_is_there null_check_of_stack_arg adds_arg6_arg7 subs_arg6_arg7 callx_one_of_two_not_written subprog_24args stack_arg_24args returns_arg22 stack_arg_ids_of_17_slices stack_arg_write_beyond_max stack_arg_write_unused_slot stack_arg_write_prototype_slots stack_arg_sequential_calls loops_then_reads_8args stack_arg_may_goto_in_callee spins_then_reads_8args stack_arg_may_goto_timeout_in_callee reads_8args stack_arg_may_goto_in_caller arg6_is_map_value_off stack_arg_precision_pruned_state arg6_is_map_value_off_fallback stack_arg_precision_fallback priv_stack_10args stack_arg_priv_stack

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    less_than_prototype:
        __description("stack_arg: static subprog takes less than its prototype says"),
        __success,
        __retval("15"),
        __load_if_JITed,
        __arch_x86_64,
        __arch_arm64,
        __arch_riscv64,
        __arch_s390x,
        __arch_loongarch;
    stack_arg_6args:
        __description("stack_arg: subprog with 6 args"),
        __success,
        __retval("21");
    stack_arg_two_subprogs:
        __description("stack_arg: two subprogs with >5 args"),
        __success,
        __retval("90");
    stack_arg_read_uninitialized:
        __description("stack_arg: read from uninitialized stack arg slot"),
        __failure,
        __msg("invalid read from stack arg off 8 depth 0");
    more_than_prototype:
        __description("stack_arg: static subprog takes more than its prototype says"),
        __success,
        __retval("7"),
        __load_if_JITed,
        __arch_x86_64,
        __jited("func #1"),
        __jited("..."),
        __jited("\tmovq\t%r9, %rax"),
        __jited("\taddq\t%rdi, %rax"),
        __jited("\tleave"),
        __arch_arm64,
        __arch_riscv64;
    more_than_prototype_no_store:
        __description("stack_arg: static subprog takes more than its prototype says, no store"),
        __failure,
        __msg("callee expects 6 args, stack arg1 is not initialized");
    global_more_than_prototype:
        __description("stack_arg: global subprog loads the 6th argument"),
        __failure,
        __msg("invalid read from stack arg off 8 depth 0");
    stack_arg_gap_at_minus8:
        __description("stack_arg: gap at offset -8, only wrote -16"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized");
    stack_arg_pruning_type_mismatch:
        __description("stack_arg: pruning with different stack arg types"),
        __failure,
        __log_level("2"),
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("arg JOIN insn 8 -> 10 r1: _ + fp0-8 => fp0-8|fp0+0"),
        __msg("arg JOIN insn 8 -> 10 sa0: _ + fp0-8 => fp0-8|fp0+0"),
        __msg("R{{[0-9]}} invalid mem access 'scalar'");
    stack_arg_release_ref:
        __description("stack_arg: release_reference invalidates stack arg slot"),
        __failure,
        __msg("callee expects 6 args, stack arg1 is not initialized");
    stack_arg_stale_pkt_ptr:
        __description("stack_arg: pkt pointer in stack arg slot invalidated after pull_data"),
        __failure,
        __msg("callee expects 6 args, stack arg1 is not initialized");
    stack_arg_null_propagation_fail:
        __description("stack_arg: null propagation rejects deref on null branch"),
        __failure,
        __msg("R{{[0-9]}} invalid mem access 'scalar'");
    stack_arg_missing_store_one_branch:
        __description("stack_arg: missing store on one branch"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized");
    stack_arg_shared_store:
        __description("stack_arg: share a store for both branches"),
        __success,
        __retval("0");
    incoming_for_outgoing_same:
        __description("stack_arg: incoming args are not taken for outgoing args, same values"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized");
    stack_arg_is_linked:
        __description("stack_arg: the argument is linked to a register of the caller"),
        __success;
    null_check_of_stack_arg:
        __description("stack_arg: subprog does the NULL check for its caller"),
        __success;
    callx_one_of_two_not_written:
        __description("stack_arg: callx of one of two functions, args are not written"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized");
    stack_arg_24args:
        __description("stack_arg: static subprog with 24 args"),
        __success,
        __retval("300");
    stack_arg_ids_of_17_slices:
        __description("stack_arg: ids of the last of 17 slices"),
        __failure,
        __msg("R6 invalid mem access 'scalar'");
    stack_arg_write_beyond_max:
        __description("stack_arg: write beyond max outgoing depth"),
        __failure,
        __msg("stack arg write offset -160 exceeds max 19 stack args");
    stack_arg_write_unused_slot:
        __description("stack_arg: write unused stack arg slot"),
        __failure,
        __msg("func#0 writes 5 stack arg slots, but calls only require 2");
    stack_arg_write_prototype_slots:
        __description("stack_arg: write the slots of the prototype, the callee loads none"),
        __success,
        __retval("15"),
        __load_if_JITed;
    stack_arg_sequential_calls:
        __description("stack_arg: sequential calls reuse slots"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized");
    stack_arg_may_goto_in_callee:
        __description("stack_arg: may_goto looks at the clock, then the callee reads its args"),
        __success,
        __retval("876");
    stack_arg_may_goto_timeout_in_callee:
        __description("stack_arg: the time of may_goto is up, then the callee reads its args"),
        __success,
        __retval("876");
    stack_arg_may_goto_in_caller:
        __description("stack_arg: may_goto looks at the clock between the stores of the args and the call"),
        __success,
        __retval("876");
    stack_arg_precision_pruned_state:
        __description("stack_arg: a pruned state propagates precision of arg6"),
        __failure,
        __msg("invalid access to map value"),
        __flag("BPF_F_TEST_STATE_FREQ");
    stack_arg_precision_fallback:
        __description("stack_arg: forcing all scalars precise covers arg6"),
        __failure,
        __msg("invalid access to map value"),
        __flag("BPF_F_TEST_STATE_FREQ");
    stack_arg_priv_stack:
        __description("stack_arg: private stack in the caller and in the callee"),
        __success,
        __retval("890");
}

bpf_map! {
    jmp_table {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

bpf_map! {
    map_hash_8b {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const i64,
        value: *const i64,
    }
}

bpf_map! {
    ringbuf {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 4096],
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: takes_5_says_7
extern "C" fn takes_5_says_7(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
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
// BPF_NAKED: less_than_prototype
extern "C" fn less_than_prototype() {
    unsafe {
        core::arch::asm!(
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {takes_5_says_7};",
            "exit;",
            jmp_table = sym jmp_table,
            takes_5_says_7 = sym takes_5_says_7,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_6args
extern "C" fn stack_arg_6args() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_6args};",
            "exit;",
            subprog_6args = sym subprog_6args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_two_subprogs
extern "C" fn stack_arg_two_subprogs() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 10;",
            "call {subprog_6args};",
            "r6 = r0;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 30;",
            "*(u64 *)(r11 - 8) = 20;",
            "call {subprog_7args};",
            "r0 += r6;",
            "exit;",
            subprog_6args = sym subprog_6args,
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_read_uninitialized
extern "C" fn stack_arg_read_uninitialized() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: takes_6th_says_1
extern "C" fn takes_6th_says_1(_a: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r0 += r1;",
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
// BPF_NAKED: more_than_prototype
extern "C" fn more_than_prototype() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {takes_6th_says_1};",
            "exit;",
            takes_6th_says_1 = sym takes_6th_says_1,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: more_than_prototype_no_store
extern "C" fn more_than_prototype_no_store() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "call {takes_6th_says_1};",
            "exit;",
            takes_6th_says_1 = sym takes_6th_says_1,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: global_more_than_prototype
extern "C" fn global_more_than_prototype() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "call {global_loads_6th};",
            "exit;",
            global_loads_6th = sym global_loads_6th,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_gap_at_minus8
extern "C" fn stack_arg_gap_at_minus8() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 30;",
            "call {subprog_7args};",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_pruning_type_mismatch
extern "C" fn stack_arg_pruning_type_mismatch() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r7 = 0;",
            "*(u64 *)(r10 - 8) = r7;",
            "if r6 s> 3 goto l0_0;",
            "r1 = r10;",
            "r1 += -8;",
            "*(u64 *)(r11 - 8) = r1;",
            "goto l1_0;",
            "l0_0:",
            "*(u64 *)(r11 - 8) = 42;",
            "l1_0:",
            "r1 = r6;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {subprog_deref_arg6};",
            "exit;",
            subprog_deref_arg6 = sym subprog_deref_arg6,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_release_ref
extern "C" fn stack_arg_release_ref() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r2 = 0;",
            "*(u32 *)(r10 - 8) = r2;",
            "*(u64 *)(r10 - 16) = r2;",
            "*(u64 *)(r10 - 24) = r2;",
            "*(u64 *)(r10 - 32) = r2;",
            "*(u64 *)(r10 - 40) = r2;",
            "*(u64 *)(r10 - 48) = r2;",
            "r1 = r6;",
            "r2 = r10;",
            "r2 += -48;",
            "r3 = 36;",
            "r4 = 0;",
            "r5 = 0;",
            "call 84;",
            "if r0 == 0 goto l0_1;",
            "*(u64 *)(r11 - 8) = r0;",
            "r1 = r0;",
            "call 86;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_deref_arg6};",
            "l0_1:",
            "r0 = 0;",
            "exit;",
            subprog_deref_arg6 = sym subprog_deref_arg6,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_stale_pkt_ptr
extern "C" fn stack_arg_stale_pkt_ptr() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r7 = *(u32 *)(r6 + 76);",
            "r8 = *(u32 *)(r6 + 80);",
            "r0 = r7;",
            "r0 += 8;",
            "if r0 > r8 goto l0_2;",
            "*(u64 *)(r11 - 8) = r7;",
            "r1 = r6;",
            "r2 = 0;",
            "call 39;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_deref_arg6};",
            "l0_2:",
            "r0 = 0;",
            "exit;",
            subprog_deref_arg6 = sym subprog_deref_arg6,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_null_propagation_fail
extern "C" fn stack_arg_null_propagation_fail() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map_hash_8b} ll;",
            "call 1;",
            "*(u64 *)(r11 - 8) = r0;",
            "if r0 != 0 goto l0_3;",
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {subprog_deref_arg6};",
            "l0_3:",
            "r0 = 0;",
            "exit;",
            map_hash_8b = sym map_hash_8b,
            subprog_deref_arg6 = sym subprog_deref_arg6,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_missing_store_one_branch
extern "C" fn stack_arg_missing_store_one_branch() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 20;",
            "if r0 > 0 goto l0_4;",
            "*(u64 *)(r11 - 8) = 10;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_7args};",
            "goto l1_4;",
            "l0_4:",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_7args};",
            "l1_4:",
            "r0 = 0;",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_shared_store
extern "C" fn stack_arg_shared_store() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 20;",
            "if r0 > 0 goto l0_5;",
            "*(u64 *)(r11 - 8) = 10;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_7args};",
            "goto l1_5;",
            "l0_5:",
            "*(u64 *)(r11 - 8) = 30;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_7args};",
            "l1_5:",
            "r0 = 0;",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: stores_same_on_one_path
extern "C" fn stores_same_on_one_path(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r11 + 8);",
            "r7 = *(u64 *)(r11 + 16);",
            "if r1 == 0 goto l0_6;",
            "*(u64 *)(r11 - 8) = r6;",
            "*(u64 *)(r11 - 16) = r7;",
            "l0_6:",
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {subprog_7args};",
            "exit;",
            subprog_7args = sym subprog_7args,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: incoming_for_outgoing_same
extern "C" fn incoming_for_outgoing_same() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "*(u64 *)(r11 - 16) = 7;",
            "call {stores_same_on_one_path};",
            "exit;",
            stores_same_on_one_path = sym stores_same_on_one_path,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: sixth_plus_4
extern "C" fn sixth_plus_4(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r1 = *(u64 *)(r11 + 8);",
            "r2 = r1;",
            "r2 += 4;",
            "r0 = 0;",
            "if r1 < 6 goto l0_7;",
            "if r1 > 9 goto l0_7;",
            "if r2 > 9 goto l0_7;",
            "r0 = r9;",
            "l0_7:",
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
// BPF_NAKED: stack_arg_is_linked
extern "C" fn stack_arg_is_linked() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r6 = r0;",
            "r1 = r6;",
            "r1 += 10;",
            "*(u64 *)(r11 - 8) = r1;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {sixth_plus_4};",
            "r0 += r6;",
            "exit;",
            sixth_plus_4 = sym sixth_plus_4,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: sixth_is_there
extern "C" fn sixth_is_there(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: *mut c_void) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "if r0 == 0 goto l0_8;",
            "r0 = 1;",
            "l0_8:",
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
// BPF_NAKED: null_check_of_stack_arg
extern "C" fn null_check_of_stack_arg() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map_hash_8b} ll;",
            "call 1;",
            "r6 = r0;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = r6;",
            "call {sixth_is_there};",
            "if r0 == 0 goto l0_9;",
            "r0 = *(u64 *)(r6 + 0);",
            "l0_9:",
            "r0 = 0;",
            "exit;",
            map_hash_8b = sym map_hash_8b,
            sixth_is_there = sym sixth_is_there,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: adds_arg6_arg7
extern "C" fn adds_arg6_arg7(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 += r1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subs_arg6_arg7
extern "C" fn subs_arg6_arg7(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 -= r1;",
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
// BPF_NAKED: callx_one_of_two_not_written
extern "C" fn callx_one_of_two_not_written() {
    unsafe {
        core::arch::asm!(
            ".pushsection .rodata,\"a\",@progbits;",
            ".balign 8;",
            "two_funcs_10:",
            ".quad {adds_arg6_arg7};",
            ".quad {subs_arg6_arg7};",
            ".type two_funcs_10, @object;",
            ".size two_funcs_10, .-two_funcs_10;",
            ".popsection;",
            "call 7;",
            "r0 &= 1;",
            "r0 <<= 3;",
            "r2 = two_funcs_10 ll;",
            "r2 += r0;",
            "r6 = *(u64 *)(r2 + 0);",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "callx r6;",
            "exit;",
            adds_arg6_arg7 = sym adds_arg6_arg7,
            subs_arg6_arg7 = sym subs_arg6_arg7,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_24args
extern "C" fn subprog_24args() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 += r2;",
            "r0 += r3;",
            "r0 += r4;",
            "r0 += r5;",
            "r1 = *(u64 *)(r11 + 8);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 24);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 32);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 40);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 48);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 56);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 64);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 72);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 80);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 88);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 96);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 104);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 112);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 120);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 128);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 136);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 144);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 152);",
            "r0 += r1;",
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
// BPF_NAKED: stack_arg_24args
extern "C" fn stack_arg_24args() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 152) = 24;",
            "*(u64 *)(r11 - 144) = 23;",
            "*(u64 *)(r11 - 136) = 22;",
            "*(u64 *)(r11 - 128) = 21;",
            "*(u64 *)(r11 - 120) = 20;",
            "*(u64 *)(r11 - 112) = 19;",
            "*(u64 *)(r11 - 104) = 18;",
            "*(u64 *)(r11 - 96) = 17;",
            "*(u64 *)(r11 - 88) = 16;",
            "*(u64 *)(r11 - 80) = 15;",
            "*(u64 *)(r11 - 72) = 14;",
            "*(u64 *)(r11 - 64) = 13;",
            "*(u64 *)(r11 - 56) = 12;",
            "*(u64 *)(r11 - 48) = 11;",
            "*(u64 *)(r11 - 40) = 10;",
            "*(u64 *)(r11 - 32) = 9;",
            "*(u64 *)(r11 - 24) = 8;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_24args};",
            "exit;",
            subprog_24args = sym subprog_24args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_arg22
extern "C" fn returns_arg22() -> u64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 136);",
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
// BPF_NAKED: stack_arg_ids_of_17_slices
extern "C" fn stack_arg_ids_of_17_slices() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 408) = r1;",
            "r2 = r10;",
            "r2 += -408;",
            "r1 = {map_hash_8b} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -16;",
            "call 197;",
            "r1 = r10;",
            "r1 += -16;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 280) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -32;",
            "call 197;",
            "r1 = r10;",
            "r1 += -32;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 288) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -48;",
            "call 197;",
            "r1 = r10;",
            "r1 += -48;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 296) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -64;",
            "call 197;",
            "r1 = r10;",
            "r1 += -64;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 304) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -80;",
            "call 197;",
            "r1 = r10;",
            "r1 += -80;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 312) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -96;",
            "call 197;",
            "r1 = r10;",
            "r1 += -96;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 320) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -112;",
            "call 197;",
            "r1 = r10;",
            "r1 += -112;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 328) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -128;",
            "call 197;",
            "r1 = r10;",
            "r1 += -128;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 336) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -144;",
            "call 197;",
            "r1 = r10;",
            "r1 += -144;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 344) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -160;",
            "call 197;",
            "r1 = r10;",
            "r1 += -160;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 352) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -176;",
            "call 197;",
            "r1 = r10;",
            "r1 += -176;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 360) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -192;",
            "call 197;",
            "r1 = r10;",
            "r1 += -192;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 368) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -208;",
            "call 197;",
            "r1 = r10;",
            "r1 += -208;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 376) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -224;",
            "call 197;",
            "r1 = r10;",
            "r1 += -224;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 384) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -240;",
            "call 197;",
            "r1 = r10;",
            "r1 += -240;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 392) = r0;",
            "r1 = r6;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -256;",
            "call 197;",
            "r1 = r10;",
            "r1 += -256;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "*(u64 *)(r10 - 400) = r0;",
            "r1 = {ringbuf} ll;",
            "r2 = 8;",
            "r3 = 0;",
            "r4 = r10;",
            "r4 += -272;",
            "call 198;",
            "r1 = r10;",
            "r1 += -272;",
            "r2 = 0;",
            "r3 = 8;",
            "call 203;",
            "if r0 == 0 goto 1f;",
            "*(u64 *)(r11 - 136) = r0;",
            "r1 = *(u64 *)(r10 - 400);",
            "*(u64 *)(r11 - 128) = r1;",
            "r1 = *(u64 *)(r10 - 392);",
            "*(u64 *)(r11 - 120) = r1;",
            "r1 = *(u64 *)(r10 - 384);",
            "*(u64 *)(r11 - 112) = r1;",
            "r1 = *(u64 *)(r10 - 376);",
            "*(u64 *)(r11 - 104) = r1;",
            "r1 = *(u64 *)(r10 - 368);",
            "*(u64 *)(r11 - 96) = r1;",
            "r1 = *(u64 *)(r10 - 360);",
            "*(u64 *)(r11 - 88) = r1;",
            "r1 = *(u64 *)(r10 - 352);",
            "*(u64 *)(r11 - 80) = r1;",
            "r1 = *(u64 *)(r10 - 344);",
            "*(u64 *)(r11 - 72) = r1;",
            "r1 = *(u64 *)(r10 - 336);",
            "*(u64 *)(r11 - 64) = r1;",
            "r1 = *(u64 *)(r10 - 328);",
            "*(u64 *)(r11 - 56) = r1;",
            "r1 = *(u64 *)(r10 - 320);",
            "*(u64 *)(r11 - 48) = r1;",
            "r1 = *(u64 *)(r10 - 312);",
            "*(u64 *)(r11 - 40) = r1;",
            "r1 = *(u64 *)(r10 - 304);",
            "*(u64 *)(r11 - 32) = r1;",
            "r1 = *(u64 *)(r10 - 296);",
            "*(u64 *)(r11 - 24) = r1;",
            "r1 = *(u64 *)(r10 - 288);",
            "*(u64 *)(r11 - 16) = r1;",
            "r1 = *(u64 *)(r10 - 280);",
            "*(u64 *)(r11 - 8) = r1;",
            "call {returns_arg22};",
            "r6 = r0;",
            "r1 = r10;",
            "r1 += -272;",
            "r2 = 0;",
            "call 199;",
            "r1 = 0;",
            "*(u64 *)(r6 + 0) = r1;",
            "r0 = 0;",
            "exit;",
            "1:",
            "r1 = r10;",
            "r1 += -272;",
            "r2 = 0;",
            "call 200;",
            "2:",
            "r0 = 0;",
            "exit;",
            map_hash_8b = sym map_hash_8b,
            ringbuf = sym ringbuf,
            returns_arg22 = sym returns_arg22,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_write_beyond_max
extern "C" fn stack_arg_write_beyond_max() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 160) = 99;",
            "*(u64 *)(r11 - 16) = 20;",
            "*(u64 *)(r11 - 8) = 10;",
            "call {subprog_7args};",
            "r0 = 0;",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_write_unused_slot
extern "C" fn stack_arg_write_unused_slot() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 40) = 99;",
            "*(u64 *)(r11 - 16) = 20;",
            "*(u64 *)(r11 - 8) = 10;",
            "call {subprog_7args};",
            "r0 = 0;",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_write_prototype_slots
extern "C" fn stack_arg_write_prototype_slots() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "*(u64 *)(r11 - 16) = 7;",
            "call {takes_5_says_7};",
            "exit;",
            takes_5_says_7 = sym takes_5_says_7,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_sequential_calls
extern "C" fn stack_arg_sequential_calls() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "*(u64 *)(r11 - 16) = 7;",
            "call {subprog_7args};",
            "r6 = r0;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {subprog_7args};",
            "r0 += r6;",
            "exit;",
            subprog_7args = sym subprog_7args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_then_reads_8args
extern "C" fn loops_then_reads_8args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64, _h: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "1:",
            "may_goto 2f;",
            "r1 += 1;",
            "if r1 < 70000 goto 1b;",
            "2:",
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 24);",
            "r0 += r1;",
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
// BPF_NAKED: stack_arg_may_goto_in_callee
extern "C" fn stack_arg_may_goto_in_callee() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 24) = 800;",
            "*(u64 *)(r11 - 16) = 70;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {loops_then_reads_8args};",
            "exit;",
            loops_then_reads_8args = sym loops_then_reads_8args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spins_then_reads_8args
extern "C" fn spins_then_reads_8args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64, _h: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "1:",
            "may_goto 2f;",
            "goto 1b;",
            "2:",
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 24);",
            "r0 += r1;",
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
// BPF_NAKED: stack_arg_may_goto_timeout_in_callee
extern "C" fn stack_arg_may_goto_timeout_in_callee() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 24) = 800;",
            "*(u64 *)(r11 - 16) = 70;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {spins_then_reads_8args};",
            "exit;",
            spins_then_reads_8args = sym spins_then_reads_8args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: reads_8args
extern "C" fn reads_8args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64, _h: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "r0 += r1;",
            "r1 = *(u64 *)(r11 + 24);",
            "r0 += r1;",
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
// BPF_NAKED: stack_arg_may_goto_in_caller
extern "C" fn stack_arg_may_goto_in_caller() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r11 - 24) = 800;",
            "*(u64 *)(r11 - 16) = 70;",
            "*(u64 *)(r11 - 8) = 6;",
            "r6 = 0;",
            "1:",
            "may_goto 2f;",
            "r6 += 1;",
            "if r6 < 70000 goto 1b;",
            "2:",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {reads_8args};",
            "exit;",
            reads_8args = sym reads_8args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: arg6_is_map_value_off
extern "C" fn arg6_is_map_value_off(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _off: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r11 + 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map_hash_8b} ll;",
            "call 1;",
            "if r0 == 0 goto l0_11;",
            "r0 += r6;",
            "r0 = *(u8 *)(r0 + 0);",
            "l0_11:",
            "exit;",
            map_hash_8b = sym map_hash_8b,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_precision_pruned_state
extern "C" fn stack_arg_precision_pruned_state() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 != 0 goto l0_12;",
            "*(u64 *)(r11 - 8) = 0;",
            "goto l3_12;",
            "l0_12:",
            "if r0 == 1 goto l1_12;",
            "r6 = 0;",
            "goto l2_12;",
            "l1_12:",
            "r6 = 8;",
            "l2_12:",
            "*(u64 *)(r11 - 8) = r6;",
            "l3_12:",
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {arg6_is_map_value_off};",
            "exit;",
            arg6_is_map_value_off = sym arg6_is_map_value_off,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: arg6_is_map_value_off_fallback
extern "C" fn arg6_is_map_value_off_fallback(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _off: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r11 + 8);",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r2 = r10;",
            "r2 += -8;",
            "r1 = {map_hash_8b} ll;",
            "call 1;",
            "if r0 == 0 goto l0_13;",
            "r1 = r0;",
            "*(u8 *)(r1 + 0) = 0;",
            "r1 -= r0;",
            "r1 &= 0;",
            "r1 += r6;",
            "r0 += r1;",
            "r0 = *(u8 *)(r0 + 0);",
            "l0_13:",
            "exit;",
            map_hash_8b = sym map_hash_8b,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_precision_fallback
extern "C" fn stack_arg_precision_fallback() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "if r0 != 0 goto l0_14;",
            "*(u64 *)(r11 - 8) = 0;",
            "goto l1_14;",
            "l0_14:",
            "*(u64 *)(r11 - 8) = 8;",
            "l1_14:",
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {arg6_is_map_value_off_fallback};",
            "exit;",
            arg6_is_map_value_off_fallback = sym arg6_is_map_value_off_fallback,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: priv_stack_10args
extern "C" fn priv_stack_10args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64, _h: i64, _i: i64, _j: *mut c_void) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "*(u64 *)(r10 - 64) = r1;",
            "r0 = *(u64 *)(r11 + 32);",
            "r1 = *(u64 *)(r11 + 40);",
            "r1 = *(u64 *)(r1 + 0);",
            "r0 += r1;",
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
// BPF_NAKED: stack_arg_priv_stack
extern "C" fn stack_arg_priv_stack() {
    unsafe {
        core::arch::asm!(
            "r1 = 800;",
            "*(u64 *)(r10 - 64) = r1;",
            "r1 = r10;",
            "r1 += -64;",
            "*(u64 *)(r11 - 40) = r1;",
            "*(u64 *)(r11 - 32) = 90;",
            "*(u64 *)(r11 - 24) = 8;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "call {priv_stack_10args};",
            "exit;",
            priv_stack_10args = sym priv_stack_10args,
            options(nostack)
        );
    }
}

include!("hand/verifier_stack_arg.rs");

bpf_object!("GPL");
