// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_arena_stack.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_arena_stack.rs
// (include!d below): __kfunc_btf_root.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_arena_stack` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: load_store sizes address callee_with_frame call callee_in_the_middle call_through goes_down recursion large_frame goes_down_with_leaf recursion_above_large_frame helper store_through pass_address unwinds unwinds_through unwind __kfunc_btf_root callee_7args stack_args kfunc_stack_args throw_stack_args_jit throw_stack_args kfunc_5args_6slots loaded_is_number address_is_number adj_not_first adj_twice adj_negative adj_zero adj_unaligned adj_large mov_to mov_imm add_reg adj32 sub_imm add_from mov32_from load_to store_from store_itself atomic jump r13 local_atomic jump_to_adj loop_cb callback add_index_cb full_frame_cb callback_full_frame calls_loop_cb callback_calls_backward loops_loop_cb callback_names_backward far_from_r12_cb loops_far_from_r12_cb callback_in_callback call_of_callback callx_of_callback drain_cb callback_of_drain may_goto_keeps_r12 spin_cb loop_ends_early tail_call ld_abs frame_16 frame_16k_calls_16 frame_16k depth_max depth_too_large gotox_to_adj gotox_first_insn_cb gotox_first_insn_of_callback packet_write_prologue not_a_slot no_bound_from_slot

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
#[allow(unused_imports)]
use core::ffi::c_void;

test_tags! {
    load_store:
        __description("arena stack: load and store"),
        __success,
        __retval("12"),
        __xlated("r0 = *(u64 *)(r12 -16)"),
        __xlated("r2 = *(u64 *)(r12 -8)");
    sizes:
        __description("arena stack: every size, sign extension"),
        __success,
        __retval("0");
    address:
        __description("arena stack: rX = r12 is the address of the frame"),
        __success,
        __retval("9");
    call:
        __description("arena stack: the frame of the callee is above"),
        __success,
        __retval("21");
    call_through:
        __description("arena stack: a function without a frame in the middle"),
        __success,
        __retval("11");
    recursion:
        __description("arena stack: recursion ends in the stack"),
        __success,
        __retval("1");
    recursion_above_large_frame:
        __description("arena stack: the kernel frame of a recursion counts in the depth of the stack"),
        __failure,
        __msg("combined stack size of 3 calls is");
    helper:
        __description("arena stack: helpers don't change r12"),
        __success,
        __retval("3");
    pass_address:
        __description("arena stack: the callee writes to the frame of the caller"),
        __success,
        __retval("5");
    unwind:
        __description("arena stack: r12 in the landing pad"),
        __success,
        __retval("5");
    stack_args:
        __description("arena stack: a function with 7 arguments"),
        __success,
        __retval("1675");
    kfunc_stack_args:
        __description("arena stack: a kfunc with 10 arguments"),
        __success,
        __retval("1055");
    throw_stack_args_jit:
        __description("arena stack: no move of the stack pointer in front of bpf_throw()"),
        __success,
        __arch_x86_64,
        __jited("\tmovq\t%r9, {{.*}}(%rbp)"),
        __jited("\tcallq\t{{.*}}");
    throw_stack_args:
        __description("arena stack: the main program has stack arguments and throws"),
        __success,
        __retval("675");
    kfunc_5args_6slots:
        __description("arena stack: a kfunc with 5 arguments in 6 slots"),
        __success,
        __retval("1091");
    loaded_is_number:
        __description("arena stack: what is loaded is a number"),
        __failure,
        __msg("R1 invalid mem access 'scalar'"),
        __msg("Causal path:"),
        __msg(">>> 3 | (79) r1 = *(u64 *)(r12 -16)");
    address_is_number:
        __description("arena stack: rX = r12 is a number"),
        __failure,
        __msg("R1 invalid mem access 'scalar'"),
        __msg("Causal path:"),
        __msg(">>> 1 | (bf) r1 = r12");
    adj_not_first:
        __description("arena stack: r12 += 16 is not the first insn"),
        __failure,
        __msg("R12 can be changed by the first insn of a function only");
    adj_twice:
        __description("arena stack: r12 += 16 twice"),
        __failure,
        __msg("R12 can be changed by the first insn of a function only");
    adj_negative:
        __description("arena stack: r12 += -16"),
        __failure,
        __msg("invalid size of the frame");
    adj_zero:
        __description("arena stack: r12 += 0"),
        __failure,
        __msg("invalid size of the frame");
    adj_unaligned:
        __description("arena stack: r12 += 8"),
        __failure,
        __msg("invalid size of the frame");
    adj_large:
        __description("arena stack: r12 += 32784"),
        __failure,
        __msg("invalid size of the frame");
    mov_to:
        __description("arena stack: r12 = r1"),
        __failure,
        __msg("R12 is invalid");
    mov_imm:
        __description("arena stack: r12 = 0"),
        __failure,
        __msg("R12 is invalid");
    add_reg:
        __description("arena stack: r12 += r1"),
        __failure,
        __msg("R12 is invalid");
    adj32:
        __description("arena stack: w12 += 16"),
        __failure,
        __msg("R12 is invalid");
    sub_imm:
        __description("arena stack: r12 -= 16"),
        __failure,
        __msg("R12 is invalid");
    add_from:
        __description("arena stack: r1 += r12"),
        __failure,
        __msg("R12 is invalid");
    mov32_from:
        __description("arena stack: w1 = w12"),
        __failure,
        __msg("R12 is invalid");
    load_to:
        __description("arena stack: r12 = *(u64 *)(r10 - 8)"),
        __failure,
        __msg("R12 is invalid");
    store_from:
        __description("arena stack: *(u64 *)(r10 - 8) = r12"),
        __failure,
        __msg("R12 is invalid");
    store_itself:
        __description("arena stack: *(u64 *)(r12 - 8) = r12"),
        __failure,
        __msg("R12 is invalid");
    atomic:
        __description("arena stack: lock *(u64 *)(r12 - 8) += r1"),
        __failure,
        __msg("R12 is invalid");
    jump:
        __description("arena stack: if r12 == 0 goto"),
        __failure,
        __msg("R12 is invalid");
    r13:
        __description("arena stack: r1 = r13"),
        __failure,
        __msg("R13 is invalid");
    local_atomic:
        __description("arena stack: atomic that is local to the cpu"),
        __failure,
        __msg("BPF_ATOMIC uses invalid atomic opcode");
    jump_to_adj:
        __description("arena stack: jump to r12 += 16"),
        __failure,
        __msg("jump to the insn that changes R12");
    callback:
        __description("arena stack: r12 in a callback"),
        __success,
        __retval("145");
    callback_full_frame:
        __description("arena stack: the arguments of a callback need no room of their own"),
        __success,
        __retval("6"),
        __xlated("*(u64 *)(r10 -16) = r2"),
        __xlated("*(u64 *)(r10 -24) = r3");
    callback_calls_backward:
        __description("arena stack: a callback starts with a call of a function in front of it"),
        __success,
        __retval("145"),
        __xlated("call pc-{{[0-9]+}}");
    callback_names_backward:
        __description("arena stack: a callback starts with the address of a function in front of it"),
        __success,
        __retval("13");
    callback_in_callback:
        __description("arena stack: the callback that is next to r12 takes a stack"),
        __success,
        __retval("60"),
        __load_if_JITed,
        __xlated("r0 = r6"),
        __xlated("exit"),
        __xlated("r3 = r2"),
        __xlated("..."),
        __xlated("r12 = *(u32 *)(r{{[0-9]}} +8)"),
        __xlated("r6 = r2");
    call_of_callback:
        __description("arena stack: call of a callback that uses r12"),
        __failure,
        __msg("loop_cb() uses R12 and is both called and a callback");
    callx_of_callback:
        __description("arena stack: callx of a callback that uses r12"),
        __failure,
        __msg("loop_cb() uses R12 and is both called and a callback");
    callback_of_drain:
        __description("arena stack: r12 in a callback of bpf_user_ringbuf_drain()"),
        __success,
        __retval("0");
    may_goto_keeps_r12:
        __description("arena stack: may_goto doesn't change r12"),
        __success,
        __retval("42");
    loop_ends_early:
        __description("arena stack: bpf_loop() ends when the time of may_goto is up"),
        __success,
        __retval("121"),
        __xlated("if r0 != 0x0 goto pc+2"),
        __xlated("r0 = 1"),
        __xlated("exit"),
        __xlated("r6 = "),
        __xlated("r6 = &(void __percpu *)(r6)"),
        __xlated("..."),
        __xlated("w12 += 16");
    tail_call:
        __description("arena stack: tail call"),
        __failure,
        __msg("tail_calls are not allowed in programs that use R12");
    ld_abs:
        __description("arena stack: ld_abs"),
        __failure,
        __msg("BPF_LD_[ABS|IND] is not allowed in programs that use R12");
    depth_max:
        __description("arena stack: 32K"),
        __success,
        __retval("4");
    depth_too_large:
        __description("arena stack: more than 32K"),
        __failure,
        __msg("combined size of the frames in the stack in arena is 32784. Too large");
    gotox_to_adj:
        __description("arena stack: gotox to r12 += 16"),
        __failure,
        __msg("jump to the insn that changes R12");
    gotox_first_insn_of_callback:
        __description("arena stack: gotox to the first insn of a callback"),
        __success,
        __retval("111");
    packet_write_prologue:
        __description("arena stack: prologue of a prog that writes to the packet"),
        __success,
        __retval("7"),
        __xlated("5: call unknown"),
        __xlated("6: if r0 == 0x0 goto pc+2"),
        __xlated("7: w0 = 2"),
        __xlated("8: exit"),
        __xlated("9: r1 = r6"),
        __xlated("10: r2 = 0x"),
        __xlated("12: r2 = &(void __percpu *)(r2)"),
        __xlated("..."),
        __xlated("r12 = *(u32 *)(r2 +8)"),
        __xlated("w12 += 48"),
        __xlated("r2 = *(u64 *)(r1 +");
    not_a_slot:
        __description("arena stack: r12 is not a slot"),
        __success,
        __retval("1");
    no_bound_from_slot:
        __description("arena stack: r12 has no bound from a slot"),
        __failure,
        __msg("math between fp pointer and register with unbounded min value");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct prog_test_pair_arg {
    lo: u64,
    hi: u64,
}

bpf_map! {
    user_ringbuf {
        r#type: *const [i32; 31],
        max_entries: *const [i32; 4096],
    }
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
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 64],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut last_r12: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut first_r12: u64 = 0;

extern "C" {
    fn bpf_kfunc_call_stack_arg(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64, a8: u64, a9: u64) -> u64;
    fn bpf_kfunc_call_test_pair_arg_nofit(a0: u64, a1: u64, a2: u64, a3: u64, a4: prog_test_pair_arg) -> u64;
    fn bpf_throw(a0: u64);
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_store
extern "C" fn load_store() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 34358692986;",
            "r1 = 5;",
            ".8byte 4294450299;",
            ".8byte 4293967993;",
            ".8byte 4294492793;",
            "r0 += r2;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sizes
extern "C" fn sizes() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 0x8899aabb ll;",
            ".8byte 4293926011;",
            "r0 = 1;",
            ".8byte 4293968497;",
            "if r2 != 0xbb goto 1f;",
            "r0 = 2;",
            ".8byte 4293968489;",
            "if r2 != 0xaabb goto 1f;",
            "r0 = 3;",
            ".8byte 4293968481;",
            "r3 = 0x8899aabb ll;",
            "if r2 != r3 goto 1f;",
            "r0 = 4;",
            ".8byte 4293968513;",
            "if r2 s>= 0 goto 1f;",
            "r0 = 5;",
            ".8byte 4293987442;",
            ".8byte 4293968489;",
            "if r2 != 0xbb goto 1f;",
            "r0 = 0;",
            "1:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: address
extern "C" fn address() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 49599;",
            "r1 += -8;",
            ".8byte 4295037375;",
            "r2 = 9;",
            "*(u64 *)(r1 + 0) = r2;",
            ".8byte 4294492281;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_with_frame
extern "C" fn callee_with_frame() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 47243594874;",
            ".8byte 47244119162;",
            ".8byte 4293967993;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: call
extern "C" fn call() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 8588889210;",
            "call {callee_with_frame};",
            "r6 = r0;",
            "call {callee_with_frame};",
            "r0 += r6;",
            ".8byte 4293968249;",
            "r0 += r1;",
            "exit;",
            callee_with_frame = sym callee_with_frame,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_in_the_middle
extern "C" fn callee_in_the_middle() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "call {callee_with_frame};",
            "exit;",
            callee_with_frame = sym callee_with_frame,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: call_through
extern "C" fn call_through() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 8588889210;",
            "call {callee_in_the_middle};",
            ".8byte 4293968249;",
            "r0 += r1;",
            "exit;",
            callee_in_the_middle = sym callee_in_the_middle,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: goes_down
extern "C" fn goes_down() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 4398046514183;",
            ".8byte 49599;",
            "r2 = {last_r12} ll;",
            "*(u64 *)(r2 + 0) = r1;",
            "call {goes_down};",
            "exit;",
            last_r12 = sym last_r12,
            goes_down = sym goes_down,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion
extern "C" fn recursion() {
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte 49599;",
            "r2 = {first_r12} ll;",
            "*(u64 *)(r2 + 0) = r1;",
            "call {goes_down};",
            "r1 = {last_r12} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "r2 = {first_r12} ll;",
            "r2 = *(u64 *)(r2 + 0);",
            "r1 -= r2;",
            "r0 = 0;",
            "if r1 < 8192 goto +2;",
            "if r1 > 32736 goto +1;",
            "r0 = 1;",
            "exit;",
            first_r12 = sym first_r12,
            last_r12 = sym last_r12,
            goes_down = sym goes_down,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: large_frame
extern "C" fn large_frame() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 1792) = 0;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: goes_down_with_leaf
extern "C" fn goes_down_with_leaf() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 4398046514183;",
            "call {large_frame};",
            "call {goes_down_with_leaf};",
            "exit;",
            large_frame = sym large_frame,
            goes_down_with_leaf = sym goes_down_with_leaf,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: recursion_above_large_frame
extern "C" fn recursion_above_large_frame() {
    unsafe {
        core::arch::asm!(
            "call {goes_down_with_leaf};",
            "exit;",
            goes_down_with_leaf = sym goes_down_with_leaf,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: helper
extern "C" fn helper() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 17178823802;",
            "call 7;",
            "call 5;",
            ".8byte 4293967993;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_through
extern "C" fn store_through(_addr: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 274877910023;",
            ".8byte 335003257978;",
            ".8byte 4295037375;",
            "r2 = 5;",
            "*(u64 *)(r1 + 0) = r2;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pass_address
extern "C" fn pass_address() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 49599;",
            "r1 += -16;",
            "call {store_through};",
            ".8byte 4293967993;",
            "exit;",
            store_through = sym store_through,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwinds
extern "C" fn unwinds() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte -2093958;",
            "r0 = 0;",
            ".8byte 4245;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwinds_through
extern "C" fn unwinds_through() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call {unwinds};",
            ".8byte 135397;",
            "r0 = 0;",
            "exit;",
            ".8byte 4245;",
            unwinds = sym unwinds,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: unwind
extern "C" fn unwind() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 25768758394;",
            "call {unwinds_through};",
            ".8byte 135397;",
            "r0 = 1;",
            "exit;",
            ".8byte 4293967993;",
            "exit;",
            unwinds_through = sym unwinds_through,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_7args
extern "C" fn callee_7args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64, _g: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r0 = *(u64 *)(r11 + 8);",
            ".8byte 4293921915;",
            "r0 = *(u64 *)(r11 + 16);",
            ".8byte 4294446203;",
            "r6 = r5;",
            "call 7;",
            ".8byte 4293967993;",
            ".8byte 4294492537;",
            "r0 *= 10;",
            "r0 += r1;",
            "r0 *= 10;",
            "r0 += r6;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_args
extern "C" fn stack_args() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 4299261217914;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callee_7args};",
            ".8byte 4293968249;",
            "r0 += r1;",
            "exit;",
            callee_7args = sym callee_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: kfunc_stack_args
extern "C" fn kfunc_stack_args() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 4299261217914;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 40) = 10;",
            "*(u64 *)(r11 - 32) = 9;",
            "*(u64 *)(r11 - 24) = 8;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {bpf_kfunc_call_stack_arg};",
            ".8byte 4293968249;",
            "r0 += r1;",
            "exit;",
            bpf_kfunc_call_stack_arg = sym bpf_kfunc_call_stack_arg,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: throw_stack_args_jit
extern "C" fn throw_stack_args_jit() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callee_7args};",
            "r1 = r0;",
            "call {bpf_throw};",
            "exit;",
            bpf_throw = sym bpf_throw,
            callee_7args = sym callee_7args,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: throw_stack_args
extern "C" fn throw_stack_args() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 16) = 7;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callee_7args};",
            "r1 = r0;",
            "call {bpf_throw};",
            "exit;",
            bpf_throw = sym bpf_throw,
            callee_7args = sym callee_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: kfunc_5args_6slots
extern "C" fn kfunc_5args_6slots() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 4299261217914;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {bpf_kfunc_call_test_pair_arg_nofit};",
            ".8byte 4293968249;",
            "r0 += r1;",
            "exit;",
            bpf_kfunc_call_test_pair_arg_nofit = sym bpf_kfunc_call_test_pair_arg_nofit,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loaded_is_number
extern "C" fn loaded_is_number() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = r10;",
            ".8byte 4293926011;",
            ".8byte 4293968249;",
            "r0 = *(u64 *)(r1 - 8);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: address_is_number
extern "C" fn address_is_number() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 49599;",
            "r0 = *(u64 *)(r1 + 0);",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_not_first
extern "C" fn adj_not_first() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 68719479815;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_twice
extern "C" fn adj_twice() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 68719479815;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_negative
extern "C" fn adj_negative() {
    unsafe {
        core::arch::asm!(
            ".8byte -68719473657;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_zero
extern "C" fn adj_zero() {
    unsafe {
        core::arch::asm!(
            ".8byte 3079;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_unaligned
extern "C" fn adj_unaligned() {
    unsafe {
        core::arch::asm!(
            ".8byte 34359741447;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj_large
extern "C" fn adj_large() {
    unsafe {
        core::arch::asm!(
            ".8byte 140806207835143;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mov_to
extern "C" fn mov_to() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 7359;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mov_imm
extern "C" fn mov_imm() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 3255;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: add_reg
extern "C" fn add_reg() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 7183;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: adj32
extern "C" fn adj32() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479812;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: sub_imm
extern "C" fn sub_imm() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479831;",
            ".8byte 439;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: add_from
extern "C" fn add_from() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 49423;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: mov32_from
extern "C" fn mov32_from() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 49596;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: load_to
extern "C" fn load_to() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 4294487161;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_from
extern "C" fn store_from() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 4294494843;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: store_itself
extern "C" fn store_itself() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 4294495355;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: atomic
extern "C" fn atomic() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 4294450395;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump
extern "C" fn jump() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 3093;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: r13
extern "C" fn r13() {
    unsafe {
        core::arch::asm!(
            ".8byte 439;",
            ".8byte 53695;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: local_atomic
extern "C" fn local_atomic() {
    unsafe {
        core::arch::asm!(
            ".8byte 4294445690;",
            ".8byte 17600775461595;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: jump_to_adj
extern "C" fn jump_to_adj() {
    unsafe {
        core::arch::asm!(
            "1:",
            ".8byte 68719479815;",
            "call 7;",
            "if r0 != 0 goto 1b;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_cb
extern "C" fn loop_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 4293926011;",
            "r4 = *(u64 *)(r2 + 0);",
            ".8byte 4293969273;",
            "r4 += r5;",
            "*(u64 *)(r2 + 0) = r4;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback
extern "C" fn callback() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 433791175802;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 10;",
            "r2 = {loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            ".8byte 4294492537;",
            "r0 += r1;",
            "exit;",
            loop_cb = sym loop_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: add_index_cb
extern "C" fn add_index_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = *(u64 *)(r2 + 0);",
            "r3 += r1;",
            "*(u64 *)(r2 + 0) = r3;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: full_frame_cb
extern "C" fn full_frame_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 4293926011;",
            "*(u64 *)(r10 - 2008) = r1;",
            "r3 = r2;",
            "r1 = 3;",
            "r2 = {add_index_cb} ll;",
            "r4 = 0;",
            "call 181;",
            "r0 = 0;",
            "exit;",
            add_index_cb = sym add_index_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_full_frame
extern "C" fn callback_full_frame() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 2;",
            "r2 = {full_frame_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            full_frame_cb = sym full_frame_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_loop_cb
extern "C" fn calls_loop_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "call {loop_cb};",
            "exit;",
            loop_cb = sym loop_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_calls_backward
extern "C" fn callback_calls_backward() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 100;",
            "r2 = r10;",
            "r2 += -8;",
            "call {loop_cb};",
            "r1 = 10;",
            "r2 = {calls_loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            loop_cb = sym loop_cb,
            calls_loop_cb = sym calls_loop_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_loop_cb
extern "C" fn loops_loop_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = {loop_cb} ll;",
            "r7 = r2;",
            "call {callee_with_frame};",
            "r1 = 2;",
            "r2 = r6;",
            "r3 = r7;",
            "r4 = 0;",
            "call 181;",
            "r0 = 0;",
            "exit;",
            loop_cb = sym loop_cb,
            callee_with_frame = sym callee_with_frame,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_names_backward
extern "C" fn callback_names_backward() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 5;",
            "r2 = {loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r1 = 3;",
            "r2 = {loops_loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            loop_cb = sym loop_cb,
            loops_loop_cb = sym loops_loop_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: far_from_r12_cb
extern "C" fn far_from_r12_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r6 = r2;",
            "call {callee_in_the_middle};",
            "r1 = *(u64 *)(r6 + 0);",
            "r1 += r0;",
            "*(u64 *)(r6 + 0) = r1;",
            "r0 = 0;",
            "exit;",
            callee_in_the_middle = sym callee_in_the_middle,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: loops_far_from_r12_cb
extern "C" fn loops_far_from_r12_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r3 = r2;",
            "r1 = 2;",
            "r2 = {far_from_r12_cb} ll;",
            "r4 = 0;",
            "call 181;",
            "r0 = 0;",
            "exit;",
            far_from_r12_cb = sym far_from_r12_cb,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_in_callback
extern "C" fn callback_in_callback() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 3;",
            "r2 = {loops_far_from_r12_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            loops_far_from_r12_cb = sym loops_far_from_r12_cb,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: call_of_callback
extern "C" fn call_of_callback() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 1;",
            "r2 = {loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r1 = 1;",
            "r2 = r10;",
            "r2 += -8;",
            "call {loop_cb};",
            "exit;",
            loop_cb = sym loop_cb,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callx_of_callback
extern "C" fn callx_of_callback() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 1;",
            "r2 = {loop_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r1 = 1;",
            "r2 = r10;",
            "r2 += -8;",
            "r6 = {loop_cb} ll;",
            "callx r6;",
            "exit;",
            loop_cb = sym loop_cb,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: drain_cb
extern "C" fn drain_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_of_drain
extern "C" fn callback_of_drain() {
    unsafe {
        core::arch::asm!(
            "r1 = {user_ringbuf} ll;",
            "r2 = {drain_cb} ll;",
            "r3 = 0;",
            "r4 = 0;",
            "call 209;",
            "exit;",
            user_ringbuf = sym user_ringbuf,
            drain_cb = sym drain_cb,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: may_goto_keeps_r12
extern "C" fn may_goto_keeps_r12() {
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte 184683072634;",
            ".8byte 50879;",
            "r7 = 0;",
            "1:",
            ".8byte 131301;",
            "r7 += 1;",
            "if r7 < 200000 goto 1b;",
            "r0 = 1;",
            "if r7 != 200000 goto 2f;",
            "r0 = 2;",
            ".8byte 49599;",
            "if r1 != r6 goto 2f;",
            ".8byte 4294492281;",
            "2:",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spin_cb
extern "C" fn spin_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r3 = *(u64 *)(r2 + 0);",
            "r3 += 1;",
            "*(u64 *)(r2 + 0) = r3;",
            "1:",
            ".8byte 65765;",
            "goto 1b;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: loop_ends_early
extern "C" fn loop_ends_early() {
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte 433791175802;",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 8388608;",
            "r2 = {spin_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 *= 10;",
            "r1 = *(u64 *)(r10 - 8);",
            "r0 += r1;",
            ".8byte 4294492537;",
            "r0 += r1;",
            "exit;",
            spin_cb = sym spin_cb,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call
extern "C" fn tail_call() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 0;",
            "exit;",
            jmp_table = sym jmp_table,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: ld_abs
extern "C" fn ld_abs() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r6 = r1;",
            "r0 = *(u8 *)skb[0];",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: frame_16
extern "C" fn frame_16() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: frame_16k_calls_16
extern "C" fn frame_16k_calls_16() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 70368744180743;",
            "call {frame_16};",
            "exit;",
            frame_16 = sym frame_16,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: frame_16k
extern "C" fn frame_16k() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 70368744180743;",
            ".8byte 20401097850;",
            ".8byte 3221274745;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: depth_max
extern "C" fn depth_max() {
    unsafe {
        core::arch::asm!(
            ".8byte 70368744180743;",
            "call {frame_16k};",
            "exit;",
            frame_16k = sym frame_16k,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: depth_too_large
extern "C" fn depth_too_large() {
    unsafe {
        core::arch::asm!(
            ".8byte 70368744180743;",
            "call {frame_16};",
            "call {frame_16k_calls_16};",
            "exit;",
            frame_16 = sym frame_16,
            frame_16k_calls_16 = sym frame_16k_calls_16,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotox_to_adj
extern "C" fn gotox_to_adj() {
    unsafe {
        core::arch::asm!(
            ".pushsection .jumptables,\"\",@progbits;",
            "jt_0:",
            ".quad out_0 - syscall;",
            ".quad first_0 - syscall;",
            ".size jt_0, 16;",
            ".global jt_0;",
            ".popsection;",
            "first_0:",
            ".8byte 68719479815;",
            "if r1 == 0 goto out_0;",
            "call 7;",
            "r0 &= 1;",
            "r0 <<= 3;",
            "r2 = jt_0 ll;",
            "r2 += r0;",
            "r2 = *(u64 *)(r2 + 0);",
            "r1 = 0;",
            ".8byte 525;",
            "out_0:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotox_first_insn_cb
extern "C" fn gotox_first_insn_cb() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".pushsection .jumptables,\"\",@progbits;",
            "jt_1:",
            ".quad first_1 - .text;",
            ".size jt_1, 8;",
            ".global jt_1;",
            ".popsection;",
            "first_1:",
            "r3 = *(u64 *)(r2 + 0);",
            "if r3 != 0 goto second_1;",
            "r3 = 1;",
            "*(u64 *)(r2 + 0) = r3;",
            "r6 = r2;",
            "r7 = 10;",
            "r8 = 100;",
            ".8byte 51647;",
            "r3 = jt_1 ll;",
            "r3 = *(u64 *)(r3 + 0);",
            ".8byte 781;",
            "second_1:",
            "r0 = *(u64 *)(r6 + 0);",
            "r0 += r7;",
            "r0 += r8;",
            ".8byte 50111;",
            "r3 -= r9;",
            "r0 += r3;",
            "*(u64 *)(r2 + 0) = r0;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: gotox_first_insn_of_callback
extern "C" fn gotox_first_insn_of_callback() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            "r1 = 1;",
            "r2 = {gotox_first_insn_cb} ll;",
            "r3 = r10;",
            "r3 += -8;",
            "r4 = 0;",
            "call 181;",
            "r0 = *(u64 *)(r10 - 8);",
            "exit;",
            gotox_first_insn_cb = sym gotox_first_insn_cb,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: packet_write_prologue
extern "C" fn packet_write_prologue() {
    unsafe {
        core::arch::asm!(
            ".8byte 206158433287;",
            "r2 = *(u32 *)(r1 + 76);",
            "r3 = *(u32 *)(r1 + 80);",
            "r4 = r2;",
            "r4 += 1;",
            "r0 = 1;",
            "if r4 > r3 goto 1f;",
            "r0 = 7;",
            "*(u8 *)(r2 + 0) = r0;",
            ".8byte 4294446203;",
            ".8byte 4294492281;",
            "1:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: not_a_slot
extern "C" fn not_a_slot() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = 0;",
            "*(u64 *)(r10 - 16) = r1;",
            ".8byte 49599;",
            ".8byte 49855;",
            "r0 = 0;",
            "if r1 == 0 goto 1f;",
            "r0 = 1;",
            "1:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: no_bound_from_slot
extern "C" fn no_bound_from_slot() {
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call 7;",
            "*(u64 *)(r10 - 16) = r0;",
            ".8byte 49599;",
            ".8byte 49855;",
            "if r0 > 7 goto 1f;",
            "r3 = r10;",
            "r3 += -16;",
            "r3 += r1;",
            "r0 = *(u8 *)(r3 + 0);",
            "1:",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/verifier_arena_stack.rs");

bpf_object!("GPL");
