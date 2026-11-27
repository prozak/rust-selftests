// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_stack_arg_order.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_stack_arg_order` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: subprog_bad_order_6args stack_arg_load_after_store subprog_call_before_load_6args stack_arg_load_after_call subprog_pruning_call_before_load_6args stack_arg_pruning_load_after_call subprog_bad_ptr_7args callback_6args subprog_call_bad_ptr_7args stack_arg_read_without_write_1 stack_arg_read_without_write_2 stack_arg_read_with_short_bridge_write stack_arg_sync_callback stack_arg_async_callback

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    stack_arg_load_after_store:
        __description("stack_arg: r11 load after r11 store"),
        __failure,
        __msg("r11 load must be before any r11 store or call insn"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_load_after_call:
        __description("stack_arg: r11 load after a call"),
        __failure,
        __msg("r11 load must be before any r11 store or call insn"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_pruning_load_after_call:
        __description("stack_arg: pruning keeps r11 load ordering"),
        __failure,
        __flag("BPF_F_TEST_STATE_FREQ"),
        __msg("r11 load must be before any r11 store or call insn"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_read_without_write_1:
        __description("stack_arg: read without caller write"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_read_without_write_2:
        __description("stack_arg: read with not-initialized caller write"),
        __failure,
        __msg("callee expects 7 args, stack arg1 is not initialized"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_read_with_short_bridge_write:
        __description("stack_arg: unreliable callee with too few stack args"),
        __failure,
        __msg("callee expects 7 args, stack arg2 is not initialized"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_sync_callback:
        __description("stack_arg: synchronous callback with stack args"),
        __failure,
        __msg("callback subprog cannot have stack args"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
    stack_arg_async_callback:
        __description("stack_arg: asynchronous callback with stack args"),
        __failure,
        __msg("callback subprog cannot have stack args"),
        __btf_func_path("btf__verifier_stack_arg_order.bpf.o");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_timer {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct timer_value {
    timer: bpf_timer,
}

bpf_map! {
    timer_map {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const timer_value,
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_bad_order_6args
extern "C" fn subprog_bad_order_6args(_a: i32, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r11 - 8) = r1;",
            "r0 = *(u64 *)(r11 + 8);",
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
// BPF_NAKED: stack_arg_load_after_store
extern "C" fn stack_arg_load_after_store() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_bad_order_6args};",
            "exit;",
            subprog_bad_order_6args = sym subprog_bad_order_6args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_call_before_load_6args
extern "C" fn subprog_call_before_load_6args(_a: i32, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r0 = *(u64 *)(r11 + 8);",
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
// BPF_NAKED: stack_arg_load_after_call
extern "C" fn stack_arg_load_after_call() {
    unsafe {
        core::arch::asm!(
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_call_before_load_6args};",
            "exit;",
            subprog_call_before_load_6args = sym subprog_call_before_load_6args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_pruning_call_before_load_6args
extern "C" fn subprog_pruning_call_before_load_6args(_a: i32, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "if r1 s> 0 goto l0_0;",
            "goto l1_0;",
            "l0_0:",
            "call 7;",
            "l1_0:",
            "r0 = *(u64 *)(r11 + 8);",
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
// BPF_NAKED: stack_arg_pruning_load_after_call
extern "C" fn stack_arg_pruning_load_after_call() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = r0;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_pruning_call_before_load_6args};",
            "exit;",
            subprog_pruning_call_before_load_6args = sym subprog_pruning_call_before_load_6args,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_bad_ptr_7args
extern "C" fn subprog_bad_ptr_7args(_a: *mut c_void, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32, _g: i32) {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "r1 = *(u64 *)(r11 + 16);",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callback_6args
extern "C" fn callback_6args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r11 + 8);",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_call_bad_ptr_7args
extern "C" fn subprog_call_bad_ptr_7args() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r11 - 8) = 0;",
            "call {subprog_bad_ptr_7args};",
            "exit;",
            subprog_bad_ptr_7args = sym subprog_bad_ptr_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_read_without_write_1
extern "C" fn stack_arg_read_without_write_1() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "call {subprog_bad_ptr_7args};",
            "exit;",
            subprog_bad_ptr_7args = sym subprog_bad_ptr_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_read_without_write_2
extern "C" fn stack_arg_read_without_write_2() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "*(u64 *)(r11 - 8) = 0;",
            "*(u64 *)(r11 - 16) = 0;",
            "call {subprog_bad_ptr_7args};",
            "call {subprog_bad_ptr_7args};",
            "exit;",
            subprog_bad_ptr_7args = sym subprog_bad_ptr_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_read_with_short_bridge_write
extern "C" fn stack_arg_read_with_short_bridge_write() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "r2 = 0;",
            "r3 = 0;",
            "r4 = 0;",
            "r5 = 0;",
            "*(u64 *)(r11 - 8) = 0;",
            "*(u64 *)(r11 - 16) = 0;",
            "call {subprog_bad_ptr_7args};",
            "call {subprog_call_bad_ptr_7args};",
            "exit;",
            subprog_bad_ptr_7args = sym subprog_bad_ptr_7args,
            subprog_call_bad_ptr_7args = sym subprog_call_bad_ptr_7args,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_sync_callback
extern "C" fn stack_arg_sync_callback() {
    unsafe {
        core::arch::asm!(
            "r6 = 0;",
            "*(u64 *)(r11 - 8) = r6;",
            "r1 = 1;",
            "r2 = {callback_6args};",
            "r3 = 0;",
            "r4 = 0;",
            "call 181;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callback_6args_sym};",
            "r0 = 0;",
            "exit;",
            callback_6args = in(reg) callback_6args as usize,
            callback_6args_sym = sym callback_6args,
            out("r0") _,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            out("r6") _,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_arg_async_callback
extern "C" fn stack_arg_async_callback() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r1 = {timer_map} ll;",
            "r2 = r10;",
            "r2 += -4;",
            "call 1;",
            "if r0 == 0 goto l0_1;",
            "r6 = r0;",
            "r7 = 0;",
            "*(u64 *)(r11 - 8) = r7;",
            "r1 = r6;",
            "r2 = {callback_6args};",
            "call 170;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callback_6args_sym};",
            "l0_1:",
            "r0 = 0;",
            "exit;",
            timer_map = sym timer_map,
            callback_6args = in(reg) callback_6args as usize,
            callback_6args_sym = sym callback_6args,
            out("r0") _,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r4") _,
            out("r5") _,
            out("r6") _,
            out("r7") _,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
