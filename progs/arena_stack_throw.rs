// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/arena_stack_throw.c, GENERATED
// by scripts/naked_gen.py (bpf-rs-core idiom): every function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_stack_throw` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: __kfunc_btf_root calls_kfunc callee_6args on_kfunc

use bpf_rs_core::{bpf_map, bpf_object};

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 64],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut never: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut regs: [i64; 4] = [0, 0, 0, 0];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut throws: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static has_stack_arg: bool = true;

extern "C" {
    fn bpf_throw(a0: u64);
    fn bpf_kfunc_common_test();
}

// __kfunc_btf_root: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn __kfunc_btf_root() {
    unsafe {
        bpf_throw(0);
        bpf_kfunc_common_test();
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_kfunc
extern "C" fn calls_kfunc() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r1 = {never} ll;",
            "r1 = *(u64 *)(r1 + 0);",
            "if r1 == 0 goto +1;",
            "call {bpf_throw};",
            "r6 = 6;",
            "r7 = 7;",
            "r8 = 8;",
            "r9 = 9;",
            "call {bpf_kfunc_common_test};",
            "r1 = {regs} ll;",
            "*(u64 *)(r1 + 0) = r6;",
            "*(u64 *)(r1 + 8) = r7;",
            "*(u64 *)(r1 + 16) = r8;",
            "*(u64 *)(r1 + 24) = r9;",
            "r0 = 0;",
            "exit;",
            bpf_throw = sym bpf_throw,
            bpf_kfunc_common_test = sym bpf_kfunc_common_test,
            never = sym never,
            regs = sym regs,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: callee_6args
extern "C" fn callee_6args(_a: i64, _b: i64, _c: i64, _d: i64, _e: i64, _f: i64) -> i64 {
    let ret: i64;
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

#[link_section = "fentry/bpf_kfunc_common_test"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: on_kfunc
extern "C" fn on_kfunc() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "r1 = {throws} ll;",
            "r2 = 1;",
            "lock *(u64 *)(r1 + 0) += r2;",
            "r1 = 1;",
            "r2 = 2;",
            "r3 = 3;",
            "r4 = 4;",
            "r5 = 5;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {callee_6args};",
            "r1 = 0;",
            "call {bpf_throw};",
            "exit;",
            bpf_throw = sym bpf_throw,
            throws = sym throws,
            callee_6args = sym callee_6args,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

bpf_object!("GPL");
