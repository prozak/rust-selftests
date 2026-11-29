// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/arena_stack.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/arena_stack.rs
// (include!d below): start_timer.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py arena_stack` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: __kfunc_btf_root spin spin_deeper preempted interrupted scribble in_interrupt throws_nested returns_8_nested thrower throws returns_7 prog_returns_7 timer_cb start_timer

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object};
use core::ffi::c_void;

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
struct elem {
    t: bpf_timer,
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 4096],
    }
}

bpf_map! {
    timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const elem,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut interrupts: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timer_runs: i64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timer_bad: i64 = 0;

extern "C" {
    fn bpf_throw(a0: u64);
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

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spin
extern "C" fn spin(_seed: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte 4292877435;",
            "r1 += 1;",
            ".8byte 4293401723;",
            "r1 += 1;",
            ".8byte 4293926011;",
            "r1 += 1;",
            ".8byte 4294450299;",
            "r2 = 3000000;",
            "1:",
            "r2 += -1;",
            "if r2 != 0 goto 1b;",
            "r0 = 0;",
            ".8byte 4294492793;",
            "if r2 == r1 goto +1;",
            "r0 += 1;",
            "r1 -= 1;",
            ".8byte 4293968505;",
            "if r2 == r1 goto +1;",
            "r0 += 1;",
            "r1 -= 1;",
            ".8byte 4293444217;",
            "if r2 == r1 goto +1;",
            "r0 += 1;",
            "r1 -= 1;",
            ".8byte 4292919929;",
            "if r2 == r1 goto +1;",
            "r0 += 1;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: spin_deeper
extern "C" fn spin_deeper(_seed: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 549755816967;",
            ".8byte 4290780283;",
            "r6 = r1;",
            "r1 += 100;",
            "call {spin};",
            ".8byte 4290822521;",
            "if r1 == r6 goto +1;",
            "r0 += 1;",
            "exit;",
            spin = sym spin,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: preempted
extern "C" fn preempted() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call 7;",
            "r6 = r0;",
            ".8byte 4293946491;",
            "r1 = r6;",
            "if r6 & 1 goto 1f;",
            "call {spin};",
            "goto 2f;",
            "1:",
            "call {spin_deeper};",
            "2:",
            ".8byte 4293968249;",
            "if r1 == r6 goto +1;",
            "r0 += 1;",
            "exit;",
            spin = sym spin,
            spin_deeper = sym spin_deeper,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: interrupted
extern "C" fn interrupted() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call 7;",
            "r6 = r0;",
            ".8byte 4293946491;",
            "r1 = r6;",
            "call {spin_deeper};",
            ".8byte 4293968249;",
            "if r1 == r6 goto +1;",
            "r0 += 1;",
            "exit;",
            spin_deeper = sym spin_deeper,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: scribble
extern "C" fn scribble() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 549755816967;",
            ".8byte -8385414;",
            ".8byte -4191110;",
            ".8byte -521094;",
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "perf_event"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: in_interrupt
extern "C" fn in_interrupt() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte -2093958;",
            ".8byte -521094;",
            "call {scribble};",
            "r1 = {interrupts} ll;",
            "r2 = 1;",
            "lock *(u64 *)(r1 + 0) += r2;",
            "r0 = 0;",
            "exit;",
            interrupts = sym interrupts,
            scribble = sym scribble,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: throws_nested
extern "C" fn throws_nested() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call {thrower};",
            "exit;",
            thrower = sym thrower,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_8_nested
extern "C" fn returns_8_nested() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 38653660282;",
            ".8byte 4293967993;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: thrower
extern "C" fn thrower() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 274877910023;",
            "r1 = 5;",
            "call {bpf_throw};",
            "r0 = 0;",
            "exit;",
            bpf_throw = sym bpf_throw,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: throws
extern "C" fn throws() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            "call {thrower};",
            "exit;",
            thrower = sym thrower,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_7
extern "C" fn returns_7() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 34358692986;",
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
// BPF_NAKED: prog_returns_7
extern "C" fn prog_returns_7() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 68719479815;",
            ".8byte 34358692986;",
            ".8byte 4293967993;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: timer_cb
extern "C" fn timer_cb(_map: *mut c_void, _key: *mut c_void, _val: *mut c_void) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            ".8byte 137438956551;",
            ".8byte 51537513594;",
            ".8byte 137438432378;",
            "call {returns_7};",
            ".8byte 4292919673;",
            ".8byte 4294492793;",
            "r1 += r2;",
            "r1 += r0;",
            "r2 = {timer_runs} ll;",
            "r3 = 1;",
            "lock *(u64 *)(r2 + 0) += r3;",
            "if r1 == 49 goto 1f;",
            "r2 = {timer_bad} ll;",
            "lock *(u64 *)(r2 + 0) += r3;",
            "1:",
            "r0 = 0;",
            "exit;",
            timer_runs = sym timer_runs,
            timer_bad = sym timer_bad,
            returns_7 = sym returns_7,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/arena_stack.rs");

bpf_object!("GPL");
