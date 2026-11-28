// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

// Translation of tools/testing/selftests/bpf/progs/kfunc_implicit_args.c,
// bpf-rs-core idiom.
//
// bpf_testmod's KF_IMPLICIT_ARGS kfuncs take a trailing `struct bpf_prog_aux
// *aux` the verifier supplies, so a program calls them without it
// (bpf_kfunc_implicit_arg(5) returns 5, _legacy(3, 4) returns 7), while the
// explicit `_legacy_impl(5, 6, NULL)` variant is a plain kfunc (11). The
// NEGATIVE program calls `bpf_kfunc_implicit_arg_impl`, a name the module's
// BTF has but exports no address for, so the load fails with the message
// declared below. The three positives carry the C's __retval expectations.
// Kfunc prototypes are mirrored from the kernel BTF; `bpf_prog_aux` is only
// pointed at, so it stays opaque. Sibling: kfunc_implicit_args_tracing.rs.

use bpf_rs_core::bpf_object;
use bpf_rs_core::test_tags;
use core::ffi::c_void;

#[allow(non_camel_case_types)]
#[repr(C)]
struct bpf_prog_aux {
    _opaque: [u8; 0],
}

extern "C" {
    fn bpf_kfunc_implicit_arg(a: i32) -> i32;
    fn bpf_kfunc_implicit_arg_impl(a: i32, aux: *mut bpf_prog_aux) -> i32; /* illegal */
    fn bpf_kfunc_implicit_arg_legacy(a: i32, b: i32) -> i32;
    fn bpf_kfunc_implicit_arg_legacy_impl(a: i32, b: i32, aux: *mut bpf_prog_aux) -> i32;
}

test_tags! {
    test_kfunc_implicit_arg: __retval(5);
    test_kfunc_implicit_arg_impl_illegal: __failure, __msg("cannot find address for kernel function bpf_kfunc_implicit_arg_impl");
    test_kfunc_implicit_arg_legacy: __log_level(2), __msg(": .12....... (85) call bpf_kfunc_implicit_arg_legacy#"), __retval(7);
    test_kfunc_implicit_arg_legacy_impl: __log_level(2), __msg(": .123...... (85) call bpf_kfunc_implicit_arg_legacy_impl#"), __retval(11);
    implicit_arg_jump_to_call: __retval(5);
    implicit_arg_after_may_goto: __retval(5);
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn test_kfunc_implicit_arg(_ctx: *mut c_void) -> i32 {
    unsafe { bpf_kfunc_implicit_arg(5) }
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn test_kfunc_implicit_arg_impl_illegal(_ctx: *mut c_void) -> i32 {
    unsafe { bpf_kfunc_implicit_arg_impl(5, core::ptr::null_mut()) }
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn test_kfunc_implicit_arg_legacy(_ctx: *mut c_void) -> i32 {
    unsafe { bpf_kfunc_implicit_arg_legacy(3, 4) }
}

#[link_section = "syscall"]
#[no_mangle]
extern "C" fn test_kfunc_implicit_arg_legacy_impl(_ctx: *mut c_void) -> i32 {
    unsafe { bpf_kfunc_implicit_arg_legacy_impl(5, 6, core::ptr::null_mut()) }
}

/*
 * The two asm programs of the C, as scripts/naked_gen.py writes them
 * (BPF_NAKED copies). implicit_arg_jump_to_call: the verifier adds 'r2 = aux'
 * in front of the call; a jump to the call has to execute the new insn, the
 * kfunc returns -EINVAL when aux is NULL. implicit_arg_after_may_goto: r0 and
 * r1 are live at may_goto, r2 is the first register that is not; the insns
 * that the verifier adds for may_goto are free to use r2, 'r2 = aux' comes
 * behind them.
 */
#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: implicit_arg_jump_to_call
extern "C" fn implicit_arg_jump_to_call() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = 5;",
            "r2 = 0;",
            "if r0 != 0 goto 1f;",
            "r2 = 0;",
            "1:",
            "call {bpf_kfunc_implicit_arg};",
            "exit;",
            bpf_kfunc_implicit_arg = sym bpf_kfunc_implicit_arg,
            options(nostack)
        );
    }
}

#[link_section = "syscall"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: implicit_arg_after_may_goto
extern "C" fn implicit_arg_after_may_goto() {
    unsafe {
        core::arch::asm!(
            "r6 = 1;",
            "1:",
            "r0 = r6;",
            "r1 = r6;",
            "may_goto 2f;",
            "call {bpf_kfunc_implicit_arg};",
            "if r0 != r6 goto 2f;",
            "r6 += 1;",
            "if r6 < 5 goto 1b;",
            "r0 = r6;",
            "2:",
            "exit;",
            bpf_kfunc_implicit_arg = sym bpf_kfunc_implicit_arg,
            options(nostack)
        );
    }
}

bpf_object!("GPL");
