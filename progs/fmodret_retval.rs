// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/fmodret_retval.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/fmodret_retval.rs
// (include!d below): called, tagged_ctx, other_error, throws, returns_eperm, exception_cb, returns_two_errors, exception_cb_two_paths, not_a_target, tag_in_vmlinux, tag_of_vmlinux, tail_call.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py fmodret_retval` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: called tagged_ctx other_error two_paths range negated_bool high_bits zero_extended pointer throws returns_eperm exception_cb returns_two_errors exception_cb_two_paths not_a_target tag_in_vmlinux tag_of_vmlinux tail_call

// (from the hand file)
// C_LAYOUT: .bss

use bpf_rs_core::{arg_tags, bpf_map, bpf_object, test_tags};
#[allow(unused_imports)]
use core::ffi::c_void;

test_tags! {
    called:
        __success;
    tagged_ctx:
        __success;
    other_error:
        __failure,
        __msg("At program exit the register R0 should be 0 or one of -27,-22");
    two_paths:
        __success;
    range:
        __failure,
        __msg("R0 should be 0 or one of -27,-22");
    negated_bool:
        __success;
    high_bits:
        __failure,
        __msg("R0 should be 0 or one of -27,-22");
    zero_extended:
        __failure,
        __msg("R0 should be 0 or one of -28,-14");
    pointer:
        __failure,
        __msg("R0 is not a known value (ctx)");
    throws:
        __failure,
        __msg("At program exit the register R1 should be 0 or one of -13");
    exception_cb:
        __failure,
        __msg("R0 should be 0 or one of -27,-22");
    exception_cb_two_paths:
        __success;
    not_a_target:
        __failure,
        __msg("bpf_testmod_retval_minus_one() is not modifiable");
    tag_in_vmlinux:
        __success;
    tag_of_vmlinux:
        __failure,
        __msg("do_epoll_create() is not modifiable");
    tail_call:
        __failure,
        __msg("tail calls are not allowed in fmod_ret programs with restricted return values");
}

arg_tags! {
    tagged_ctx: 0: "arg:ctx";
}

bpf_map! {
    jmp_table {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut deny: bool = false;

extern "C" {
    fn bpf_throw(a0: u64);
}

#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_paths
extern "C" fn two_paths() {
    unsafe {
        core::arch::asm!(
            "r2 = *(u64 *)(r1 + 0);",
            "r0 = -27;",
            "if r2 == 7 goto 1f;",
            "r0 = -22;",
            "1:",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: range
extern "C" fn range() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 0);",
            "if r0 s< -27 goto 1f;",
            "if r0 s> -22 goto 1f;",
            "exit;",
            "1:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "fmod_ret/bpf_testmod_retval_eperm"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: negated_bool
extern "C" fn negated_bool() {
    unsafe {
        core::arch::asm!(
            "r0 = *(u64 *)(r1 + 0);",
            "w0 &= 1;",
            "w0 = -w0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: high_bits
extern "C" fn high_bits() {
    unsafe {
        core::arch::asm!(
            "r0 = 1;",
            "r0 <<= 32;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "fmod_ret/bpf_testmod_retval_long"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: zero_extended
extern "C" fn zero_extended() {
    unsafe {
        core::arch::asm!(
            "w0 = -14;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "fmod_ret/bpf_testmod_retval_called"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pointer
extern "C" fn pointer() {
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/fmodret_retval.rs");

bpf_object!("GPL");
