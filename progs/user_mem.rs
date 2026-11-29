// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/user_mem.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/user_mem.rs
// (include!d below): user_mem_test, user_mem_nonsleepable, user_mem_no_sysadmin.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py user_mem` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: user_mem_test user_mem_nonsleepable user_mem_no_sysadmin

use bpf_rs_core::{bpf_object, test_tags};
use btf_macros::btf;
use core::ffi::c_void;

test_tags! {
    user_mem_nonsleepable:
        __failure,
        __msg("program must be sleepable to call sleepable kfunc bpf_user_anon_mmap"),
        __msg("cannot be used in non-sleepable program");
    user_mem_no_sysadmin:
        __failure_unpriv,
        __caps_unpriv("39 | 38"),
        __msg_unpriv("calling kernel function bpf_user_anon_mmap is not allowed");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
/// An opaque stand-in for the kernel's: only pointed at.
#[allow(non_camel_case_types)]
#[btf]
struct pt_regs {}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut monitored_pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut action: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map_len: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut map_prot: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut user_addr: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut ret: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut copy_size: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut copy_flags: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static insns: [u8; 10] = [243, 15, 30, 250, 184, 42, 0, 0, 0, 195];

#[no_mangle]
#[allow(non_upper_case_globals)]
static data: [i8; 24] = [102, 97, 117, 108, 116, 45, 101, 110, 97, 98, 108, 101, 100, 32, 66, 80, 70, 32, 119, 114, 105, 116, 101, 0];

extern "C" {
    fn bpf_user_munmap(a0: u64, a1: u64) -> i32;
    fn bpf_user_anon_mmap(a0: u64, a1: u64) -> u64;
    fn bpf_copy_to_user(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: u64) -> i32;
}

include!("hand/user_mem.rs");

bpf_object!("GPL");
