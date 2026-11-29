// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/modify_return_width.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/modify_return_width.rs
// (include!d below): mod_int, exit_int, mod_bool, exit_bool.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py modify_return_width` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: mod_int exit_int mod_bool exit_bool

use bpf_rs_core::{bpf_object};
#[allow(unused_imports)]
use core::ffi::c_void;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut value: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut int_ret: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut bool_ret: u64 = 0;

include!("hand/modify_return_width.rs");

bpf_object!("GPL");
