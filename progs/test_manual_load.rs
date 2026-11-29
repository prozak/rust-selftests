// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/test_manual_load.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/test_manual_load.rs
// (include!d below): prog1, prog2, prog3, prog4, prog5.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py test_manual_load` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: prog1 prog2 prog3 prog4 prog5

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object};
use core::ffi::c_void;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut prog1_called: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut prog2_called: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut prog3_called: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut prog4_called: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut prog5_sz: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut test_pid: u32 = 0;

include!("hand/test_manual_load.rs");

bpf_object!("GPL");
