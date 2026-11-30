// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/plain_c_arena_race.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_arena_race.rs
// (include!d below): trace_zap.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_arena_race` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

use bpf_rs_core::{bpf_object, test_tags};
#[allow(unused_imports)]
use core::ffi::c_void;

test_tags! {
    trace_zap:
        __success;
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut target_tid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pause_on_zap: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut zap_entered: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut release: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timed_out: i32 = 0;

include!("hand/plain_c_arena_race.rs");

bpf_object!("GPL");
