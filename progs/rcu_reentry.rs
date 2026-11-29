// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/rcu_reentry.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/rcu_reentry.rs
// (include!d below): reenter.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py rcu_reentry` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

use bpf_rs_core::{bpf_map, bpf_object};
#[allow(unused_imports)]
use core::ffi::c_void;

bpf_map! {
    task_stg {
        r#type: *const [i32; 29],
        map_flags: *const [i32; 1],
        key: *const i32,
        value: *const u64,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut target_pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut hits: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut get_errs: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut del_errs: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut done: i32 = 0;

include!("hand/rcu_reentry.rs");

bpf_object!("GPL");
