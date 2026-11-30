// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/plain_c_iters.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_iters.rs
// (include!d below): iter_err_too_permissive2, iter_err_too_permissive3, nest_2, nest_1, iter_subprog_check_stacksafe, clean_live_states.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_iters` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: iter_err_too_permissive2 iter_err_too_permissive3 nest_2 nest_1 iter_subprog_check_stacksafe clean_live_states

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    iter_err_too_permissive2:
        __failure,
        __msg("invalid mem access 'map_value_or_null'");
    iter_err_too_permissive3:
        __failure,
        __msg("invalid mem access 'map_value_or_null'");
    iter_subprog_check_stacksafe:
        __success,
        __retval("0");
    clean_live_states:
        __success;
}

bpf_map! {
    hash_map {
        r#type: *const [i32; 1],
        key: *const i32,
        value: *const i32,
        max_entries: *const [i32; 1000],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut upper: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut select_n: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut result: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut my_pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut global: u64 = 0;

#[allow(non_upper_case_globals)]
#[export_name = "clean_live_states.____fmt"]
static clean_live_states_____fmt: [i8; 3] = [37, 115, 0];

include!("hand/plain_c_iters.rs");

bpf_object!("GPL");
