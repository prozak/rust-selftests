// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/plain_c_tracing_stack_arg_tailcall_tgt.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_tracing_stack_arg_tailcall_tgt.rs
// (include!d below): callee_stack, call_stack, subprog_tail, run.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_tracing_stack_arg_tailcall_tgt` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: callee_stack call_stack subprog_tail run

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    run:
        __success,
        __retval("0"),
        __arch_x86_64,
        __arch_arm64;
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
static mut base: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut ret_stack: u64 = 0;

include!("hand/plain_c_tracing_stack_arg_tailcall_tgt.rs");

bpf_object!("GPL");
