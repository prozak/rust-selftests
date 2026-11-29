// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/struct_ops_refcounted_subprog.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/struct_ops_refcounted_subprog.rs
// (include!d below): pid_of, refcounted_subprog.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py struct_ops_refcounted_subprog` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: pid_of refcounted_subprog

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    refcounted_subprog:
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct __anon_type455 {
    a: i32,
    b: i32,
}

/// The C's struct_ops map value: the kernel's struct of this name.
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
struct bpf_testmod_ops {
    test_1: *const c_void,
    test_2: *const c_void,
    test_maybe_null: *const c_void,
    unsupported_ops: *const c_void,
    test_refcounted: extern "C" fn(*mut u64) -> i32,
    test_refcounted_multi: *const c_void,
    test_return_ref_kptr: *const c_void,
    test_trampoline_stack_args: *const c_void,
    onebyte: i8,
    unsupported: __anon_type455,
    data: i32,
    tramp_1: *const c_void,
    tramp_2: *const c_void,
    tramp_3: *const c_void,
    tramp_4: *const c_void,
    tramp_5: *const c_void,
    tramp_6: *const c_void,
    tramp_7: *const c_void,
    tramp_8: *const c_void,
    tramp_9: *const c_void,
    tramp_10: *const c_void,
    tramp_11: *const c_void,
    tramp_12: *const c_void,
    tramp_13: *const c_void,
    tramp_14: *const c_void,
    tramp_15: *const c_void,
    tramp_16: *const c_void,
    tramp_17: *const c_void,
    tramp_18: *const c_void,
    tramp_19: *const c_void,
    tramp_20: *const c_void,
    tramp_21: *const c_void,
    tramp_22: *const c_void,
    tramp_23: *const c_void,
    tramp_24: *const c_void,
    tramp_25: *const c_void,
    tramp_26: *const c_void,
    tramp_27: *const c_void,
    tramp_28: *const c_void,
    tramp_29: *const c_void,
    tramp_30: *const c_void,
    tramp_31: *const c_void,
    tramp_32: *const c_void,
    tramp_33: *const c_void,
    tramp_34: *const c_void,
    tramp_35: *const c_void,
    tramp_36: *const c_void,
    tramp_37: *const c_void,
    tramp_38: *const c_void,
    tramp_39: *const c_void,
    tramp_40: *const c_void,
}

#[link_section = ".struct_ops.link"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut testmod_refcounted_subprog: bpf_testmod_ops = bpf_testmod_ops { test_1: core::ptr::null(), test_2: core::ptr::null(), test_maybe_null: core::ptr::null(), unsupported_ops: core::ptr::null(), test_refcounted: refcounted_subprog, test_refcounted_multi: core::ptr::null(), test_return_ref_kptr: core::ptr::null(), test_trampoline_stack_args: core::ptr::null(), onebyte: 0, unsupported: __anon_type455 { a: 0, b: 0 }, data: 0, tramp_1: core::ptr::null(), tramp_2: core::ptr::null(), tramp_3: core::ptr::null(), tramp_4: core::ptr::null(), tramp_5: core::ptr::null(), tramp_6: core::ptr::null(), tramp_7: core::ptr::null(), tramp_8: core::ptr::null(), tramp_9: core::ptr::null(), tramp_10: core::ptr::null(), tramp_11: core::ptr::null(), tramp_12: core::ptr::null(), tramp_13: core::ptr::null(), tramp_14: core::ptr::null(), tramp_15: core::ptr::null(), tramp_16: core::ptr::null(), tramp_17: core::ptr::null(), tramp_18: core::ptr::null(), tramp_19: core::ptr::null(), tramp_20: core::ptr::null(), tramp_21: core::ptr::null(), tramp_22: core::ptr::null(), tramp_23: core::ptr::null(), tramp_24: core::ptr::null(), tramp_25: core::ptr::null(), tramp_26: core::ptr::null(), tramp_27: core::ptr::null(), tramp_28: core::ptr::null(), tramp_29: core::ptr::null(), tramp_30: core::ptr::null(), tramp_31: core::ptr::null(), tramp_32: core::ptr::null(), tramp_33: core::ptr::null(), tramp_34: core::ptr::null(), tramp_35: core::ptr::null(), tramp_36: core::ptr::null(), tramp_37: core::ptr::null(), tramp_38: core::ptr::null(), tramp_39: core::ptr::null(), tramp_40: core::ptr::null() };

extern "C" {
    fn bpf_task_release(a0: *mut c_void);
}

include!("hand/struct_ops_refcounted_subprog.rs");

bpf_object!("GPL");
