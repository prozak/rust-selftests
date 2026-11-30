// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_rbtree_search_kptr.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_rbtree_search_kptr.rs
// (include!d below): less, rbtree_search_kptr, less_r, rbtree_search_kptr_ref.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_rbtree_search_kptr` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: less rbtree_search_kptr less_r rbtree_search_kptr_ref

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: node_data_id local struct node_data
// BTF_TYPE_ID: tree_node_id local struct tree_node
// BTF_TYPE_ID: tree_node_ref_id local struct tree_node_ref

use bpf_rs_core::{bpf_object, btf_type_tags, test_tags};
use core::ffi::c_void;

test_tags! {
    rbtree_search_kptr:
        __success,
        __retval("0");
    rbtree_search_kptr_ref:
        __success,
        __retval("0");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    tree_node.node_data: kptr;
    tree_node_ref.node_data: kptr;
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_rb_node {
    __opaque: [u64; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_spin_lock {
    val: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_rb_root {
    __opaque: [u64; 2],
}

#[link_section = ".data.A"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lock: bpf_spin_lock = bpf_spin_lock { val: 0 };
core::arch::global_asm!(".hidden lock");

#[btf_macros::btf_tag(decl_tag = "contains:tree_node:node")]
#[link_section = ".data.A"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut root: bpf_rb_root = bpf_rb_root { __opaque: [0, 0] };
core::arch::global_asm!(".hidden root");

#[link_section = ".data.B"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lock_r: bpf_spin_lock = bpf_spin_lock { val: 0 };
core::arch::global_asm!(".hidden lock_r");

#[btf_macros::btf_tag(decl_tag = "contains:tree_node_ref:node")]
#[link_section = ".data.B"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut root_r: bpf_rb_root = bpf_rb_root { __opaque: [0, 0] };
core::arch::global_asm!(".hidden root_r");

extern "C" {
    fn bpf_rbtree_add(a0: *mut c_void, a1: *mut c_void, a2: *mut c_void) -> i32;
    fn bpf_rbtree_root(a0: *mut c_void) -> *mut c_void;
    fn bpf_obj_drop(a0: *mut c_void);
    fn bpf_rbtree_left(a0: *mut c_void, a1: *mut c_void) -> *mut c_void;
    fn bpf_rbtree_right(a0: *mut c_void, a1: *mut c_void) -> *mut c_void;
    fn bpf_rbtree_first(a0: *mut c_void) -> *mut c_void;
    fn bpf_rbtree_remove(a0: *mut c_void, a1: *mut c_void) -> *mut c_void;
    fn bpf_obj_new(a0: u64) -> *mut c_void;
    fn bpf_refcount_acquire(a0: *mut c_void) -> *mut c_void;
}

include!("hand/plain_c_rbtree_search_kptr.rs");

bpf_object!("GPL");
