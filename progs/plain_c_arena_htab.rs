// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_arena_htab.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_arena_htab.rs
// (include!d below): htab_update_elem, htab_init, arena_htab_llvm.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_arena_htab` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: htab_update_elem htab_init arena_htab_llvm

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, btf_type_tags, test_tags};
use core::ffi::c_void;

test_tags! {
    arena_htab_llvm:
        __success,
        __retval("0");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
btf_type_tags! {
    htab.buckets: arena;
    htab_update_elem.0: arena;
    htab_init.0: arena;
    htab_for_user: arena;
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct htab {
    buckets: *mut c_void,
    n_buckets: i32,
}

bpf_map! {
    arena {
        r#type: *const [i32; 33],
        map_flags: *const [i32; 1024],
        max_entries: *const [i32; 100],
    }
}

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut arr1: [i8; 100000] = [0; 100000];

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut page_frag_cur_page: [*mut c_void; 128] = [core::ptr::null_mut(); 128];

#[link_section = ".addr_space.1"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut page_frag_cur_offset: [i32; 128] = [0; 128];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut skip: bool = false;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut arr2: [i8; 1000] = [0; 1000];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut htab_for_user: *mut c_void = core::ptr::null_mut();

extern "C" {
    fn bpf_arena_alloc_pages(a0: *mut c_void, a1: *mut c_void, a2: u32, a3: i32, a4: u64) -> *mut c_void;
    fn bpf_arena_free_pages(a0: *mut c_void, a1: *mut c_void, a2: u32);
}

include!("hand/plain_c_arena_htab.rs");

bpf_object!("GPL");
