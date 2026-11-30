// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_arena_strsearch.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_arena_strsearch.rs
// (include!d below): bpf_arena_strlen, glob_match, arena_strsearch.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_arena_strsearch` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: bpf_arena_strlen glob_match arena_strsearch

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, btf_type_tags, test_tags};
use core::ffi::c_void;

test_tags! {
    arena_strsearch:
        __success,
        __retval("0");
}

btf_type_tags! {
    bpf_arena_strlen.0: arena;
    glob_match.0: arena;
    glob_match.1: arena;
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
static mut glob_tests: [i8; 748] = [49, 97, 0, 97, 0, 48, 97, 0, 98, 0, 48, 97, 0, 97, 97, 0, 48, 97, 0, 0, 49, 0, 0, 48, 0, 97, 0, 49, 91, 97, 93, 0, 97, 0, 48, 91, 97, 93, 0, 98, 0, 48, 91, 33, 97, 93, 0, 97, 0, 49, 91, 33, 97, 93, 0, 98, 0, 49, 91, 97, 98, 93, 0, 97, 0, 49, 91, 97, 98, 93, 0, 98, 0, 48, 91, 97, 98, 93, 0, 99, 0, 49, 91, 33, 97, 98, 93, 0, 99, 0, 49, 91, 97, 45, 99, 93, 0, 98, 0, 48, 91, 97, 45, 99, 93, 0, 100, 0, 49, 91, 97, 45, 99, 45, 101, 45, 103, 93, 0, 45, 0, 48, 91, 97, 45, 99, 45, 101, 45, 103, 93, 0, 100, 0, 49, 91, 97, 45, 99, 45, 101, 45, 103, 93, 0, 102, 0, 49, 91, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 97, 0, 49, 91, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 93, 0, 49, 91, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 91, 0, 49, 91, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 104, 0, 48, 91, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 102, 0, 48, 91, 33, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 104, 0, 48, 91, 33, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 93, 0, 49, 91, 33, 93, 97, 45, 99, 101, 103, 45, 105, 107, 91, 93, 0, 102, 0, 49, 63, 0, 97, 0, 48, 63, 0, 97, 97, 0, 48, 63, 63, 0, 97, 0, 49, 63, 120, 63, 0, 97, 120, 98, 0, 48, 63, 120, 63, 0, 97, 98, 120, 0, 48, 63, 120, 63, 0, 120, 97, 98, 0, 48, 42, 63, 63, 0, 97, 0, 49, 42, 63, 63, 0, 97, 98, 0, 49, 42, 63, 63, 0, 97, 98, 99, 0, 49, 42, 63, 63, 0, 97, 98, 99, 100, 0, 48, 63, 63, 42, 0, 97, 0, 49, 63, 63, 42, 0, 97, 98, 0, 49, 63, 63, 42, 0, 97, 98, 99, 0, 49, 63, 63, 42, 0, 97, 98, 99, 100, 0, 48, 63, 42, 63, 0, 97, 0, 49, 63, 42, 63, 0, 97, 98, 0, 49, 63, 42, 63, 0, 97, 98, 99, 0, 49, 63, 42, 63, 0, 97, 98, 99, 100, 0, 49, 42, 98, 0, 98, 0, 49, 42, 98, 0, 97, 98, 0, 48, 42, 98, 0, 98, 97, 0, 49, 42, 98, 0, 98, 98, 0, 49, 42, 98, 0, 97, 98, 98, 0, 49, 42, 98, 0, 98, 97, 98, 0, 49, 42, 98, 99, 0, 97, 98, 98, 99, 0, 49, 42, 98, 99, 0, 98, 99, 0, 49, 42, 98, 99, 0, 98, 98, 99, 0, 49, 42, 98, 99, 0, 98, 99, 98, 99, 0, 49, 42, 97, 99, 42, 0, 97, 98, 97, 99, 97, 100, 97, 101, 97, 102, 97, 103, 0, 49, 42, 97, 99, 42, 97, 101, 42, 97, 103, 42, 0, 97, 98, 97, 99, 97, 100, 97, 101, 97, 102, 97, 103, 0, 49, 42, 97, 42, 98, 42, 91, 98, 99, 93, 42, 91, 101, 102, 93, 42, 103, 42, 0, 97, 98, 97, 99, 97, 100, 97, 101, 97, 102, 97, 103, 0, 48, 42, 97, 42, 98, 42, 91, 101, 102, 93, 42, 91, 99, 100, 93, 42, 103, 42, 0, 97, 98, 97, 99, 97, 100, 97, 101, 97, 102, 97, 103, 0, 49, 42, 97, 98, 99, 100, 42, 0, 97, 98, 99, 97, 98, 99, 97, 98, 99, 97, 98, 99, 100, 101, 102, 103, 0, 49, 42, 97, 98, 42, 99, 100, 42, 0, 97, 98, 99, 97, 98, 99, 97, 98, 99, 97, 98, 99, 100, 101, 102, 103, 0, 49, 42, 97, 98, 99, 100, 42, 97, 98, 99, 100, 101, 102, 42, 0, 97, 98, 99, 97, 98, 99, 100, 97, 98, 99, 100, 101, 97, 98, 99, 100, 101, 102, 103, 0, 48, 42, 97, 98, 99, 100, 42, 0, 97, 98, 99, 97, 98, 99, 97, 98, 99, 97, 98, 99, 101, 102, 103, 0, 48, 42, 97, 98, 42, 99, 100, 42, 0, 97, 98, 99, 97, 98, 99, 97, 98, 99, 97, 98, 99, 101, 102, 103, 0, 0];

include!("hand/plain_c_arena_strsearch.rs");

bpf_object!("GPL");
