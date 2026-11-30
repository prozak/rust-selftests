// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_test_wakeup_source.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_test_wakeup_source.rs
// (include!d below): iterate_wakeupsources.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_test_wakeup_source` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: tid_wakeup_source struct wakeup_source

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    iterate_wakeupsources:
        __success,
        __retval("0");
}

bpf_map! {
    rb {
        r#type: *const [i32; 27],
        max_entries: *const [i32; 65536],
    }
}

extern "C" {
    fn bpf_wakeup_sources_get_head() -> *mut c_void;
    fn bpf_wakeup_sources_read_lock() -> *mut c_void;
    fn bpf_wakeup_sources_read_unlock(a0: *mut c_void);
    fn bpf_rdonly_cast(a0: *mut c_void, a1: u32) -> *mut c_void;
}

include!("hand/plain_c_test_wakeup_source.rs");

bpf_object!("GPL");
