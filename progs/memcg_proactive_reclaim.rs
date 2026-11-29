// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/memcg_proactive_reclaim.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/memcg_proactive_reclaim.rs
// (include!d below): memcg_proactive_reclaim.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py memcg_proactive_reclaim` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

use bpf_rs_core::{bpf_object};
use core::ffi::c_void;

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct reclaim_args {
    cgroup_id: u64,
    size: u64,
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut reclaimed: i64 = 0;

extern "C" {
    fn bpf_cgroup_from_id(a0: u64) -> *mut c_void;
    fn bpf_get_mem_cgroup(a0: *mut c_void) -> *mut c_void;
    fn bpf_proactive_reclaim(a0: *mut c_void, a1: u64, a2: i32) -> i64;
    fn bpf_put_mem_cgroup(a0: *mut c_void);
    fn bpf_cgroup_release(a0: *mut c_void);
}

include!("hand/memcg_proactive_reclaim.rs");

bpf_object!("GPL");
