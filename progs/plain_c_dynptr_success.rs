// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_dynptr_success.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_dynptr_success.rs
// (include!d below): test_dynptr_copy_xdp_overlap, test_dynptr_copy_xdp_overlap_src_linear, test_dynptr_copy_xdp_overlap_dst_frag, test_dynptr_memset_xdp_chunks.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_dynptr_success` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: test_dynptr_copy_xdp_overlap test_dynptr_copy_xdp_overlap_src_linear test_dynptr_copy_xdp_overlap_dst_frag test_dynptr_memset_xdp_chunks

// (from the hand file)
// RUSTC_OPT_LEVEL: 2

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    test_dynptr_copy_xdp_overlap:
        __success;
    test_dynptr_copy_xdp_overlap_src_linear:
        __success;
    test_dynptr_copy_xdp_overlap_dst_frag:
        __success;
    test_dynptr_memset_xdp_chunks:
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct xdp_md {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut err: i32 = 0;

extern "C" {
    fn bpf_dynptr_from_xdp(a0: *mut c_void, a1: u64, a2: *mut c_void) -> i32;
    fn bpf_dynptr_copy(a0: *mut c_void, a1: u64, a2: *mut c_void, a3: u64, a4: u64) -> i32;
    fn bpf_dynptr_size(a0: *mut c_void) -> u64;
    fn bpf_dynptr_memset(a0: *mut c_void, a1: u64, a2: u64, a3: u8) -> i32;
}

include!("hand/plain_c_dynptr_success.rs");

bpf_object!("GPL");
