// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_bpf_nop_bench.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_bpf_nop_bench.rs
// (include!d below): bench_nop.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_bpf_nop_bench` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// C_LAYOUT: .bss

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    bench_nop:
        __success,
        __retval("0");
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut batch_iters: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timing_samples: [[u64; 4096]; 256] = [[0; 4096]; 256];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timing_idx: [u32; 256] = [0; 256];

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut timing_enabled: u32 = 0;

include!("hand/plain_c_bpf_nop_bench.rs");

bpf_object!("GPL");
