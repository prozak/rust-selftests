// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/fmodret_retval_ext.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/fmodret_retval_ext.rs
// (include!d below): plain_ctx, arg_ctx.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py fmodret_retval_ext` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: plain_ctx arg_ctx

use bpf_rs_core::{arg_tags, bpf_object};
#[allow(unused_imports)]
use core::ffi::c_void;

arg_tags! {
    arg_ctx: 0: "arg:ctx";
}

include!("hand/fmodret_retval_ext.rs");

bpf_object!("GPL");
