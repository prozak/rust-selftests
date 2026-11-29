// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/fentry_kprobe_shared.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/fentry_kprobe_shared.rs
// (include!d below): fentry1, fentry2, fexit1, kprobe1.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py fentry_kprobe_shared` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: fentry1 fentry2 fexit1 kprobe1

use bpf_rs_core::{bpf_object};
#[allow(unused_imports)]
use btf_macros::btf;
use core::ffi::c_void;

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
/// An opaque stand-in for the kernel's: only pointed at.
#[allow(non_camel_case_types)]
#[btf]
struct pt_regs {}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut fentry1_hits: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut fentry2_hits: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut fexit_hits: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut kprobe_hits: i32 = 0;

include!("hand/fentry_kprobe_shared.rs");

bpf_object!("GPL");
