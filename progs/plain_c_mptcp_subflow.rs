// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_mptcp_subflow.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_mptcp_subflow.rs
// (include!d below): _getsockopt_subflow.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_mptcp_subflow` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: tid_mptcp_sock struct mptcp_sock
// BTF_TYPE_ID: tid_subflow struct mptcp_subflow_context
// BTF_TYPE_ID: tid_icsk struct inet_connection_sock

use bpf_rs_core::{bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    _getsockopt_subflow:
        __success;
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union bpf_sockopt__anon0 {
    sk: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union bpf_sockopt__anon1 {
    optval: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union bpf_sockopt__anon2 {
    optval_end: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_sockopt {
    __anon0: bpf_sockopt__anon0,
    __anon1: bpf_sockopt__anon1,
    __anon2: bpf_sockopt__anon2,
    level: i32,
    optname: i32,
    optlen: i32,
    retval: i32,
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pid: i32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut cc: [i8; 16] = [114, 101, 110, 111, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

extern "C" {
    fn bpf_rdonly_cast(a0: *mut c_void, a1: u32) -> *mut c_void;
}

include!("hand/plain_c_mptcp_subflow.rs");

bpf_object!("GPL");
