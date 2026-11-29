// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]

// Translation of tools/testing/selftests/bpf/progs/map_value_align.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/map_value_align.rs
// (include!d below): lookup.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py map_value_align` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

use bpf_rs_core::{bpf_map, bpf_object};
#[allow(unused_imports)]
use core::ffi::c_void;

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

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct lpm_key {
    prefixlen: u32,
    data: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __anon_type23 {
    fd: i32,
    id: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_devmap_val {
    ifindex: u32,
    bpf_prog: __anon_type23,
}

bpf_map! {
    lpm {
        r#type: *const [i32; 11],
        map_flags: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const lpm_key,
        value: *const u64,
    }
}

bpf_map! {
    hash {
        r#type: *const [i32; 1],
        map_flags: *const [i32; 1],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const u64,
    }
}

bpf_map! {
    devmap {
        r#type: *const [i32; 14],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const bpf_devmap_val,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lpm_addr: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut hash_addr: u64 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut devmap_addr: u64 = 0;

include!("hand/map_value_align.rs");

bpf_object!("GPL");
