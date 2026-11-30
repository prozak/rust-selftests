// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_xdp_lb_bench.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_xdp_lb_bench.rs
// (include!d below): encap_v4, encap_v6, connection_table_lookup, get_packet_dst, update_vip_lru_miss_stats, process_packet, xdp_lb_bench.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_xdp_lb_bench` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: encap_v4 encap_v6 connection_table_lookup get_packet_dst update_vip_lru_miss_stats process_packet xdp_lb_bench

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// C_LAYOUT: .bss

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    xdp_lb_bench:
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

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union flow_key__anon0 {
    src: u32,
    srcv6: [u32; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union flow_key__anon1 {
    dst: u32,
    dstv6: [u32; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union flow_key__anon2 {
    ports: u32,
    port16: [u16; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct flow_key {
    __anon0: flow_key__anon0,
    __anon1: flow_key__anon1,
    __anon2: flow_key__anon2,
    proto: u8,
    pad: [u8; 3],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct vip_meta {
    flags: u32,
    vip_num: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union vip_definition__anon0 {
    vip: u32,
    vipv6: [u32; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct vip_definition {
    __anon0: vip_definition__anon0,
    port: u16,
    proto: u8,
    pad: u8,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct real_pos_lru {
    pos: u32,
    atime: u64,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct lru_mapping__inner {
    r#type: *const [i32; 9],
    key: *const flow_key,
    value: *const real_pos_lru,
    max_entries: *const [i32; 100000],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct real_definition {
    dst: u32,
    dstv6: [u32; 4],
    flags: u8,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct lb_stats {
    v1: u64,
    v2: u64,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct ctl_value {
    mac: [u8; 6],
    pad: [u8; 2],
}

bpf_map! {
    vip_map {
        r#type: *const [i32; 1],
        max_entries: *const [i32; 64],
        key: *const vip_definition,
        value: *const vip_meta,
    }
}

bpf_map! {
    lru_inner {
        r#type: *const [i32; 9],
        key: *const flow_key,
        value: *const real_pos_lru,
        max_entries: *const [i32; 100000],
    }
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct lru_mapping {
    r#type: *const [i32; 12],
    key: *const u32,
    value: *const u32,
    max_entries: *const [i32; 256],
    values: [*const lru_mapping__inner; 0],
}
unsafe impl Sync for lru_mapping {}

#[link_section = ".maps"]
#[no_mangle]
static lru_mapping: lru_mapping = lru_mapping {
    r#type: core::ptr::null(),
    key: core::ptr::null(),
    value: core::ptr::null(),
    max_entries: core::ptr::null(),
    values: [],
};

bpf_map! {
    ch_rings {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1048592],
        key: *const u32,
        value: *const u32,
    }
}

bpf_map! {
    reals {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 512],
        key: *const u32,
        value: *const real_definition,
    }
}

bpf_map! {
    stats {
        r#type: *const [i32; 6],
        max_entries: *const [i32; 22],
        key: *const u32,
        value: *const lb_stats,
    }
}

bpf_map! {
    reals_stats {
        r#type: *const [i32; 6],
        max_entries: *const [i32; 512],
        key: *const u32,
        value: *const lb_stats,
    }
}

bpf_map! {
    ctl_array {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const ctl_value,
    }
}

bpf_map! {
    vip_miss_stats {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const vip_definition,
    }
}

bpf_map! {
    lru_miss_stats {
        r#type: *const [i32; 6],
        max_entries: *const [i32; 512],
        key: *const u32,
        value: *const u32,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut flow_mask: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut cold_lru: u32 = 0;

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut batch_gen: u32 = 0;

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

include!("hand/plain_c_xdp_lb_bench.rs");

bpf_object!("GPL");
