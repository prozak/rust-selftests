// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/plain_c_tailcall_bpf2bpf_hierarchy3.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/plain_c_tailcall_bpf2bpf_hierarchy3.rs
// (include!d below): subprog_tail, classifier_0, tailcall_bpf2bpf_hierarchy_3.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py plain_c_tailcall_bpf2bpf_hierarchy3` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: subprog_tail classifier_0 tailcall_bpf2bpf_hierarchy_3

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{test_tags};
use core::ffi::c_void;

test_tags! {
    classifier_0:
        __auxiliary;
    tailcall_bpf2bpf_hierarchy_3:
        __success,
        __retval("33");
}

// Map key/value types, shaped like the C object's BTF (the kernel
// checks some of them member by member, so no explicit padding).
// translint: allow(padding)
#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon26 {
    flow_keys: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
union __sk_buff__anon30 {
    sk: *mut c_void,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct __sk_buff {
    len: u32,
    pkt_type: u32,
    mark: u32,
    queue_mapping: u32,
    protocol: u32,
    vlan_present: u32,
    vlan_tci: u32,
    vlan_proto: u32,
    priority: u32,
    ingress_ifindex: u32,
    ifindex: u32,
    tc_index: u32,
    cb: [u32; 5],
    hash: u32,
    tc_classid: u32,
    data: u32,
    data_end: u32,
    napi_id: u32,
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    data_meta: u32,
    __anon26: __sk_buff__anon26,
    tstamp: u64,
    wire_len: u32,
    gso_segs: u32,
    __anon30: __sk_buff__anon30,
    gso_size: u32,
    tstamp_type: u8,
    hwtstamp: u64,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct jmp_table0 {
    r#type: *const [i32; 3],
    max_entries: *const [i32; 1],
    key_size: *const [i32; 4],
    values: [*const c_void; 1],
}
unsafe impl Sync for jmp_table0 {}

#[link_section = ".maps"]
#[no_mangle]
static jmp_table0: jmp_table0 = jmp_table0 {
    r#type: core::ptr::null(),
    max_entries: core::ptr::null(),
    key_size: core::ptr::null(),
    values: [classifier_0 as extern "C" fn(*mut __sk_buff) -> i32 as *const c_void],
};

#[allow(non_camel_case_types)]
#[repr(C)]
struct jmp_table1 {
    r#type: *const [i32; 3],
    max_entries: *const [i32; 1],
    key_size: *const [i32; 4],
    values: [*const c_void; 1],
}
unsafe impl Sync for jmp_table1 {}

#[link_section = ".maps"]
#[no_mangle]
static jmp_table1: jmp_table1 = jmp_table1 {
    r#type: core::ptr::null(),
    max_entries: core::ptr::null(),
    key_size: core::ptr::null(),
    values: [classifier_0 as extern "C" fn(*mut __sk_buff) -> i32 as *const c_void],
};

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut count: i32 = 0;

include!("hand/plain_c_tailcall_bpf2bpf_hierarchy3.rs");

// The C source names its license global `__license`; the symbol
// name must match for the keep-list, so bpf_object! is written out.
#[link_section = "license"]
#[no_mangle]
static __license: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
