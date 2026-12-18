// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/patch_list.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/patch_list.rs
// (include!d below): poke_target.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py patch_list` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: fn_2001 fn_3001 fn_4001 fn_1001 poke_target poke_pad poke_tail_call poke_entry

// the line records of the one-statement lines carry their text (scripts/btf_line_text.py)
// BTF_LINE_TEXT

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object};
use core::ffi::c_void;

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

bpf_map! {
    jmp_table {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static has_line_text: bool = true;

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fn_2001
extern "C" fn fn_2001() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!("r0 = 2001;", options(nostack)); // MARK(2001);
        core::arch::asm!("exit;", out("r0") ret, options(nostack)); // asm volatile ("exit;");
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fn_3001
extern "C" fn fn_3001() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!("goto +0;", "r0 = 3001;", options(nostack)); // NOP_MARK(3001);
        core::arch::asm!("r0 = 3002;", options(nostack)); // MARK(3002);
        core::arch::asm!("exit;", out("r0") ret, options(nostack)); // asm volatile ("exit;");
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: fn_4001
extern "C" fn fn_4001() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!("r0 = 4001;", options(nostack)); // MARK(4001);
        core::arch::asm!(".8byte 65765;", options(nostack)); // asm volatile (".8byte %[may_goto];"
        core::arch::asm!("r0 = 4002;", options(nostack)); // MARK(4002);
        core::arch::asm!("r0 = 4003;", options(nostack)); // MARK(4003);
        core::arch::asm!("exit;", out("r0") ret, options(nostack)); // asm volatile ("exit;");
    }
    ret
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: fn_1001
extern "C" fn fn_1001() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!("r0 = 1001;", options(nostack)); // MARK(1001);
        core::arch::asm!("if r0 != 0 goto +3;", options(nostack)); // asm volatile ("if r0 != 0 goto +3;");
        core::arch::asm!("r0 = 1002;", options(nostack)); // MARK(1002);
        core::arch::asm!("call {fn_2001};", fn_2001 = sym fn_2001, options(nostack)); // asm volatile ("call fn_2001;");
        core::arch::asm!("r0 = 1003;", options(nostack)); // MARK(1003);
        core::arch::asm!("r0 = 1004;", options(nostack)); // MARK(1004);
        core::arch::asm!("r1 = 1;", "r0 /= r1;", options(nostack)); // asm volatile ("r1 = 1; r0 /= r1;");
        core::arch::asm!("goto +0;", "r0 = 1005;", options(nostack)); // NOP_MARK(1005);
        core::arch::asm!("goto +0;", options(nostack)); // asm volatile ("goto +0;");
        core::arch::asm!("r0 = 1006;", options(nostack)); // MARK(1006);
        core::arch::asm!("call {fn_3001};", fn_3001 = sym fn_3001, options(nostack)); // asm volatile ("call fn_3001;");
        core::arch::asm!("r0 = 1007;", options(nostack)); // MARK(1007);
        core::arch::asm!("call {fn_4001};", fn_4001 = sym fn_4001, options(nostack)); // asm volatile ("call fn_4001;");
        core::arch::asm!("r0 = 1008;", options(nostack)); // MARK(1008);
        core::arch::asm!("exit;", out("r0") ret, options(nostack)); // asm volatile ("exit;");
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: poke_pad
extern "C" fn poke_pad() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: poke_tail_call
extern "C" fn poke_tail_call() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 1;",
            "exit;",
            jmp_table = sym jmp_table,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: poke_entry
extern "C" fn poke_entry() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r1 = 1;",
            "r0 = 8;",
            "r0 /= r1;",
            "r0 /= r1;",
            "r0 /= r1;",
            "r0 /= r1;",
            "call {poke_pad};",
            "r1 = r6;",
            "call {poke_tail_call};",
            "exit;",
            poke_pad = sym poke_pad,
            poke_tail_call = sym poke_tail_call,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

include!("hand/patch_list.rs");

bpf_object!("GPL");
