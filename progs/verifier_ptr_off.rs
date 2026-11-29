// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_ptr_off.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_ptr_off.rs
// (include!d below): size_of_two, field_behind_core_cast, field_behind_kern_ctx.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_ptr_off` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: pkt_len_and_kind pkt_of_ctx_in_struct pkt_two_places around_timer plain_value size_of_two field_behind_core_cast field_behind_kern_ctx random two_offsets_in_a_loop offset_changes_in_a_loop

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: tid_task_struct struct task_struct

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    pkt_len_and_kind:
        __description("offset of a pointer: the length of a header goes with its kind"),
        __success,
        __retval("0");
    pkt_of_ctx_in_struct:
        __description("offset of a pointer: the packet of a context that was in a struct"),
        __success,
        __retval("0");
    pkt_two_places:
        __description("offset of a pointer: one of two places, none of them in the packet"),
        __failure,
        __msg("invalid access to packet, off=30000 size=1, R1(id=0,off=30000,r=0)");
    around_timer:
        __description("offset of a pointer: in front of a timer or behind it"),
        __success,
        __retval("0");
    plain_value:
        __description("offset of a pointer: a map value that holds nothing but numbers"),
        __success,
        __retval("0"),
        __log_level("2"),
        __msg("from 4 to 5: R1=scalar({{.*}}smin32=umin32=8,smax=umax=smax32=umax32=48{{.*}}) R10=fp0"),
        __msg("max_states_per_insn 1 ");
    size_of_two:
        __description("offset of a pointer: one of two elements of a read-only map"),
        __success;
    field_behind_core_cast:
        __description("offset of a pointer: one of two fields behind bpf_core_cast()"),
        __success;
    field_behind_kern_ctx:
        __description("offset of a pointer: one of two fields behind bpf_cast_to_kern_ctx()"),
        __success;
    two_offsets_in_a_loop:
        __description("offset of a pointer: two offsets enter a loop"),
        __success;
    offset_changes_in_a_loop:
        __description("offset of a pointer: the offset changes in a loop"),
        __success;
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

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_timer {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct with_timer {
    before: [i32; 4],
    timer: bpf_timer,
    after: [i32; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct __anon_type493 {
    size: i32,
    kind: i32,
}

bpf_map! {
    timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const with_timer,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut in_bss: [u64; 8] = [0; 8];

#[no_mangle]
#[allow(non_upper_case_globals)]
static cfgs: [__anon_type493; 2] = [__anon_type493 { size: 8, kind: 1 }, __anon_type493 { size: 32, kind: 2 }];

extern "C" {
    fn bpf_rdonly_cast(a0: *mut c_void, a1: u32) -> *mut c_void;
    fn bpf_cast_to_kern_ctx(a0: *mut c_void) -> *mut c_void;
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pkt_len_and_kind
extern "C" fn pkt_len_and_kind() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 7;",
            "r8 = 1;",
            "r9 = 20;",
            "if r0 == 0 goto 1f;",
            "r8 = 2;",
            "r9 = 40;",
            "1:",
            "r1 = *(u32 *)(r6 + 76);",
            "r3 = *(u32 *)(r6 + 80);",
            "r2 = r1;",
            "r2 += r9;",
            "if r2 > r3 goto 2f;",
            "if r8 != 2 goto 2f;",
            "r0 = *(u8 *)(r1 + 39);",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pkt_of_ctx_in_struct
extern "C" fn pkt_of_ctx_in_struct() {
    unsafe {
        core::arch::asm!(
            "*(u64 *)(r10 - 8) = r1;",
            "r7 = r10;",
            "r7 += -8;",
            "call 7;",
            "r8 = 1;",
            "r9 = 20;",
            "if r0 == 0 goto 1f;",
            "r8 = 2;",
            "r9 = 40;",
            "1:",
            "r6 = *(u64 *)(r7 + 0);",
            "r1 = *(u32 *)(r6 + 76);",
            "r3 = *(u32 *)(r6 + 80);",
            "r2 = r1;",
            "r2 += r9;",
            "if r2 > r3 goto 2f;",
            "if r8 != 2 goto 2f;",
            "r0 = *(u8 *)(r1 + 39);",
            "2:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pkt_two_places
extern "C" fn pkt_two_places() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "call 7;",
            "r1 = *(u32 *)(r6 + 76);",
            "r3 = *(u32 *)(r6 + 80);",
            "r2 = r1;",
            "if r0 == 0 goto 1f;",
            "r2 += 30000;",
            "goto 2f;",
            "1:",
            "r2 += -1;",
            "2:",
            "r2 += 1;",
            "if r2 > r3 goto 3f;",
            "r0 = *(u8 *)(r1 + 30000);",
            "3:",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: around_timer
extern "C" fn around_timer() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {timers} ll;",
            "call 1;",
            "if r0 == 0 goto 2f;",
            "r6 = r0;",
            "call 7;",
            "r1 = 12;",
            "if r0 == 0 goto 1f;",
            "r1 = 32;",
            "1:",
            "r6 += r1;",
            "r0 = *(u32 *)(r6 + 0);",
            "2:",
            "r0 = 0;",
            "exit;",
            timers = sym timers,
            options(nostack)
        );
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: plain_value
extern "C" fn plain_value() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "r1 = 8;",
            "r2 = 0;",
            "if r0 == 0 goto 1f;",
            "r1 = 48;",
            "1:",
            "r6 = {in_bss} ll;",
            "r6 += r1;",
            "r0 = *(u64 *)(r6 + 0);",
            "r0 = 0;",
            "exit;",
            in_bss = sym in_bss,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: random
extern "C" fn random() {
    unsafe {
        core::arch::asm!(
            "call 7;",
            "exit;",
            options(nostack)
        );
    }
}

#[link_section = "tp_btf/sched_switch"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: two_offsets_in_a_loop
extern "C" fn two_offsets_in_a_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u64 *)(r1 + 8);",
            "call 7;",
            "r7 = 1536;",
            "if r0 == 0 goto 1f;",
            "r7 = 1540;",
            "1:",
            "r9 = 0;",
            "2:",
            "if r9 == 7 goto 3f;",
            "r1 = r6;",
            "r1 += r7;",
            "r0 = *(u32 *)(r1 + 0);",
            "call {random};",
            "r9 = r0;",
            "goto 2b;",
            "3:",
            "r0 = 0;",
            "exit;",
            random = sym random,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: offset_changes_in_a_loop
extern "C" fn offset_changes_in_a_loop() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "r7 = 0;",
            "1:",
            "r1 = *(u32 *)(r6 + 76);",
            "r2 = *(u32 *)(r6 + 80);",
            "r7 &= 0xff;",
            "r1 += r7;",
            "r3 = r1;",
            "r3 += 4;",
            "if r3 > r2 goto 2f;",
            "r0 = *(u32 *)(r1 + 0);",
            "2:",
            "call 7;",
            "r7 += 3;",
            "if r0 != 7 goto 1b;",
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

include!("hand/verifier_ptr_off.rs");

bpf_object!("GPL");
