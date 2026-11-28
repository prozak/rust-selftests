// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]

// Translation of tools/testing/selftests/bpf/progs/verifier_tailcall.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_tailcall.rs
// (include!d below): exception_cb_tail_call, subprog_6args, tail_calls, calls_itself, tail_call_below_recursion.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_tailcall` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: invalid_map_for_tail_call subprog_tail_call void_subprog_tail_call tail_call_in_void_subprog tail_call_in_void_subprog_r0 ptr_subprog_tail_call tail_call_in_ptr_subprog exception_cb_tail_call tail_call_in_async_callback subprog_6args calls_subprog_tail_call stack_args_above_tail_call tail_call_caller_stack_ok tail_calls calls_itself tail_call_below_recursion tail_call_caller_stack_too_large

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    invalid_map_for_tail_call:
        __description("invalid map type for tail call"),
        __failure,
        __msg("expected prog array map for tail call"),
        __failure_unpriv;
    tail_call_in_void_subprog:
        __description("tail call in a subprog that returns void"),
        __success;
    tail_call_in_void_subprog_r0:
        __description("tail call in a subprog that returns void, the caller counts on r0"),
        __failure,
        __msg("R9 !read_ok");
    tail_call_in_ptr_subprog:
        __description("tail call in a subprog that returns a pointer"),
        __failure,
        __msg("tail_call is only allowed in functions that return 'int' or 'void'");
    tail_call_in_async_callback:
        __description("dead tail call in an async callback"),
        __success;
    stack_args_above_tail_call:
        __description("stack arguments two calls above a tail call"),
        __failure,
        __msg("tail_calls are not allowed in programs with stack args"),
        __load_if_JITed;
    tail_call_caller_stack_ok:
        __description("tail call from subprog with 240 bytes of caller stack"),
        __success;
    tail_call_below_recursion:
        __description("tail call from subprog below a recursive subprog"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("tail_calls are not allowed when call stack of previous frames is {{[0-9]+}} bytes");
    tail_call_caller_stack_too_large:
        __description("tail call from subprog with 256 bytes of caller stack"),
        __failure,
        __msg("tail_calls are not allowed when call stack of previous frames is 256 bytes. Too large");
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

bpf_map! {
    map_array {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const u32,
        value: *const u32,
    }
}

bpf_map! {
    jmp_table {
        r#type: *const [i32; 3],
        max_entries: *const [i32; 1],
        key_size: *const [i32; 4],
        value_size: *const [i32; 4],
    }
}

#[link_section = "socket"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: invalid_map_for_tail_call
extern "C" fn invalid_map_for_tail_call() {
    unsafe {
        core::arch::asm!(
            "r2 = {map_array} ll;",
            "r3 = 0;",
            "call 12;",
            "exit;",
            map_array = sym map_array,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_tail_call
extern "C" fn subprog_tail_call() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 0;",
            "exit;",
            jmp_table = sym jmp_table,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: void_subprog_tail_call
extern "C" fn void_subprog_tail_call() {
    unsafe {
        core::arch::asm!(
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 1;",
            "exit;",
            jmp_table = sym jmp_table,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_in_void_subprog
extern "C" fn tail_call_in_void_subprog() {
    unsafe {
        core::arch::asm!(
            "call {void_subprog_tail_call};",
            "r0 = 0;",
            "exit;",
            void_subprog_tail_call = sym void_subprog_tail_call,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_in_void_subprog_r0
extern "C" fn tail_call_in_void_subprog_r0() {
    unsafe {
        core::arch::asm!(
            "call {void_subprog_tail_call};",
            "if r0 == 1 goto +1;",
            "r0 = r9;",
            "r0 = 0;",
            "exit;",
            void_subprog_tail_call = sym void_subprog_tail_call,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: ptr_subprog_tail_call
extern "C" fn ptr_subprog_tail_call() -> *mut c_void {
    let ret: *mut c_void;
    unsafe {
        core::arch::asm!(
            "r2 = {jmp_table} ll;",
            "r3 = 0;",
            "call 12;",
            "r0 = 0;",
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
// BPF_NAKED: tail_call_in_ptr_subprog
extern "C" fn tail_call_in_ptr_subprog() {
    unsafe {
        core::arch::asm!(
            "call {ptr_subprog_tail_call};",
            "r0 = 0;",
            "exit;",
            ptr_subprog_tail_call = sym ptr_subprog_tail_call,
            options(nostack)
        );
    }
}

#[btf_macros::btf_tag(decl_tag = "exception_callback:exception_cb_tail_call")]
#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_in_async_callback
extern "C" fn tail_call_in_async_callback() {
    unsafe {
        core::arch::asm!(
            "r0 = 0;",
            "exit;",
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_subprog_tail_call
extern "C" fn calls_subprog_tail_call() -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "call {subprog_tail_call};",
            "exit;",
            subprog_tail_call = sym subprog_tail_call,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: stack_args_above_tail_call
extern "C" fn stack_args_above_tail_call() {
    unsafe {
        core::arch::asm!(
            "r6 = r1;",
            "*(u64 *)(r11 - 8) = 6;",
            "call {subprog_6args};",
            "r1 = r6;",
            "call {calls_subprog_tail_call};",
            "r0 = 0;",
            "exit;",
            subprog_6args = sym subprog_6args,
            calls_subprog_tail_call = sym calls_subprog_tail_call,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_caller_stack_ok
extern "C" fn tail_call_caller_stack_ok() {
    unsafe {
        core::arch::asm!(
            "r2 = 42;",
            "*(u64 *)(r10 - 240) = r2;",
            "call {subprog_tail_call};",
            "r0 = 0;",
            "exit;",
            subprog_tail_call = sym subprog_tail_call,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: tail_call_caller_stack_too_large
extern "C" fn tail_call_caller_stack_too_large() {
    unsafe {
        core::arch::asm!(
            "r2 = 42;",
            "*(u64 *)(r10 - 256) = r2;",
            "call {subprog_tail_call};",
            "r0 = 0;",
            "exit;",
            subprog_tail_call = sym subprog_tail_call,
            options(nostack)
        );
    }
}

include!("hand/verifier_tailcall.rs");

bpf_object!("GPL");
