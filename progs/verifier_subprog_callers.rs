// SPDX-License-Identifier: GPL-2.0
#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]
#![allow(named_asm_labels)]
#![allow(function_casts_as_integer)]

// Translation of tools/testing/selftests/bpf/progs/verifier_subprog_callers.c, GENERATED
// by scripts/naked_gen.py --with-c-bodies (bpf-rs-core idiom), except the
// function(s) with C bodies, translated by hand in progs/hand/verifier_subprog_callers.rs
// (include!d below): relock_a, relock_non_owning_ref, rcu_window_rcu_ptr, leaves_preempt_off, call_then_timer_callback, less, removes_and_recurses, less_changes_tree, recursion_removes_in_rbtree_callback, pulls_data, pulls_second, pulls_first, recursion_changes_pkt_data, too_many_ids_at_the_return.
// Every other function in the C
// source is `__naked` hand-written BPF asm, carried here verbatim as
// `// BPF_NAKED:` raw asm (scripts/naked_abi.py) with bpf_misc.h's operands
// resolved the way clang resolves them (helper ids and constants as
// literals; maps, subprograms and kfuncs as `sym`), the `%=` labels
// suffixed with the function's name, and the test_loader decl tags
// mirrored verbatim from the C object. Regenerate with
// `scripts/naked_gen.py verifier_subprog_callers` rather than editing by hand;
// scripts/translint.py's naked-verbatim check compares the built object
// with the C object instruction by instruction.

// BPF_PROGRAM_ORDER: relock_a relock_non_owning_ref rcu_window rcu_window_rcu_ptr leaves_preempt_off call_then_timer_callback has_eth subprog_loads_data_end less removes_and_recurses less_changes_tree recursion_removes_in_rbtree_callback pulls_data pulls_second pulls_first recursion_changes_pkt_data returns_third pkt_pointers_of_two_ranges returns_third_r2_calls_down pkt_pointers_of_two_ranges_recursion tcp_sock_of calls_tcp_sock_of reference_two_calls_down inner_map inner_maps_of_two_calls saves_irq_flags_many_times too_many_ids_at_the_return leaves_rcu_section returns_zero three_calls_stop_to_wait three_calls_stop_to_wait_bad_1

// the C's anonymous types, named here; scripts/btf_anon.py clears
// the names in the object's BTF
// BTF_ANON

// a `*mut c_void` is the C's `void *` in BTF (scripts/btf_rename.py)
// BTF_C_VOID: c_void

// (from the hand file)
// BTF_TYPE_ID: elem_id local struct elem
// BTF_TYPE_ID: tree_elem_id local struct tree_elem

use bpf_rs_core::{bpf_map, bpf_object, test_tags};
use core::ffi::c_void;

test_tags! {
    relock_non_owning_ref:
        __description("subprog drops the lock of its caller for a while, non-owning reference"),
        __failure,
        __msg("invalid mem access 'scalar'");
    rcu_window_rcu_ptr:
        __description("subprog leaves the RCU section of its caller for a while"),
        __failure,
        __msg("R1 must be a rcu pointer");
    call_then_timer_callback:
        __description("subprog is called, then it is made a timer callback"),
        __failure,
        __msg("cannot be used inside bpf_preempt_disable-ed region");
    subprog_loads_data_end:
        __description("subprog compares a packet pointer of its caller with the end that it loads itself"),
        __success;
    recursion_removes_in_rbtree_callback:
        __description("recursive subprog changes the tree, it is called from the callback of rbtree_add"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("bpf_rbtree_remove not allowed in rbtree cb");
    recursion_changes_pkt_data:
        __description("recursive static subprogs, the one that is explored last changes packet data"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid mem access 'scalar'");
    pkt_pointers_of_two_ranges:
        __description("two calls, the offset of the packet pointer has a smaller range in the second one"),
        __failure,
        __msg("invalid access to packet");
    pkt_pointers_of_two_ranges_recursion:
        __description("two calls of a recursive subprog, the second packet pointer has the smaller range"),
        __arch_x86_64,
        __arch_arm64,
        __failure,
        __msg("invalid access to packet");
    reference_two_calls_down:
        __description("reference goes down two calls, what is made from it is used after the release"),
        __failure,
        __msg("R7 invalid mem access 'scalar'");
    inner_maps_of_two_calls:
        __description("subprog returns an inner map, timer of one map is set up with another one"),
        __failure,
        __msg("doesn't match map pointer in R2");
    too_many_ids_at_the_return:
        __description("subprog comes back with more ids than there is room for"),
        __failure,
        __msg("too many ids"),
        __log_level("4");
    three_calls_stop_to_wait:
        __description("three calls stop to wait"),
        __success,
        __retval("0");
    three_calls_stop_to_wait_bad_1:
        __description("three calls stop to wait, what follows the first one"),
        __failure,
        __msg("R7 !read_ok");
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
struct timer_elem {
    timer: bpf_timer,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_rb_node {
    __opaque: [u64; 4],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct tree_elem {
    key: i64,
    node: bpf_rb_node,
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct outer_timers__inner {
    r#type: *const [i32; 2],
    max_entries: *const [i32; 1],
    key: *const i32,
    value: *const timer_elem,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_spin_lock {
    val: u32,
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_list_head {
    __opaque: [u64; 2],
}

#[allow(non_camel_case_types, non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct bpf_rb_root {
    __opaque: [u64; 2],
}

bpf_map! {
    timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const timer_elem,
    }
}

#[allow(non_camel_case_types)]
#[repr(C)]
struct outer_timers {
    r#type: *const [i32; 12],
    max_entries: *const [i32; 2],
    key: *const i32,
    values: [*const outer_timers__inner; 0],
}
unsafe impl Sync for outer_timers {}

#[link_section = ".maps"]
#[no_mangle]
static outer_timers: outer_timers = outer_timers {
    r#type: core::ptr::null(),
    max_entries: core::ptr::null(),
    key: core::ptr::null(),
    values: [],
};

bpf_map! {
    inner_timers {
        r#type: *const [i32; 2],
        max_entries: *const [i32; 1],
        key: *const i32,
        value: *const timer_elem,
    }
}

#[no_mangle]
#[allow(non_upper_case_globals)]
static mut pid: i32 = 0;

#[link_section = ".bss.A"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lock_a: bpf_spin_lock = bpf_spin_lock { val: 0 };
core::arch::global_asm!(".hidden lock_a");

#[btf_macros::btf_tag(decl_tag = "contains:elem:l")]
#[link_section = ".bss.A"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut head_a: bpf_list_head = bpf_list_head { __opaque: [0, 0] };
core::arch::global_asm!(".hidden head_a");

#[link_section = ".bss.D"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut lock_d: bpf_spin_lock = bpf_spin_lock { val: 0 };
core::arch::global_asm!(".hidden lock_d");

#[btf_macros::btf_tag(decl_tag = "contains:tree_elem:node")]
#[link_section = ".bss.D"]
#[no_mangle]
#[allow(non_upper_case_globals)]
static mut root_d: bpf_rb_root = bpf_rb_root { __opaque: [0, 0] };
core::arch::global_asm!(".hidden root_d");

extern "C" {
    fn bpf_obj_new(a0: u64) -> *mut c_void;
    fn bpf_list_push_front(a0: *mut c_void, a1: *mut c_void) -> i32;
    fn bpf_rcu_read_lock();
    fn bpf_task_acquire(a0: *mut c_void) -> *mut c_void;
    fn bpf_task_release(a0: *mut c_void);
    fn bpf_rcu_read_unlock();
    fn bpf_preempt_enable();
    fn bpf_preempt_disable();
    fn bpf_rbtree_add(a0: *mut c_void, a1: *mut c_void, a2: *mut c_void) -> i32;
    fn bpf_local_irq_save(a0: *mut c_void);
    fn bpf_local_irq_restore(a0: *mut c_void);
    fn bpf_rbtree_remove(a0: *mut c_void, a1: *mut c_void) -> *mut c_void;
}

// rcu_window: the C's reference to each kfunc the asm calls, for its
// BTF prototype (llc emits one only for a real call or address load).
#[no_mangle]
#[inline(never)]
extern "C" fn rcu_window() {
    unsafe {
        bpf_rcu_read_unlock();
        bpf_rcu_read_lock();
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: has_eth
extern "C" fn has_eth(_ctx: *mut c_void, _p: *mut c_void) -> i32 {
    let ret: i32;
    unsafe {
        core::arch::asm!(
            "r3 = *(u32 *)(r1 + 4);",
            "r2 += 14;",
            "r0 = -22;",
            "if r2 > r3 goto 1f;",
            "r0 = 0;",
            "1:",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "?xdp"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: subprog_loads_data_end
extern "C" fn subprog_loads_data_end() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "r2 = r6;",
            "call {has_eth};",
            "if r0 != 0 goto 1f;",
            "r0 = *(u8 *)(r6 + 13);",
            "1:",
            "r0 = 1;",
            "exit;",
            has_eth = sym has_eth,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_third
extern "C" fn returns_third() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "r0 = r1;",
            "r0 = r2;",
            "r0 = r3;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pkt_pointers_of_two_ranges
extern "C" fn pkt_pointers_of_two_ranges() {
    unsafe {
        core::arch::asm!(
            "r9 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "call 7;",
            "r7 = r0;",
            "r0 &= 0xff;",
            "r1 = 0;",
            "r2 = 3;",
            "r3 = r9;",
            "r3 += r0;",
            "call {returns_third};",
            "r7 &= 1;",
            "r6 = r9;",
            "r6 += r7;",
            "r1 = 0;",
            "r2 = 3;",
            "r3 = r6;",
            "call {returns_third};",
            "if r0 == 0 goto 1f;",
            "if r0 > r8 goto 1f;",
            "r0 = *(u8 *)(r6 + 100);",
            "1:",
            "r0 = 0;",
            "exit;",
            returns_third = sym returns_third,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_third_r2_calls_down
extern "C" fn returns_third_r2_calls_down() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "if r2 == 0 goto 1f;",
            "r2 += -1;",
            "call {returns_third_r2_calls_down};",
            "exit;",
            "1:",
            "r0 = r3;",
            "exit;",
            returns_third_r2_calls_down = sym returns_third_r2_calls_down,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "?tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: pkt_pointers_of_two_ranges_recursion
extern "C" fn pkt_pointers_of_two_ranges_recursion() {
    unsafe {
        core::arch::asm!(
            "r9 = *(u32 *)(r1 + 76);",
            "r8 = *(u32 *)(r1 + 80);",
            "call 7;",
            "r7 = r0;",
            "r0 &= 0xff;",
            "r1 = 0;",
            "r2 = 3;",
            "r3 = r9;",
            "r3 += r0;",
            "call {returns_third_r2_calls_down};",
            "r7 &= 1;",
            "r6 = r9;",
            "r6 += r7;",
            "r1 = 0;",
            "r2 = 3;",
            "r3 = r6;",
            "call {returns_third_r2_calls_down};",
            "if r0 == 0 goto 1f;",
            "if r0 > r8 goto 1f;",
            "r0 = *(u8 *)(r6 + 100);",
            "1:",
            "r0 = 0;",
            "exit;",
            returns_third_r2_calls_down = sym returns_third_r2_calls_down,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: tcp_sock_of
extern "C" fn tcp_sock_of() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "call 96;",
            "exit;",
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: calls_tcp_sock_of
extern "C" fn calls_tcp_sock_of() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "call {tcp_sock_of};",
            "exit;",
            tcp_sock_of = sym tcp_sock_of,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: reference_two_calls_down
extern "C" fn reference_two_calls_down() {
    unsafe {
        core::arch::asm!(
            "r2 = 0;",
            "*(u64 *)(r10 - 8) = r2;",
            "*(u64 *)(r10 - 16) = r2;",
            "r2 = r10;",
            "r2 += -16;",
            "r3 = 12;",
            "r4 = 0;",
            "r5 = 0;",
            "call 84;",
            "if r0 == 0 goto 1f;",
            "r6 = r0;",
            "r1 = r6;",
            "call {calls_tcp_sock_of};",
            "r7 = r0;",
            "r1 = r6;",
            "call 86;",
            "if r7 == 0 goto 1f;",
            "r0 = *(u32 *)(r7 + 0);",
            "1:",
            "r0 = 0;",
            "exit;",
            calls_tcp_sock_of = sym calls_tcp_sock_of,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: inner_map
extern "C" fn inner_map() -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = {outer_timers} ll;",
            "call 1;",
            "exit;",
            outer_timers = sym outer_timers,
            out("r0") ret,
            options(nostack)
        );
    }
    ret
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: inner_maps_of_two_calls
extern "C" fn inner_maps_of_two_calls() {
    unsafe {
        core::arch::asm!(
            "r1 = 0;",
            "call {inner_map};",
            "if r0 == 0 goto 1f;",
            "r6 = r0;",
            "r1 = 1;",
            "call {inner_map};",
            "if r0 == 0 goto 1f;",
            "r7 = r0;",
            "r1 = 0;",
            "*(u32 *)(r10 - 4) = r1;",
            "r2 = r10;",
            "r2 += -4;",
            "r1 = r0;",
            "call 1;",
            "if r0 == 0 goto 1f;",
            "r1 = r0;",
            "r2 = r6;",
            "r3 = 1;",
            "call 169;",
            "1:",
            "r0 = 0;",
            "exit;",
            inner_map = sym inner_map,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: saves_irq_flags_many_times
extern "C" fn saves_irq_flags_many_times() {
    unsafe {
        core::arch::asm!(
            ".rept 9153;",
            "r1 = r10;",
            "r1 += -8;",
            "call {bpf_local_irq_save};",
            "r1 = 0;",
            "*(u64 *)(r10 - 8) = r1;",
            ".endr;",
            "exit;",
            bpf_local_irq_save = sym bpf_local_irq_save,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: leaves_rcu_section
extern "C" fn leaves_rcu_section() {
    unsafe {
        core::arch::asm!(
            "call {bpf_rcu_read_unlock};",
            "call {bpf_rcu_read_lock};",
            "exit;",
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            options(nostack)
        );
    }
}

#[no_mangle]
#[inline(never)]
// BPF_NAKED: returns_zero
extern "C" fn returns_zero() -> i32 {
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

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_calls_stop_to_wait
extern "C" fn three_calls_stop_to_wait() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "call {bpf_rcu_read_lock};",
            "if r6 == 1 goto 1f;",
            "if r6 == 2 goto 2f;",
            "call {leaves_rcu_section};",
            "goto 3f;",
            "1:",
            "call {leaves_rcu_section};",
            "goto 3f;",
            "2:",
            "call {leaves_rcu_section};",
            "3:",
            "call {bpf_rcu_read_unlock};",
            "call {returns_zero};",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            leaves_rcu_section = sym leaves_rcu_section,
            returns_zero = sym returns_zero,
            options(nostack)
        );
    }
}

#[link_section = "tc"]
#[no_mangle]
#[inline(never)]
// BPF_NAKED: three_calls_stop_to_wait_bad_1
extern "C" fn three_calls_stop_to_wait_bad_1() {
    unsafe {
        core::arch::asm!(
            "r6 = *(u32 *)(r1 + 0);",
            "call {bpf_rcu_read_lock};",
            "if r6 == 1 goto 1f;",
            "if r6 == 2 goto 2f;",
            "call {leaves_rcu_section};",
            "goto 3f;",
            "1:",
            "call {leaves_rcu_section};",
            "r0 = r7;",
            "goto 3f;",
            "2:",
            "call {leaves_rcu_section};",
            "3:",
            "call {bpf_rcu_read_unlock};",
            "call {returns_zero};",
            "exit;",
            bpf_rcu_read_lock = sym bpf_rcu_read_lock,
            bpf_rcu_read_unlock = sym bpf_rcu_read_unlock,
            leaves_rcu_section = sym leaves_rcu_section,
            returns_zero = sym returns_zero,
            options(nostack)
        );
    }
}

include!("hand/verifier_subprog_callers.rs");

bpf_object!("GPL");
